import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import threading
import time
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

from tests._stubs import install_missing_stubs

install_missing_stubs()

import main as bot_main
from adguard_client import AdGuardClient, AdGuardConfig
from ats_client import AtsClient, AtsConfig
from auth import AccessManager
from control_plane import ControlPlane
from dtek_client import DtekClient, DtekConfig
from ecoflow_client import (
    ECOFLOW_EU_API_URL,
    ECOFLOW_US_API_URL,
    EcoflowClient,
    EcoflowConfig,
    EcoflowError,
    build_ecoflow_config,
    sign_ecoflow_request,
)
from openwrt_client import OpenWrtClient, OpenWrtError, RouterConfig
from rpc_bridge import (
    ServerlessRpcBridge,
    decrypt_user_rpc_request,
    derive_user_rpc_key,
    encrypt_user_rpc_request,
)
from state_codec import decode_state_token, sign_action_token
from unifi_client import UniFiClient, UniFiConfig, UniFiError
from webapp_server import WebAppServer


class _FakeRouter:
    def __init__(self, ip="10.0.0.1"):
        self.cfg = types.SimpleNamespace(ip=ip)
        self.enabled = True
        self.rebooted = False

    def get_guest_wifi_status(self):
        return {"ip": self.cfg.ip, "enabled": self.enabled, "all_enabled": self.enabled, "ssids": ["Guest"], "interfaces": []}

    def toggle_guest_wifi(self, action):
        self.enabled = action == "on"
        return True

    def get_system_metrics(self):
        return {"ip": self.cfg.ip, "hostname": "davinci", "model": "AX3000T", "version": "OpenWrt 23.05", "uptime_seconds": 100, "load_avg": [0.1, 0.1, 0.1], "memory": {"total_bytes": 1000, "used_bytes": 400, "percent": 40.0}}

    def get_connected_clients(self):
        return [{"hostname": "NAS", "ip": "10.0.0.50", "mac": "aa:bb:cc:dd:ee:ff", "online": True}]

    def reboot(self):
        self.rebooted = True

    def close(self):
        pass


class _FakeAdGuard:
    def __init__(self):
        self.enabled = True

    def get_status(self):
        return {"enabled": self.enabled, "running": True, "disabled_duration_ms": 0, "version": "v0.107.52", "stats": {"dns_queries": 10, "blocked_filtering": 2, "blocked_percent": 20.0, "avg_processing_ms": 1.0}}

    def set_protection(self, enabled, duration_ms=None):
        self.enabled = enabled
        return {}


class _FakeUniFi:
    def __init__(self):
        self.wlans = [{"id": "w1", "name": "Home", "enabled": True, "is_guest": False, "band": "both", "security": "wpapsk"}, {"id": "w2", "name": "Guest", "enabled": True, "is_guest": True, "band": "both", "security": "wpapsk"}]
        self.poe_calls = []

    def get_wlans(self):
        return list(self.wlans)

    def toggle_wlan(self, wlan_id, enabled):
        for w in self.wlans:
            if w["id"] == wlan_id:
                w["enabled"] = enabled
        return True

    def toggle_guest_wlans(self, enabled):
        return 1

    def get_overview(self):
        return {"wlans": list(self.wlans), "devices": [{"id": "d1", "mac": "11:22:33:44:55:66", "name": "U6", "model": "U6-Pro", "ip": "10.0.0.10", "online": True, "poe_ports": []}], "clients": []}

    def power_cycle_poe_port(self, mac, port_idx):
        self.poe_calls.append((mac, port_idx))
        return True

    def restart_device(self, mac):
        return True

    def set_device_led(self, dev_id, mode):
        return True


class _ExplodingSnapshotClient:
    cfg = types.SimpleNamespace(enabled=True, name="Delta2")

    def get_miniapp_snapshot(self, *args, **kwargs):
        raise RuntimeError("boom during snapshot formatting")


class TestClientRefactoring(unittest.TestCase):
    def test_client_blocking_removed(self):
        self.assertFalse(hasattr(OpenWrtClient, "set_client_block"))
        self.assertFalse(hasattr(OpenWrtClient, "kick_wifi_client"))
        self.assertFalse(hasattr(UniFiClient, "set_client_block"))
        self.assertFalse(hasattr(UniFiClient, "kick_client"))

    def test_openwrt_invalid_json_and_retry_policy(self):
        c = OpenWrtClient(RouterConfig(ip="10.0.0.1", password="pw"))
        c._token = "tok"
        c._token_at = time.time()

        class _BadJsonResp:
            status_code = 200
            text = "<html>bad gateway</html>"

            def raise_for_status(self):
                pass

            def json(self):
                raise ValueError("No JSON")

        c.session.post = lambda *a, **kw: _BadJsonResp()
        with self.assertRaises(OpenWrtError):
            c._call("uci", "get", ["wireless"])
        c.close()

    def test_unifi_routes_sites_and_v2_through_request(self):
        u = UniFiClient(UniFiConfig(base_url="https://127.0.0.1:11443", api_key="k", site="default"))
        calls = []

        def _fake_request(method, subpath="", payload=None, _retried=False, raw_path=None):
            calls.append((method, subpath, raw_path))
            if raw_path == "api/self/sites":
                return [{"name": "default"}]
            if raw_path and raw_path.startswith("v2/"):
                return [{"mac": "aa:bb:cc:dd:ee:01", "hostname": "Host1", "ip": "10.0.0.20"}]
            return []

        u._request = _fake_request
        ov = u.get_overview()
        self.assertEqual(len(ov["clients"]), 1)
        self.assertIn(("GET", "", "api/self/sites"), calls)
        self.assertIn(("GET", "", "v2/api/site/default/clients/active"), calls)
        u.close()

    def test_ecoflow_and_ats_copies_and_close(self):
        ef = EcoflowClient(EcoflowConfig(enabled=True, name="Delta2"))
        ef._last_data = {"name": "Delta2", "soc": 70.0}
        ef._last_fetched_mono = time.monotonic()
        d1 = ef.fetch_sync(force=False)
        d1["soc"] = 1.0
        self.assertEqual(ef.fetch_sync(force=False)["soc"], 70.0)
        ef.close()

        ats = AtsClient(AtsConfig(enabled=True, ip="10.0.0.2", local_key="1234567890abcdef"))
        ats._last_raw = {"active_source": "A", "ats": {"online": True}, "witnesses": []}
        ats._last_polled_mono = time.monotonic()
        a1 = ats.poll_sync(force=False)
        a1["active_source"] = "NONE"
        self.assertEqual(ats.poll_sync(force=False)["active_source"], "A")
        ats.close()

    def test_ecoflow_remain_time_discharging_vs_charging(self):
        class _FakeResp:
            def __init__(self, payload):
                self._payload = payload

            def raise_for_status(self):
                pass

            def json(self):
                return self._payload

        ef = EcoflowClient(
            EcoflowConfig(
                enabled=True,
                access_key="ak_test",
                secret_key="sk_test",
                device_sn="D2_SN",
                name="Delta2",
            )
        )

        # Discharging with chgRemainTime=0 and pd.remainTime=0 must pick dsgRemainTime
        ef._session.get = lambda *a, **kw: _FakeResp({
            "code": "0",
            "message": "Success",
            "data": {
                "bms_emsStatus.f32LcdShowSoc": 94,
                "pd.wattsInSum": 64,
                "pd.wattsOutSum": 101,
                "pd.remainTime": 0,
                "bms_emsStatus.chgRemainTime": 0,
                "bms_emsStatus.dsgRemainTime": 420,
            },
        })
        dsg_data = ef.fetch_sync(force=True)
        self.assertEqual(dsg_data["state"], "discharging")
        self.assertEqual(dsg_data["remain_min"], 420)

        # Charging must pick chgRemainTime even if dsgRemainTime is present
        ef._session.get = lambda *a, **kw: _FakeResp({
            "code": "0",
            "message": "Success",
            "data": {
                "bms_emsStatus.f32LcdShowSoc": 50,
                "pd.wattsInSum": 300,
                "pd.wattsOutSum": 50,
                "bms_emsStatus.chgRemainTime": 95,
                "bms_emsStatus.dsgRemainTime": 0,
            },
        })
        chg_data = ef.fetch_sync(force=True)
        self.assertEqual(chg_data["state"], "charging")
        self.assertEqual(chg_data["remain_min"], 95)

        # Negative pd.remainTime during discharge (EcoFlow protocol) must take priority over ems dsgRemainTime
        ef._session.get = lambda *a, **kw: _FakeResp({
            "code": "0",
            "message": "Success",
            "data": {
                "bms_emsStatus.f32LcdShowSoc": 94,
                "pd.wattsInSum": 64,
                "pd.wattsOutSum": 101,
                "pd.remainTime": -583,
                "bms_emsStatus.chgRemainTime": 0,
                "bms_emsStatus.dsgRemainTime": 5880,
            },
        })
        neg_pd_data = ef.fetch_sync(force=True)
        self.assertEqual(neg_pd_data["state"], "discharging")
        self.assertEqual(neg_pd_data["remain_min"], 583)

        # Fallback to pd.remainTime when ems_*_remain_time is absent
        ef._session.get = lambda *a, **kw: _FakeResp({
            "code": "0",
            "message": "Success",
            "data": {
                "pd.soc": 60,
                "pd.wattsInSum": 0,
                "pd.wattsOutSum": 120,
                "pd.remainTime": 310,
            },
        })
        pd_data = ef.fetch_sync(force=True)
        self.assertEqual(pd_data["state"], "discharging")
        self.assertEqual(pd_data["remain_min"], 310)
        ef.close()

    def test_ecoflow_open_api_signing_discovery_and_env_config(self):
        headers = sign_ecoflow_request(
            "AK123",
            "SK456",
            params={"sn": "R331Z001"},
            nonce="123456",
            timestamp_ms="1700000000000",
        )
        expected_sign = hmac.new(
            b"SK456",
            b"sn=R331Z001&accessKey=AK123&nonce=123456&timestamp=1700000000000",
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(headers["sign"], expected_sign)
        self.assertEqual(headers["accessKey"], "AK123")

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, ".env"), "w", encoding="utf-8") as f:
                f.write("ECOFLOW_ACCESS_KEY=env_ak\nECOFLOW_SECRET_KEY=env_sk\nECOFLOW_REGION=us\n")
            cfg = build_ecoflow_config(None, base_dir=tmpdir)
            self.assertIsNotNone(cfg)
            self.assertEqual(cfg.access_key, "env_ak")
            self.assertEqual(cfg.secret_key, "env_sk")
            self.assertEqual(cfg.api_url, ECOFLOW_US_API_URL)

            cfg_eu = build_ecoflow_config({"access_key": "k", "secret_key": "s", "region": "eu"}, base_dir=tmpdir)
            self.assertEqual(cfg_eu.api_url, ECOFLOW_EU_API_URL)

        # Auto-discover SN from /iot-open/sign/device/list when device_sn is empty
        ef = EcoflowClient(EcoflowConfig(enabled=True, access_key="ak", secret_key="sk", device_sn=""))
        called_urls = []

        class _FakeResp:
            def __init__(self, payload):
                self._payload = payload

            def raise_for_status(self):
                pass

            def json(self):
                return self._payload

        def _fake_get(url, params=None, headers=None, timeout=None):
            called_urls.append((url, params))
            if url.endswith("/iot-open/sign/device/list"):
                return _FakeResp({"code": "0", "data": [{"sn": "AUTO_SN_1", "online": 1}]})
            if url.endswith("/iot-open/sign/device/quota/all"):
                return _FakeResp({
                    "code": "0",
                    "data": {
                        "bms_emsStatus.f32LcdShowSoc": 82.5,
                        "bms_bmsStatus.f32ShowSoc": 80.0,
                        "bms_slave.f32ShowSoc": 85.0,
                        "pd.wattsInSum": 0,
                        "pd.wattsOutSum": 90,
                        "bms_bmsStatus.temp": 25,
                    },
                })
            raise AssertionError(f"Unexpected URL: {url}")

        ef._session.get = _fake_get
        data = ef.fetch_sync(force=True)
        self.assertEqual(data["soc"], 82.5)
        self.assertEqual(data["main_soc"], 80.0)
        self.assertEqual(data["extra_soc"], 85.0)
        self.assertEqual(data["temp_c"], 25)
        self.assertEqual(called_urls[0][0], f"{ECOFLOW_EU_API_URL}/iot-open/sign/device/list")
        self.assertEqual(called_urls[1][1], {"sn": "AUTO_SN_1"})

        # API error code != "0" raises EcoflowError
        ef._session.get = lambda *a, **kw: _FakeResp({"code": "8513", "message": "signature error"})
        with self.assertRaises(EcoflowError):
            ef.fetch_sync(force=True)
        ef.close()

    def test_dtek_skips_malformed_recent_user_row(self):
        tf = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tf.name
        tf.close()
        try:
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE users (user_id TEXT PRIMARY KEY, username TEXT, first_name TEXT, is_active INTEGER);
                INSERT INTO users VALUES ('not_a_number', 'bad', 'Bad', 1);
                INSERT INTO users VALUES ('101', 'good', 'Good', 1);
                """
            )
            conn.commit()
            conn.close()
            st = DtekClient(DtekConfig(db_path=db_path, enabled=True)).get_stats()
            self.assertEqual(len(st["recent_users"]), 1)
            self.assertEqual(st["recent_users"][0]["user_id"], "101")
        finally:
            os.unlink(db_path)


class TestControlPlaneWebAppAndRuntime(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tf = tempfile.NamedTemporaryFile("w+", delete=False)
        self.tf.write("2002\n")
        self.tf.close()
        self.access = AccessManager(self.tf.name, admin_user_ids={1001})
        self.executor = ThreadPoolExecutor(max_workers=2)
        self.unifi = _FakeUniFi()
        self.cp = ControlPlane(
            access=self.access,
            router_clients={"davinci": _FakeRouter()},
            adguard=_FakeAdGuard(),
            wol_hosts={"NAS": {"mac": "aa:bb:cc:dd:ee:ff", "ip": "10.0.0.255"}},
            executor=self.executor,
            unifi=self.unifi,
            ats=_ExplodingSnapshotClient(),
            ecoflow=_ExplodingSnapshotClient(),
        )
        self.server = WebAppServer(
            bot_token="123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
            access_manager=self.access,
            router_clients={"davinci": _FakeRouter()},
            adguard_client=None,
            adguard_default_duration_ms=600000,
            wol_hosts={"NAS": {"mac": "aa:bb:cc:dd:ee:ff", "ip": "10.0.0.255"}},
            executor=self.executor,
            dev_mode=True,
            dev_user_id=1001,
            unifi_client=self.unifi,
            control_plane=self.cp,
        )

    async def asyncTearDown(self):
        self.executor.shutdown(wait=False)
        if os.path.exists(self.tf.name):
            os.unlink(self.tf.name)
        if os.path.exists(self.access.epochs_file):
            os.unlink(self.access.epochs_file)

    async def test_snapshot_isolates_exploding_clients_and_omits_dead_clients(self):
        snap = await self.cp.build_snapshot(user_id=1001, first_name="Admin")
        self.assertFalse(snap["ats"]["ok"])
        self.assertFalse(snap["ecoflow"]["ok"])
        self.assertNotIn("clients", snap)
        self.assertTrue(snap["wol_hosts"][0]["online"])

    async def test_rbac_validation_and_config_admin_protection(self):
        res_bad_port = await self.cp.execute_command(1001, {"action": "unifi_poe_cycle", "mac": "11:22:33:44:55:66", "port_idx": 999})
        self.assertFalse(res_bad_port["ok"])
        self.assertEqual(res_bad_port["status_code"], 400)

        res_bad_ag = await self.cp.execute_command(2002, {"action": "adguard_toggle", "enabled": False, "duration_minutes": "abc"})
        self.assertFalse(res_bad_ag["ok"])
        self.assertEqual(res_bad_ag["status_code"], 400)

        res_del_cfg_admin = await self.cp.execute_command(1001, {"action": "user_remove", "user_id": 1001})
        self.assertFalse(res_del_cfg_admin["ok"])
        self.assertEqual(res_del_cfg_admin["status_code"], 400)

        res_removed_block = await self.cp.execute_command(1001, {"action": "client_block", "mac": "aa:bb:cc:dd:ee:ff"})
        self.assertFalse(res_removed_block["ok"])
        self.assertEqual(res_removed_block["status_code"], 400)

    async def test_webapp_server_routes_es_modules_and_api_rpc(self):
        st, body, ctype = await self.server._route_request("GET", "/js/crypto.js", {}, {}, b"")
        self.assertEqual(st, 200)
        self.assertIn("application/javascript", ctype)

        st, body, _ = await self.server._route_request("GET", "/api/network", {}, {}, b"")
        self.assertEqual(st, 200)
        net = json.loads(body.decode("utf-8"))
        self.assertNotIn("clients", net)
        self.assertIn("unifi", net)

        rpc_body = json.dumps({"action": "unifi_wlan_toggle", "wlan_id": "w2", "name": "Guest", "enabled": False}).encode("utf-8")
        st, body, _ = await self.server._route_request(
            "POST", "/api/rpc", {}, {"content-type": "application/json"}, rpc_body
        )
        self.assertEqual(st, 200)
        rpc_res = json.loads(body.decode("utf-8"))
        self.assertTrue(rpc_res["ok"])
        self.assertFalse(rpc_res["snapshot"]["serverless"])

    async def test_runtime_factory_no_import_side_effects_and_clean_shutdown(self):
        rt = bot_main.create_runtime(
            settings_path=os.path.join(os.path.dirname(__file__), "nonexistent_settings.yaml"),
            whitelist_path=self.tf.name,
            settings_data={
                "bot_token": "123456:ABC",
                "admin_user_ids": [1001],
                "routers": {"r1": {"ip": "10.0.0.1", "password": "pw"}},
            },
        )
        self.assertEqual(rt.webapp_static_url, "")
        self.assertIsNone(rt.dtek)
        await rt.shutdown()

        rt_dtek = bot_main.create_runtime(
            settings_path=os.path.join(os.path.dirname(__file__), "nonexistent_settings.yaml"),
            whitelist_path=self.tf.name,
            settings_data={
                "bot_token": "123456:ABC",
                "admin_user_ids": [1001],
                "routers": {"r1": {"ip": "10.0.0.1", "password": "pw"}},
                "dtek": {"db_path": "/tmp/x.db"},
            },
        )
        self.assertIsNotNone(rt_dtek.dtek)
        await rt_dtek.shutdown()

    async def test_sec01_rpc_identity_binding_init_data_and_token_budget(self):
        bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
        rt = bot_main.create_runtime(
            settings_path=os.path.join(os.path.dirname(__file__), "nonexistent_settings.yaml"),
            whitelist_path=self.tf.name,
            settings_data={
                "bot_token": bot_token,
                "admin_user_ids": [1001],
                "routers": {"davinci": {"ip": "10.0.0.1", "password": "pw"}},
            },
        )
        fake_router = _FakeRouter()
        rt.router_clients["davinci"] = fake_router
        rt.control_plane.router_clients["davinci"] = fake_router

        try:
            # 1. Privilege escalation via client JSON user_id is blocked
            esc_res = await rt.handle_rpc_request(
                {
                    "_auth_user_id": 2002,
                    "user_id": 1001,
                    "action": "router_reboot",
                    "router": "davinci",
                }
            )
            self.assertFalse(esc_res["ok"])
            self.assertEqual(esc_res["status_code"], 403)
            self.assertFalse(fake_router.rebooted)

            # 2. Missing _auth_user_id (even with admin user_id) is blocked
            unauth_res = await rt.handle_rpc_request(
                {"user_id": 1001, "action": "get_state"}
            )
            self.assertFalse(unauth_res["ok"])
            self.assertEqual(unauth_res["status_code"], 403)

            # 3. Valid Telegram initData binds to 2002; mismatch or tampering is rejected
            def _make_init_data(uid: int) -> str:
                fields = {
                    "auth_date": str(int(time.time())),
                    "user": json.dumps({"id": uid, "first_name": "User"}, separators=(",", ":")),
                }
                dcs = "\n".join(f"{k}={v}" for k, v in sorted(fields.items()))
                secret = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
                fields["hash"] = hmac.new(secret, dcs.encode("utf-8"), hashlib.sha256).hexdigest()
                return urlencode(fields)

            valid_2002_init = _make_init_data(2002)
            ok_init = await rt.handle_rpc_request(
                {"_auth_user_id": 2002, "action": "get_state", "init_data": valid_2002_init}
            )
            self.assertTrue(ok_init["ok"])

            mismatch_init = await rt.handle_rpc_request(
                {"_auth_user_id": 1001, "action": "get_state", "init_data": valid_2002_init}
            )
            self.assertFalse(mismatch_init["ok"])
            self.assertEqual(mismatch_init["status_code"], 403)

            tampered_init = await rt.handle_rpc_request(
                {"_auth_user_id": 2002, "action": "get_state", "init_data": valid_2002_init + "x"}
            )
            self.assertFalse(tampered_init["ok"])
            self.assertEqual(tampered_init["status_code"], 403)

            # Empty init_data (ReplyKeyboard SimpleWebView) succeeds via authenticated u2. uid
            empty_init = await rt.handle_rpc_request(
                {"_auth_user_id": 2002, "action": "get_state", "init_data": ""}
            )
            self.assertTrue(empty_init["ok"])

            # 4. Admin adds 3003 -> removes 3003 (revokes epoch=0 key even if re-added)
            add_res = await rt.handle_rpc_request(
                {"_auth_user_id": 1001, "action": "user_add", "user_id": 3003}
            )
            self.assertTrue(add_res["ok"])
            key_3003_ep0 = derive_user_rpc_key(bot_token, 3003, epoch=rt.access_manager.get_user_epoch(3003))
            pkt_3003_ep0 = encrypt_user_rpc_request('{"action":"get_state"}', 3003, key_3003_ep0)

            rem_res = await rt.handle_rpc_request(
                {"_auth_user_id": 1001, "action": "user_remove", "user_id": 3003}
            )
            self.assertTrue(rem_res["ok"])
            rt.access_manager.add_user(3003)
            self.assertEqual(rt.access_manager.get_user_epoch(3003), 1)
            self.assertIsNone(
                decrypt_user_rpc_request(
                    pkt_3003_ep0,
                    lambda uid: (
                        derive_user_rpc_key(bot_token, uid, rt.access_manager.get_user_epoch(uid))
                        if rt.access_manager.is_authorized(uid)
                        else None
                    ),
                )
            )

            # 5. Per-user combined URL tokens fit within 1950 chars and carry distinct user keys
            toks_admin = await rt.build_user_state_tokens(
                types.SimpleNamespace(id=1001, first_name="Admin", last_name="", username="adm"),
                bot_username="testbot",
                max_per_button_len=1950,
            )
            toks_user = await rt.build_user_state_tokens(
                types.SimpleNamespace(id=2002, first_name="User", last_name="", username="usr"),
                bot_username="testbot",
                max_per_button_len=1950,
            )
            self.assertLessEqual(len(toks_admin["combined"]), 1950)
            self.assertLessEqual(len(toks_user["combined"]), 1950)
            snap_admin = decode_state_token(toks_admin["combined"])
            snap_user = decode_state_token(toks_user["combined"])
            self.assertEqual(snap_admin["rpc"]["uid"], 1001)
            self.assertEqual(snap_user["rpc"]["uid"], 2002)
            self.assertEqual(len(snap_admin["rpc"]["key"]), 64)
            self.assertNotEqual(snap_admin["rpc"]["key"], snap_user["rpc"]["key"])
        finally:
            await rt.shutdown()

    async def test_sec02_injection_and_identifier_validation(self):
        # 1. OpenWrtClient rejects shell-injected UCI identifiers and cleans rogue DHCP hostnames / MACs
        bad_owrt = OpenWrtClient(
            RouterConfig(ip="10.0.0.1", password="pw", guest_network_device="guest'; reboot #")
        )
        with self.assertRaises(OpenWrtError):
            bad_owrt.get_guest_devices()
        with self.assertRaises(OpenWrtError):
            bad_owrt.uci_set("wireless", "bad;cmd", "disabled", "1")
        bad_owrt.close()

        good_owrt = OpenWrtClient(RouterConfig(ip="10.0.0.1", password="pw"))
        good_owrt.sys_exec = lambda _cmd: (
            "1000 aa:bb:cc:dd:ee:01 10.0.0.51 evil$(reboot)'\"host\n"
            "1000 bad_mac';reboot 10.0.0.52 ignored\n"
            "---ARP---\n"
            "IP address HW type Flags HW address Mask Device\n"
            "10.0.0.51 0x1 0x2 AA:BB:CC:DD:EE:01 * br-lan\n"
            "---UCI_DHCP---\n"
        )
        clients = good_owrt.get_connected_clients()
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0]["mac"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(clients[0]["hostname"], "evilreboothost")
        good_owrt.close()

        # 2. UniFiClient rejects traversal IDs and injected MACs
        u = UniFiClient(UniFiConfig(base_url="https://127.0.0.1:11443", api_key="k", site="default"))
        with self.assertRaises(UniFiError):
            u.toggle_wlan("../cmd/devmgr", True)
        with self.assertRaises(UniFiError):
            u.set_device_led("../../x", "on")
        with self.assertRaises(UniFiError):
            u.restart_device("aa:bb';reboot")
        with self.assertRaises(UniFiError):
            u.power_cycle_poe_port("00:00:00:00:00:00", 1)
        u.close()

        # 3. ControlPlane rejects malformed UniFi IDs, LED modes, and MACs with 400
        for bad_payload in (
            {"action": "unifi_wlan_toggle", "wlan_id": "../admin", "enabled": True},
            {"action": "unifi_device_restart", "mac": "aa:bb';reboot"},
            {"action": "unifi_device_led", "device_id": "../../x", "mode": "on"},
            {"action": "unifi_device_led", "device_id": "d1", "mode": "blink;reboot"},
            {"action": "unifi_poe_cycle", "mac": "bad_mac", "port_idx": 1},
        ):
            res = await self.cp.execute_command(1001, bad_payload)
            self.assertFalse(res["ok"])
            self.assertEqual(res["status_code"], 400)

    async def test_sec03_signed_action_token_replay_and_user_binding(self):
        bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
        rt = bot_main.create_runtime(
            settings_path=os.path.join(os.path.dirname(__file__), "nonexistent_settings.yaml"),
            whitelist_path=self.tf.name,
            settings_data={
                "bot_token": bot_token,
                "admin_user_ids": [1001],
                "routers": {"davinci": {"ip": "10.0.0.1", "password": "pw"}},
            },
        )
        try:
            tok_user = sign_action_token({"action": "wifi_toggle", "mode": "off"}, bot_token, user_id=1001)
            # Wrong user_id rejected without consuming valid user's nonce
            self.assertIsNone(rt.consume_signed_action_token(tok_user, user_id=2002))
            # Token missing uid is rejected when expected_user_id is enforced
            tok_no_uid = sign_action_token({"action": "wifi_toggle", "mode": "off"}, bot_token)
            self.assertIsNone(rt.consume_signed_action_token(tok_no_uid, user_id=1001))
            # First valid consumption succeeds; second (replay) fails
            consumed = rt.consume_signed_action_token(tok_user, user_id=1001)
            self.assertIsNotNone(consumed)
            self.assertEqual(consumed["action"], "wifi_toggle")
            self.assertIsNone(rt.consume_signed_action_token(tok_user, user_id=1001))
        finally:
            await rt.shutdown()

    async def test_sec04_fragment_url_preinit_and_referrer_policy(self):
        url = bot_main.format_webapp_url("https://example.github.io/app/", "home", "z.SECRET")
        self.assertEqual(url, "https://example.github.io/app/?app=home#state=z.SECRET")
        before_hash, _, after_hash = url.partition("#")
        self.assertNotIn("state=", before_hash)
        self.assertEqual(after_hash, "state=z.SECRET")

        st, body, ctype = await self.server._route_request("GET", "/js/preinit.js", {}, {}, b"")
        self.assertEqual(st, 200)
        self.assertIn("application/javascript", ctype)
        self.assertIn(b"__TMA_BOOTSTRAP_STATE__", body)

        st, html_bytes, _ = await self.server._route_request("GET", "/", {}, {}, b"")
        self.assertEqual(st, 200)
        html_text = html_bytes.decode("utf-8")
        self.assertIn('name="referrer" content="no-referrer"', html_text)
        preinit_pos = html_text.find("./js/preinit.js")
        tg_pos = html_text.find("telegram-web-app.js")
        self.assertGreater(preinit_pos, -1)
        self.assertGreater(tg_pos, preinit_pos)

    async def test_sec05_tls_verification_and_ca_bundle_propagation(self):
        ca_path = "/etc/ssl/certs/local-lan-ca.pem"
        rt = bot_main.create_runtime(
            settings_path=os.path.join(os.path.dirname(__file__), "nonexistent_settings.yaml"),
            whitelist_path=self.tf.name,
            settings_data={
                "bot_token": "123456:ABC",
                "admin_user_ids": [1001],
                "routers": {"r1": {"ip": "10.0.0.1", "password": "pw", "verify_tls": ca_path}},
                "adguard": {"base_url": "https://10.0.0.1/ag", "verify_tls": ca_path},
                "unifi": {"base_url": "https://10.0.0.1:11443", "api_key": "k", "verify_tls": ca_path},
                "webapp": {"rpc_relay_url": "https://ntfy.example.com/"},
            },
        )
        try:
            self.assertIs(rt.rpc_verify_tls, True)
            self.assertEqual(rt.rpc_relay_url, "https://ntfy.example.com")
            creds = rt.get_user_rpc_creds(1001)
            self.assertIsNotNone(creds)
            self.assertEqual(creds["relay"], "https://ntfy.example.com")
            self.assertEqual(rt.router_clients["r1"].cfg.verify_tls, ca_path)
            self.assertEqual(rt.router_clients["r1"].session.verify, ca_path)
            self.assertEqual(rt.adguard.cfg.verify_tls, ca_path)
            self.assertEqual(rt.adguard.session.verify, ca_path)
            self.assertEqual(rt.unifi.cfg.verify_tls, ca_path)
            self.assertEqual(rt.unifi.session.verify, ca_path)

            import asyncio
            bridge = ServerlessRpcBridge(
                bot_token="123456:ABC",
                loop=asyncio.get_running_loop(),
                handle_rpc_async=rt.handle_rpc_request,
                access_manager=rt.access_manager,
            )
            self.assertIs(bridge.verify_tls, True)
            self.assertIs(bridge._pub_session.verify, True)
            bridge.stop()
        finally:
            await rt.shutdown()

    async def test_sec07_webapp_server_loopback_cors_and_content_type(self):
        with self.assertRaises(ValueError):
            WebAppServer(
                bot_token="123456:ABC",
                access_manager=self.access,
                router_clients={},
                adguard_client=None,
                adguard_default_duration_ms=600000,
                wol_hosts={},
                executor=self.executor,
                host="0.0.0.0",
                dev_mode=True,
                control_plane=self.cp,
            )

        # Non-dev server on 0.0.0.0 remains allowed
        non_dev = WebAppServer(
            bot_token="123456:ABC",
            access_manager=self.access,
            router_clients={},
            adguard_client=None,
            adguard_default_duration_ms=600000,
            wol_hosts={},
            executor=self.executor,
            host="0.0.0.0",
            dev_mode=False,
            allowed_origins=["*", "https://tma.example.com/"],
            control_plane=self.cp,
        )
        self.assertEqual(non_dev._resolve_cors_origin({"origin": "https://tma.example.com/"}), "https://tma.example.com")
        self.assertEqual(non_dev._resolve_cors_origin({"origin": "https://evil.example"}), "")

        rpc_body = json.dumps({"action": "get_state"}).encode("utf-8")
        st_no_ct, _, _ = await self.server._route_request("POST", "/api/rpc", {}, {}, rpc_body)
        self.assertEqual(st_no_ct, 415)

        st_text_ct, _, _ = await self.server._route_request(
            "POST", "/api/rpc", {}, {"content-type": "text/plain"}, rpc_body
        )
        self.assertEqual(st_text_ct, 415)

        st_cross_origin, _, _ = await self.server._route_request(
            "POST",
            "/api/rpc",
            {},
            {
                "content-type": "application/json",
                "origin": "https://evil.example",
                "host": "127.0.0.1:8080",
            },
            rpc_body,
        )
        self.assertEqual(st_cross_origin, 403)

        st_same_origin, _, _ = await self.server._route_request(
            "POST",
            "/api/rpc",
            {},
            {
                "content-type": "application/json",
                "origin": "http://127.0.0.1:8080",
                "host": "127.0.0.1:8080",
            },
            rpc_body,
        )
        self.assertEqual(st_same_origin, 200)


class FileLoggingTests(unittest.TestCase):
    def tearDown(self):
        bot_main.setup_file_logging({"enabled": False}, ".")

    def test_writes_log_and_redacts_token(self):
        import logging

        with tempfile.TemporaryDirectory() as d:
            path = bot_main.setup_file_logging({"dir": "log"}, d)
            self.assertEqual(path, os.path.join(d, "log", "bot.log"))
            logging.getLogger("httpx").info(
                "POST https://api.telegram.org/bot123456789:AAFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEF/getMe"
            )
            for h in logging.getLogger().handlers:
                h.flush()
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertIn("bot<redacted>", content)
            self.assertNotIn("AAFAKEFAKEFAKE", content)

    def test_can_be_disabled(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(bot_main.setup_file_logging({"enabled": False}, d))
            self.assertFalse(os.path.exists(os.path.join(d, "log")))


class AtsRefreshTests(unittest.IsolatedAsyncioTestCase):
    async def test_ats_check_forces_poll_for_non_admin_user(self):
        with tempfile.TemporaryDirectory() as d:
            wl = os.path.join(d, "wl.txt")
            with open(wl, "w", encoding="utf-8") as f:
                f.write("2002\n")
            access = AccessManager(wl, admin_user_ids={1001})
            calls = []

            class _SpyAts:
                cfg = AtsConfig(enabled=True, ip="10.0.0.2", local_key="1234567890abcdef")

                def poll_sync(self, force=False, **_kwargs):
                    calls.append(force)
                    return {"active_source": "A", "totals": {"total_power_W": 321}}

            executor = ThreadPoolExecutor(max_workers=2)
            try:
                cp = ControlPlane(
                    access=access,
                    router_clients={},
                    executor=executor,
                    ats=_SpyAts(),
                )
                res = await cp.execute_command(2002, {"action": "ats_check"}, source="rpc")
                self.assertTrue(res["ok"])
                self.assertEqual(calls, [True])
                self.assertIn("321 Вт", res["message"])
            finally:
                executor.shutdown(wait=True)

    def test_tuya_query_fast_captures_delayed_updatedps_response(self):
        from ats_client import CMD_DP_QUERY_NEW, CMD_UPDATEDPS, TuyaLocalSession

        sess = TuyaLocalSession(ip="127.0.0.1", local_key="1234567890abcdef", version=3.5)
        sent_cmds = []
        stage = {"cmd": None, "updatedps_at": 0.0, "sent_initial": False, "sent_fresh": False}

        def _fake_send(cmd, obj=None):
            sent_cmds.append(cmd)
            stage["cmd"] = cmd
            if cmd == CMD_UPDATEDPS:
                stage["updatedps_at"] = time.monotonic()

        def _fake_recv(wait_timeout=None):
            if stage["cmd"] == CMD_DP_QUERY_NEW and not stage["sent_initial"]:
                stage["sent_initial"] = True
                return (CMD_DP_QUERY_NEW, 0, json.dumps({"dps": {"116": 2200, "118": 100}}).encode())
            if stage["cmd"] == CMD_UPDATEDPS and not stage["sent_fresh"]:
                elapsed = time.monotonic() - stage["updatedps_at"]
                if elapsed < 0.42:
                    time.sleep(min(wait_timeout or 0.1, 0.42 - elapsed))
                    return None
                stage["sent_fresh"] = True
                return (8, 0, json.dumps({"dps": {"116": 2315, "118": 450}}).encode())
            time.sleep(min(wait_timeout or 0.05, 0.05))
            return None

        sess.send_json = _fake_send
        sess._recv_frame = _fake_recv

        dps = sess.query_fast(refresh_dp_ids=[116, 118], listen_seconds=0.45)
        self.assertEqual(sent_cmds, [CMD_DP_QUERY_NEW, CMD_UPDATEDPS])
        self.assertEqual(dps.get("116"), 2315)
        self.assertEqual(dps.get("118"), 450)

    def test_openwrt_sys_exec_handles_empty_string_stdout(self):
        client = OpenWrtClient(
            RouterConfig(
                ip="10.0.0.1",
                username="root",
                password="secret",
                guest_network_device="guest",
            )
        )
        try:
            client._call = lambda lib, method, params=None: ""
            self.assertEqual(client.sys_exec("(/sbin/wifi reload) >/dev/null 2>&1 &"), "")
            client._call = lambda lib, method, params=None: None
            self.assertEqual(client.sys_exec("(/sbin/wifi reload) >/dev/null 2>&1 &"), "")
            client._call = lambda lib, method, params=None: {"code": 1, "stderr": "fail"}
            with self.assertRaises(OpenWrtError):
                client.sys_exec("false")
        finally:
            client.close()

    async def test_ev_charger_dtek_only_delay_and_toggle(self):
        import ats_client as ac
        from ats_client import EvChargerSpec

        with tempfile.TemporaryDirectory() as d:
            state_path = os.path.join(d, "ats_state.json")
            wl = os.path.join(d, "wl.txt")
            with open(wl, "w", encoding="utf-8") as f:
                f.write("1001\n")

            cfg = AtsConfig(
                enabled=True,
                ip="10.0.0.2",
                local_key="1234567890abcdef",
                state_file=state_path,
                ev_charger=EvChargerSpec(
                    enabled=True,
                    ip="10.0.11.217",
                    local_key="1234567890abcdef",
                    switch_dp="18",
                    dtek_only=True,
                    start_delay_sec=300,
                ),
            )
            ats = AtsClient(cfg)
            calls = []
            orig_sync = ac._sync_ev_charger_device
            try:
                def _fake_sync(_spec, target_on=None):
                    calls.append(target_on)
                    return {"online": True, "on": target_on if target_on is not None else False, "work_state": "charger_end", "error": None}

                ac._sync_ev_charger_device = _fake_sync

                # 1. Source B -> immediately enforce OFF (target_on=False)
                ats.reconcile_ev_charger_sync({"active_source": "B"})
                self.assertEqual(calls[-1], False)

                # 2. Source A just appeared -> wait 5 minutes (target_on=None)
                ats.reconcile_ev_charger_sync({"active_source": "A"})
                self.assertIsNone(calls[-1])

                # 3. After 300s on Source A -> turn ON once (target_on=True), then None
                ats._ev_source_a_since_mono = time.monotonic() - 301.0
                ats.reconcile_ev_charger_sync({"active_source": "A"})
                self.assertEqual(calls[-1], True)
                ats.reconcile_ev_charger_sync({"active_source": "A"})
                self.assertIsNone(calls[-1])

                # 4. ControlPlane toggle ats_ev_dtek_only -> False persists and skips enforcement
                access = AccessManager(wl, admin_user_ids={1001})
                executor = ThreadPoolExecutor(max_workers=2)
                try:
                    cp = ControlPlane(access=access, router_clients={}, executor=executor, ats=ats)
                    res = await cp.execute_command(1001, {"action": "ats_ev_dtek_only", "enabled": False}, source="rpc")
                    self.assertTrue(res["ok"])
                    self.assertFalse(ats.is_ev_dtek_only())
                    ats.reconcile_ev_charger_sync({"active_source": "B"})
                    self.assertIsNone(calls[-1])

                    # 4b. Night-only tariff (23:00-07:00) enforcement
                    import datetime as dt
                    res_n = await cp.execute_command(1001, {"action": "ats_ev_night_only", "enabled": True}, source="rpc")
                    self.assertTrue(res_n["ok"])
                    self.assertTrue(ats.is_ev_night_only())
                    day_dt = dt.datetime(2026, 12, 9, 14, 0, 0)
                    night_dt = dt.datetime(2026, 12, 9, 23, 30, 0)
                    ats.reconcile_ev_charger_sync({"active_source": "A"}, now_dt=day_dt)
                    self.assertEqual(calls[-1], False)
                    ats.reconcile_ev_charger_sync({"active_source": "A"}, now_dt=night_dt)
                    self.assertEqual(calls[-1], True)
                    ats.reconcile_ev_charger_sync({"active_source": "A"}, now_dt=night_dt)
                    self.assertIsNone(calls[-1])
                finally:
                    executor.shutdown(wait=True)

                # 5. Reloaded client preserves ev_dtek_only=False and ev_night_only=True from state_file
                ats2 = AtsClient(cfg)
                self.assertFalse(ats2.is_ev_dtek_only())
                self.assertTrue(ats2.is_ev_night_only())
                ats2.close()
            finally:
                ac._sync_ev_charger_device = orig_sync
                ats.close()


if __name__ == "__main__":
    unittest.main()
