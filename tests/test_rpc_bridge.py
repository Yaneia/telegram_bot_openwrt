import asyncio
import copy
import json
import os
import tempfile
import time
import unittest

from tests._stubs import install_missing_stubs

install_missing_stubs()

from auth import AccessManager
from codec_utils import safe_gzip_decompress
from rpc_bridge import (
    MAX_RPC_REPLY_BYTES,
    ServerlessRpcBridge,
    build_bounded_rpc_reply,
    decrypt_rpc_aead_reply,
    decrypt_rpc_gzip_bytes,
    decrypt_rpc_packet,
    decrypt_user_rpc_request,
    decrypt_user_rpc_request_aead,
    derive_rpc_credentials,
    derive_user_rpc_key,
    encrypt_rpc_aead_reply,
    encrypt_rpc_gzip_bytes,
    encrypt_rpc_packet,
    encrypt_user_rpc_request,
    encrypt_user_rpc_request_aead,
)


class TestRpcBridge(unittest.TestCase):
    def setUp(self):
        self.bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
        self.creds = derive_rpc_credentials(self.bot_token, user_id=1001)

    def test_per_user_key_derivation(self):
        c1 = derive_rpc_credentials(self.bot_token, user_id=1001)
        c2 = derive_rpc_credentials(self.bot_token, user_id=2002)
        c1_ep1 = derive_rpc_credentials(self.bot_token, user_id=1001, epoch=1)
        self.assertEqual(c1["topic"], c2["topic"])
        self.assertEqual(c1["uid"], 1001)
        self.assertEqual(c2["uid"], 2002)
        self.assertEqual(len(c1["key"]), 64)
        self.assertEqual(len(c2["key"]), 64)
        self.assertNotEqual(c1["key"], c2["key"])
        self.assertNotEqual(c1["key"], c1_ep1["key"])
        self.assertEqual(c1["relay"], "https://ntfy.sh")
        c_custom = derive_rpc_credentials(
            self.bot_token,
            user_id=1001,
            relay_base="https://ntfy.example.com/",
        )
        self.assertEqual(c_custom["relay"], "https://ntfy.example.com")
        with self.assertRaises(ValueError):
            derive_rpc_credentials(self.bot_token, user_id=0)
        with self.assertRaises(ValueError):
            derive_user_rpc_key(self.bot_token, user_id=-5)

    def test_u2_request_roundtrip_and_anti_forgery(self):
        key_admin = derive_user_rpc_key(self.bot_token, user_id=1001)
        key_user = derive_user_rpc_key(self.bot_token, user_id=2002)
        allowed_keys = {1001: key_admin, 2002: key_user}

        payload = json.dumps({"action": "wifi_toggle", "mode": "on"})
        pkt_user = encrypt_user_rpc_request(payload, 2002, key_user)
        self.assertTrue(pkt_user.startswith("u2.2002."))
        res = decrypt_user_rpc_request(pkt_user, allowed_keys.get)
        self.assertEqual(res, (2002, payload))

        # Spoofed header: uid=1001 claimed, signed with user 2002's key -> rejected
        parts = pkt_user.split(".")
        forged_hdr = ".".join(["u2", "1001", parts[2], parts[3], parts[4]])
        self.assertIsNone(decrypt_user_rpc_request(forged_hdr, allowed_keys.get))

        # Forged packet built directly for uid=1001 using user 2002's key -> rejected
        forged_pkt = encrypt_user_rpc_request(payload, 1001, key_user)
        self.assertIsNone(decrypt_user_rpc_request(forged_pkt, allowed_keys.get))

        # Tampered MAC or unauthorized uid -> rejected
        bad_mac = ".".join(["u2", "2002", parts[2], "0" * 32, parts[4]])
        self.assertIsNone(decrypt_user_rpc_request(bad_mac, allowed_keys.get))
        self.assertIsNone(decrypt_user_rpc_request(pkt_user, lambda uid: None))
        # Legacy e1. request packet is rejected by decrypt_user_rpc_request
        legacy_e1 = encrypt_rpc_packet(payload, key_admin)
        self.assertIsNone(decrypt_user_rpc_request(legacy_e1, allowed_keys.get))

    def test_e1_and_e2_roundtrip(self):
        payload = json.dumps({"action": "wifi_toggle", "mode": "on"})
        pkt1 = encrypt_rpc_packet(payload, self.creds["key"])
        self.assertTrue(pkt1.startswith("e1."))
        self.assertEqual(decrypt_rpc_packet(pkt1, self.creds["key"]), payload)
        self.assertIsNone(decrypt_rpc_packet(pkt1, "wrong_key"))

        raw_bytes = json.dumps({"ok": True, "msg": "Привет"}).encode("utf-8")
        pkt2 = encrypt_rpc_gzip_bytes(raw_bytes, self.creds["key"])
        self.assertTrue(pkt2.startswith("e2."))
        self.assertEqual(decrypt_rpc_gzip_bytes(pkt2, self.creds["key"]), raw_bytes)
        self.assertIsNone(decrypt_rpc_gzip_bytes(pkt2, "wrong_key"))

    def test_sec06_aead_u3_e3_and_gzip_bomb_guard(self):
        import gzip

        self.assertEqual(self.creds.get("alg"), "a256gcm")
        key_admin = derive_user_rpc_key(self.bot_token, 1001)
        key_user = derive_user_rpc_key(self.bot_token, 2002)
        keys = {1001: key_admin, 2002: key_user}

        req_payload = json.dumps({"v": 3, "req_id": "a" * 32, "ts": int(time.time()), "action": "get_state"})
        pkt_u3 = encrypt_user_rpc_request_aead(req_payload, 2002, key_user)
        self.assertTrue(pkt_u3.startswith("u3.2002."))
        self.assertEqual(decrypt_user_rpc_request_aead(pkt_u3, keys.get), (2002, req_payload))

        # Tampering AAD uid -> GCM tag verification fails
        parts = pkt_u3.split(".")
        self.assertIsNone(decrypt_user_rpc_request_aead(".".join(["u3", "1001", parts[2], parts[3]]), keys.get))

        raw_reply = json.dumps({"ok": True, "message": "AES-GCM OK " * 5}).encode("utf-8")
        pkt_e3 = encrypt_rpc_aead_reply(raw_reply, key_user)
        self.assertTrue(pkt_e3.startswith("e3."))
        self.assertEqual(decrypt_rpc_aead_reply(pkt_e3, key_user), raw_reply)
        self.assertIsNone(decrypt_rpc_aead_reply(pkt_e3, key_admin))

        # Gzip bomb guard rejects oversized decompressed payloads
        bomb = gzip.compress(b"A" * 300000, compresslevel=9)
        with self.assertRaises(ValueError):
            safe_gzip_decompress(bomb, max_bytes=262144)

    def test_bounded_reply_pops_devices_key_and_enforces_hard_cap(self):
        heavy_resp = {
            "ok": True,
            "message": "OK",
            "snapshot": {
                "serverless": True,
                "ts": 1700000000,
                "wifi": {"enabled": False, "routers": [{"name": "r0", "ok": True, "interfaces": [{"s": "1"}]}]},
                "unifi": {
                    "configured": True,
                    "ok": True,
                    "wlans": [{"id": "w1", "name": "Home"}],
                    "devices": [
                        {"id": f"d{i}", "name": f"AP-{i}-" + ("X" * 40), "mac": f"aa:bb:cc:dd:ee:{i:02x}", "poe_ports": [{"port_idx": 1}]}
                        for i in range(60)
                    ],
                },
                "dtek": {
                    "configured": True,
                    "ok": True,
                    "recent_users": [{"user_id": i, "first_name": f"User-{i}-" + ("Y" * 40)} for i in range(15)],
                    "cache": [{"region": "dnipro", "source": "yasno"}],
                },
                "admin_users": [{"user_id": i} for i in range(10)],
            },
        }
        orig = copy.deepcopy(heavy_resp)
        # Budget 450 forces all devices to be popped before fitting, verifying key removal (never empty [])
        pkt = build_bounded_rpc_reply(heavy_resp, self.creds["key"], use_v2=True, max_bytes=450)
        self.assertEqual(heavy_resp, orig)
        self.assertLessEqual(len(pkt.encode("utf-8")), 450)
        dec = json.loads(decrypt_rpc_gzip_bytes(pkt, self.creds["key"]).decode("utf-8"))
        # If unifi remained and devices didn't fit, 'devices' key must be absent (never empty [])
        if "snapshot" in dec and "unifi" in dec["snapshot"]:
            self.assertNotIn("devices", dec["snapshot"]["unifi"])

        # Huge message fallback also respects hard byte limit
        huge_msg_resp = {"ok": True, "message": "A" * 8000, "snapshot": {"wifi": {"enabled": True}}}
        pkt_small = build_bounded_rpc_reply(huge_msg_resp, self.creds["key"], use_v2=True, max_bytes=600)
        self.assertLessEqual(len(pkt_small.encode("utf-8")), 600)
        self.assertLessEqual(len(build_bounded_rpc_reply(heavy_resp, self.creds["key"], use_v2=True).encode("utf-8")), MAX_RPC_REPLY_BYTES)


class TestRpcBridgeAsyncLifecycle(unittest.IsolatedAsyncioTestCase):
    async def test_per_user_reply_pinning_and_revocation_in_bridge(self):
        bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
        loop = asyncio.get_running_loop()
        tf = tempfile.NamedTemporaryFile("w+", delete=False)
        tf.write("2002\n")
        tf.close()
        access = AccessManager(tf.name, admin_user_ids={1001})
        try:
            seen_reqs = []

            async def _handler(req):
                seen_reqs.append(req)
                return {"ok": True, "message": f"for:{req['_auth_user_id']}"}

            bridge = ServerlessRpcBridge(
                bot_token=bot_token,
                loop=loop,
                handle_rpc_async=_handler,
                access_manager=access,
            )
            posted = []
            bridge._post_reply = lambda url, data: posted.append((url, data))

            # Non-numeric version falls back to e1. reply encrypted with user 2002's key only
            await bridge._process_and_reply(
                "abcdef012345",
                2002,
                {"v": "not_an_int", "action": "user_add", "user_id": 3003, "_auth_user_id": 1001},
            )
            self.assertEqual(len(seen_reqs), 1)
            self.assertEqual(seen_reqs[0]["_auth_user_id"], 2002)
            self.assertEqual(seen_reqs[0]["user_id"], 3003)
            self.assertEqual(len(posted), 1)
            self.assertTrue(posted[0][1].startswith(b"e1."))

            key_user = derive_user_rpc_key(bot_token, 2002, epoch=0)
            key_admin = derive_user_rpc_key(bot_token, 1001, epoch=0)
            self.assertIsNotNone(decrypt_rpc_packet(posted[0][1].decode("utf-8"), key_user))
            self.assertIsNone(decrypt_rpc_packet(posted[0][1].decode("utf-8"), key_admin))

            # v=2 reply encrypted as e2. with admin's key
            await bridge._process_and_reply(
                "abcdef012346",
                1001,
                {"v": 2, "ts": int(time.time()), "action": "get_state"},
            )
            self.assertTrue(posted[1][1].startswith(b"e2."))
            self.assertIsNotNone(decrypt_rpc_gzip_bytes(posted[1][1].decode("utf-8"), key_admin))
            self.assertIsNone(decrypt_rpc_gzip_bytes(posted[1][1].decode("utf-8"), key_user))

            # v=3 reply encrypted as e3. (AES-256-GCM) with user 2002's key
            await bridge._process_and_reply(
                "0123456789abcdef0123456789abcdef",
                2002,
                {"v": 3, "ts": int(time.time()), "action": "get_state"},
            )
            self.assertTrue(posted[2][1].startswith(b"e3."))
            self.assertIsNotNone(decrypt_rpc_aead_reply(posted[2][1].decode("utf-8"), key_user))
            self.assertIsNone(decrypt_rpc_aead_reply(posted[2][1].decode("utf-8"), key_admin))

            # SEC-06 replay/req_id/skew checks and OrderedDict capacity retention
            now = int(time.time())
            self.assertFalse(bridge._validate_and_record_request("../evil", now))
            self.assertFalse(bridge._validate_and_record_request("short", now))
            self.assertFalse(bridge._validate_and_record_request("a" * 32, now + 90))
            self.assertFalse(bridge._validate_and_record_request("a" * 32, None))
            self.assertTrue(bridge._validate_and_record_request("a" * 32, now))
            self.assertFalse(bridge._validate_and_record_request("a" * 32, now))
            for i in range(1030):
                self.assertTrue(bridge._validate_and_record_request(f"{i:032x}", now))
            # Recent ID must NOT be wiped by a full cache clear
            self.assertFalse(bridge._validate_and_record_request(f"{1029:032x}", now))

            # Removing user 2002 bumps epoch and blocks old epoch=0 request decryption
            old_pkt = encrypt_user_rpc_request(
                json.dumps({"v": 2, "req_id": "old1", "ts": int(time.time()), "action": "get_state"}),
                2002,
                key_user,
            )
            self.assertTrue(access.remove_user(2002))
            self.assertIsNone(decrypt_user_rpc_request(old_pkt, bridge._resolve_user_key))
            access.add_user(2002)
            # Even after re-adding 2002, old epoch=0 key stays revoked!
            self.assertEqual(access.get_user_epoch(2002), 1)
            self.assertIsNone(decrypt_user_rpc_request(old_pkt, bridge._resolve_user_key))
            new_pkt = encrypt_user_rpc_request(
                json.dumps({"v": 2, "req_id": "new1", "ts": int(time.time()), "action": "get_state"}),
                2002,
                derive_user_rpc_key(bot_token, 2002, epoch=1),
            )
            self.assertIsNotNone(decrypt_user_rpc_request(new_pkt, bridge._resolve_user_key))

            bridge.stop()
        finally:
            if os.path.exists(tf.name):
                os.unlink(tf.name)
            if os.path.exists(access.epochs_file):
                os.unlink(access.epochs_file)


if __name__ == "__main__":
    unittest.main()
