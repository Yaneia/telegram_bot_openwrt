import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional

from wakeonlan import send_magic_packet

from adguard_client import AdGuardClient, AdGuardError
from ats_client import AtsClient
from ats_notify_store import AtsNotifyStore, parse_channel
from auth import AccessManager
from codec_utils import audit_log, normalize_mac, parse_int, sanitize_hostname, validate_safe_id
from dtek_client import DtekClient
from ecoflow_client import EcoflowClient
from openwrt_client import OpenWrtClient, OpenWrtError
from unifi_client import UniFiClient, UniFiError


class ControlPlane:
    """
    Unified service layer owning command validation, RBAC, audit logging, and
    status snapshot aggregation for Telegram handlers, Serverless RPC Bridge,
    and local WebAppServer.
    """

    def __init__(
        self,
        access: AccessManager,
        router_clients: Dict[str, OpenWrtClient],
        adguard: Optional[AdGuardClient] = None,
        adguard_default_duration_ms: int = 600000,
        wol_hosts: Optional[Dict[str, Dict[str, str]]] = None,
        executor: Optional[ThreadPoolExecutor] = None,
        bot_username: str = "",
        unifi: Optional[UniFiClient] = None,
        dtek: Optional[DtekClient] = None,
        ats: Optional[AtsClient] = None,
        ecoflow: Optional[EcoflowClient] = None,
        ats_notify: Optional[AtsNotifyStore] = None,
        rpc_creds: Optional[Dict[str, Any]] = None,
        rpc_creds_provider: Optional[Callable[[int], Optional[Dict[str, Any]]]] = None,
    ):
        self.access = access
        self.router_clients = router_clients or {}
        self.adguard = adguard
        self.adguard_default_duration_ms = int(adguard_default_duration_ms or 600000)
        self.wol_hosts = wol_hosts or {}
        self.executor = executor
        self.bot_username = bot_username
        self.unifi = unifi
        self.dtek = dtek
        self.ats = ats
        self.ecoflow = ecoflow
        self.ats_notify = ats_notify
        self.rpc_creds = rpc_creds
        self.rpc_creds_provider = rpc_creds_provider

    async def run_blocking(self, func, *args, **kwargs):
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self.executor, lambda: func(*args, **kwargs))

    def format_user_list_text(self) -> str:
        users = self.access.list_users()
        if not users:
            return "Whitelist is empty."
        lines = [
            f"- {u['user_id']} ({'admin' if u['role'] == 'admin' else 'user'})"
            for u in users
        ]
        return "Authorized users:\n" + "\n".join(lines)

    def is_dtek_enabled_for_menu(self) -> bool:
        if self.dtek is None or not self.dtek.cfg.enabled:
            return False
        return bool(self.dtek.cfg.db_path or self.dtek.is_available())

    # ---------------- Status Aggregation ----------------
    async def fetch_wifi_status(self) -> Dict[str, Any]:
        routers_wifi: Dict[str, Any] = {}

        async def _fetch_one(rname: str, client: OpenWrtClient):
            try:
                st = await self.run_blocking(client.get_guest_wifi_status)
                routers_wifi[rname] = {"name": rname, "ok": True, **st}
            except Exception as e:
                routers_wifi[rname] = {
                    "name": rname,
                    "ok": False,
                    "ip": client.cfg.ip,
                    "enabled": False,
                    "ssids": [],
                    "interfaces": [],
                    "error": str(e),
                }

        await asyncio.gather(*[_fetch_one(n, c) for n, c in self.router_clients.items()])
        ordered_wifi = [routers_wifi[k] for k in sorted(routers_wifi.keys())]
        any_wifi_on = any(r.get("enabled") for r in ordered_wifi if r.get("ok"))
        ssids: List[str] = []
        for r in ordered_wifi:
            for s in r.get("ssids", []):
                if s not in ssids:
                    ssids.append(s)

        return {
            "enabled": any_wifi_on,
            "ssids": ssids,
            "routers": ordered_wifi,
        }

    async def fetch_adguard_status(self) -> Dict[str, Any]:
        if self.adguard is None:
            return {"configured": False}
        try:
            st = await self.run_blocking(self.adguard.get_status)
            return {"configured": True, "ok": True, **st}
        except Exception as e:
            return {"configured": True, "ok": False, "enabled": False, "error": str(e)}

    async def fetch_ats_status(self, force: bool = False, include_ip: bool = False) -> Dict[str, Any]:
        if self.ats is None or not self.ats.cfg.enabled:
            return {"configured": False}
        try:
            return await self.run_blocking(self.ats.get_miniapp_snapshot, force, include_ip)
        except Exception as e:
            return {"configured": True, "ok": False, "error": str(e)}

    async def fetch_ecoflow_status(self, force: bool = False) -> Dict[str, Any]:
        if self.ecoflow is None or not self.ecoflow.cfg.enabled:
            return {"configured": False}
        try:
            return await self.run_blocking(self.ecoflow.get_miniapp_snapshot, force)
        except Exception as e:
            return {
                "configured": True,
                "ok": False,
                "name": getattr(self.ecoflow.cfg, "name", "Delta2"),
                "error": str(e),
            }

    async def fetch_unifi_wlans(self, is_admin: bool, ssids: List[str]) -> Dict[str, Any]:
        if self.unifi is None:
            return {"configured": False}
        try:
            all_wlans = await self.run_blocking(self.unifi.get_wlans)
            owrt_ssids_low = {s.lower() for s in ssids}
            updated_wlans = []
            for w in all_wlans:
                wc = dict(w)
                if wc.get("is_guest") or wc.get("name", "").lower() in owrt_ssids_low:
                    wc["is_guest"] = True
                if is_admin or wc.get("is_guest"):
                    updated_wlans.append(wc)
            return {"configured": True, "ok": True, "wlans": updated_wlans}
        except Exception as e:
            return {"configured": True, "ok": False, "error": str(e), "wlans": []}

    async def fetch_home_sections(self, is_admin: bool, include_unifi_wlans: bool = True) -> Dict[str, Any]:
        wifi_data, adguard_data, ats_data, ecoflow_data = await asyncio.gather(
            self.fetch_wifi_status(),
            self.fetch_adguard_status(),
            self.fetch_ats_status(force=False, include_ip=is_admin),
            self.fetch_ecoflow_status(force=False),
        )
        out: Dict[str, Any] = {
            "wifi": wifi_data,
            "adguard": adguard_data,
            "ats": ats_data,
            "ecoflow": ecoflow_data,
        }
        if include_unifi_wlans and self.unifi is not None:
            out["unifi"] = await self.fetch_unifi_wlans(is_admin, wifi_data.get("ssids") or [])
        return out

    async def fetch_network_sections(self, ssids: Optional[List[str]] = None) -> Dict[str, Any]:
        routers_metrics: Dict[str, Any] = {}
        clients_by_mac: Dict[str, Dict[str, Any]] = {}

        async def _fetch_router_admin(rname: str, client: OpenWrtClient):
            try:
                metrics, clients = await asyncio.gather(
                    self.run_blocking(client.get_system_metrics),
                    self.run_blocking(client.get_connected_clients),
                )
                routers_metrics[rname] = {
                    "name": rname,
                    "ok": True,
                    "clients_count": sum(1 for c in clients if c.get("online")),
                    **metrics,
                }
                for c in clients:
                    mac = c["mac"].lower()
                    existing = clients_by_mac.get(mac)
                    if not existing or (c["online"] and not existing["online"]):
                        clients_by_mac[mac] = {
                            "hostname": c["hostname"],
                            "ip": c["ip"],
                            "mac": mac,
                            "online": c["online"],
                            "router": rname,
                        }
            except Exception as e:
                routers_metrics[rname] = {
                    "name": rname,
                    "ok": False,
                    "ip": client.cfg.ip,
                    "error": str(e),
                }

        async def _fetch_unifi_admin():
            if self.unifi is None:
                return {"configured": False}
            try:
                ov = await self.run_blocking(self.unifi.get_overview)
                return {"configured": True, "ok": True, **(ov or {})}
            except Exception as e:
                return {"configured": True, "ok": False, "error": str(e)}

        unifi_task = asyncio.create_task(_fetch_unifi_admin())
        await asyncio.gather(*[_fetch_router_admin(n, c) for n, c in self.router_clients.items()])
        unifi_ov = await unifi_task

        # Mark UniFi WLANs matching OpenWrt guest SSIDs as is_guest=True
        owrt_ssids_low = {s.lower() for s in (ssids or [])}
        if isinstance(unifi_ov, dict) and isinstance(unifi_ov.get("wlans"), list):
            for w in unifi_ov["wlans"]:
                if isinstance(w, dict) and w.get("name", "").lower() in owrt_ssids_low:
                    w["is_guest"] = True

        # Enrich WOL host online/IP detection from UniFi active clients telemetry, then drop raw list
        unifi_clients = (
            unifi_ov.pop("clients", [])
            if isinstance(unifi_ov, dict)
            else []
        ) or []
        for uc in unifi_clients:
            if not isinstance(uc, dict):
                continue
            mac = str(uc.get("mac") or "").lower()
            if not mac:
                continue
            existing = clients_by_mac.get(mac)
            if existing:
                existing["online"] = True
                if not existing.get("ip") and uc.get("ip"):
                    existing["ip"] = str(uc["ip"])
            else:
                clients_by_mac[mac] = {
                    "hostname": str(uc.get("hostname") or mac),
                    "ip": str(uc.get("ip") or "—"),
                    "mac": mac,
                    "online": True,
                    "router": "unifi",
                }

        wol_list = []
        for hname in sorted(self.wol_hosts.keys()):
            hcfg = self.wol_hosts[hname] or {}
            mac = (hcfg.get("mac") or "").strip().lower()
            matched = clients_by_mac.get(mac) if mac else None
            wol_list.append({
                "name": hname,
                "mac": mac,
                "broadcast_ip": hcfg.get("ip") or "255.255.255.255",
                "online": bool(matched and matched.get("online")),
                "detected_ip": matched.get("ip") if matched else None,
            })

        return {
            "routers": [routers_metrics[k] for k in sorted(routers_metrics.keys())],
            "wol_hosts": wol_list,
            "unifi": unifi_ov,
        }

    async def fetch_dtek_section(self) -> Dict[str, Any]:
        if self.dtek is None or not self.dtek.cfg.enabled:
            return {"configured": False}
        if not self.dtek.cfg.db_path and not self.dtek.is_available():
            return {"configured": False}
        try:
            st = await self.run_blocking(self.dtek.get_stats)
            return {"configured": True, "ok": True, **(st or {})}
        except Exception as e:
            return {"configured": True, "ok": False, "error": str(e)}

    def ats_notify_section(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Compact ATS alert settings for admins: sub (own subscription), ch ([chat, thread, static]), tok."""
        if self.ats_notify is None or self.ats is None or not self.ats.cfg.enabled:
            return None
        cfg = self.ats.cfg
        channels: List[List[Any]] = []
        if cfg.notify_chat_id:
            channels.append([cfg.notify_chat_id, cfg.notify_thread_id, 1])
        for c in self.ats_notify.list_channels():
            if [c["chat_id"], c.get("thread_id"), 1] not in channels:
                channels.append([c["chat_id"], c.get("thread_id"), 0])
        return {
            "sub": self.ats_notify.is_subscribed(user_id),
            "ch": channels,
            "tok": bool(cfg.notify_bot_token),
        }

    async def build_snapshot(
        self,
        user_id: int,
        first_name: str = "",
        last_name: str = "",
        username: str = "",
        scope: Optional[str] = None,
        bot_username: Optional[str] = None,
        include_rpc: bool = True,
    ) -> Dict[str, Any]:
        """
        Collect live status from OpenWrt routers, AdGuard, ATS, EcoFlow, UniFi, and DTEK
        filtered strictly by the user's role ('user' vs 'admin').
        """
        role = self.access.get_role(user_id)
        is_admin = role == "admin"
        is_authorized = role in ("admin", "user")

        snapshot: Dict[str, Any] = {
            "serverless": True,
            "ts": int(time.time()),
            "bot_username": self.bot_username if bot_username is None else bot_username,
            "user": {
                "user_id": user_id,
                "first_name": first_name,
                "last_name": last_name,
                "username": username,
                "role": role,
                "is_authorized": is_authorized,
                "is_admin": is_admin,
            },
        }

        if not is_authorized:
            return snapshot

        if include_rpc:
            user_rpc = (
                self.rpc_creds_provider(user_id)
                if self.rpc_creds_provider is not None
                else self.rpc_creds
            )
            if user_rpc:
                snapshot["rpc"] = user_rpc
        if scope:
            snapshot["scope"] = scope

        need_lightweight_unifi = (not is_admin) or (scope == "home")
        home_data = await self.fetch_home_sections(
            is_admin=is_admin,
            include_unifi_wlans=need_lightweight_unifi,
        )
        snapshot.update(home_data)

        if is_admin and scope != "home":
            ssids = (snapshot.get("wifi") or {}).get("ssids") or []
            net_data, dtek_data = await asyncio.gather(
                self.fetch_network_sections(ssids=ssids),
                self.fetch_dtek_section(),
            )
            snapshot.update(net_data)
            snapshot["dtek"] = dtek_data
            snapshot["admin_users"] = self.access.list_users()
            ats_notify = self.ats_notify_section(user_id)
            if ats_notify is not None:
                snapshot["ats_notify"] = ats_notify

        return snapshot

    # ---------------- Command Dispatch ----------------
    async def execute_command(
        self,
        user_id: int,
        payload: Dict[str, Any],
        source: str = "rpc",
    ) -> Dict[str, Any]:
        """
        Execute a Mini App command with unified RBAC, validation, and audit logging.
        Returns {'ok': bool, 'status_code': int, 'message': str, ...}.
        """
        if not isinstance(payload, dict):
            return {"ok": False, "status_code": 400, "message": "Invalid JSON payload", "error": "Invalid JSON payload"}

        role = self.access.get_role(user_id)
        if role not in ("admin", "user"):
            return {"ok": False, "status_code": 403, "message": "⛔ Нет доступа.", "error": "⛔ Нет доступа."}

        is_admin = role == "admin"
        action = str(payload.get("action") or "").strip()

        def _err(status: int, msg: str, **extra: Any) -> Dict[str, Any]:
            return {"ok": False, "status_code": status, "message": msg, "error": msg, **extra}

        def _ok(msg: str, **extra: Any) -> Dict[str, Any]:
            return {"ok": True, "status_code": 200, "message": msg, **extra}

        if action in ("", "get_state", "refresh_state"):
            return _ok("🔄 Состояние пульта обновлено.")

        if action == "ats_check":
            if self.ats is None or not self.ats.cfg.enabled:
                return _err(400, "⚠️ АВР не настроен.")
            try:
                raw = await self.run_blocking(self.ats.poll_sync, force=True)
                src = raw.get("active_source")
                total_w = (raw.get("totals") or {}).get("total_power_W")
                w_part = f" • {total_w} Вт" if total_w is not None else ""
                if src == "A":
                    extra = " (возвращен с УК на DTEK)" if raw.get("enforced_to_source_a") else ""
                    return _ok(f"🟢 АВР: Source A (DTEK){extra}{w_part}")
                if src == "B":
                    return _ok(f"🟡 АВР: Source B (Управ. компания){w_part}")
                return _ok("🔴 АВР и фазы ниже офлайн")
            except Exception as e:
                return _err(500, f"❌ Ошибка опроса АВР: {e}")

        if action == "ats_ev_dtek_only":
            if self.ats is None or not self.ats.cfg.enabled or self.ats.cfg.ev_charger is None:
                return _err(400, "⚠️ Зарядка авто не настроена.")
            wanted = payload.get("enabled")
            new_state = (not self.ats.is_ev_dtek_only()) if wanted is None else bool(wanted)
            self.ats.set_ev_dtek_only(new_state)
            if new_state:
                await self.run_blocking(self.ats.reconcile_ev_charger_sync)
            audit_log(user_id, role, source, "ats_ev_dtek_only", str(new_state), "ok")
            return _ok(
                "⚡ Зарядка авто: только от DTEK (вкл)."
                if new_state
                else "🔌 Зарядка авто: контроль DTEK отключён."
            )

        if action == "ats_ev_night_only":
            if self.ats is None or not self.ats.cfg.enabled or self.ats.cfg.ev_charger is None:
                return _err(400, "⚠️ Зарядка авто не настроена.")
            wanted = payload.get("enabled")
            new_state = (not self.ats.is_ev_night_only()) if wanted is None else bool(wanted)
            self.ats.set_ev_night_only(new_state)
            if new_state:
                await self.run_blocking(self.ats.reconcile_ev_charger_sync)
            audit_log(user_id, role, source, "ats_ev_night_only", str(new_state), "ok")
            return _ok(
                "🌙 Зарядка авто: только ночной тариф 23:00–07:00 (вкл)."
                if new_state
                else "☀️ Зарядка авто: ночной тариф отключён."
            )

        if action in ("ats_notify_toggle", "ats_channel_add", "ats_channel_del"):
            if not is_admin:
                return _err(403, "⛔ Только для администраторов.")
            if self.ats_notify is None or self.ats is None or not self.ats.cfg.enabled:
                return _err(400, "⚠️ АВР не настроен.")
            if action == "ats_notify_toggle":
                wanted = payload.get("subscribed")
                new_state = (not self.ats_notify.is_subscribed(user_id)) if wanted is None else bool(wanted)
                self.ats_notify.set_subscribed(user_id, new_state)
                audit_log(user_id, role, source, "ats_subscribe", str(new_state), "ok")
                return _ok("🔔 Уведомления АВР включены." if new_state else "🔕 Уведомления АВР выключены.")
            raw_chat = payload.get("chat_id")
            raw_thread = payload.get("thread_id")
            parsed = parse_channel(f"{raw_chat if raw_chat is not None else ''} {raw_thread or ''}".strip())
            if parsed is None:
                return _err(400, "⚠️ Некорректный chat_id или thread_id.")
            chat_id, thread_id = parsed
            if action == "ats_channel_add":
                added = self.ats_notify.add_channel(chat_id, thread_id)
                audit_log(user_id, role, source, "ats_chan_add", chat_id, "ok" if added else "dup")
                return _ok("✅ Канал добавлен." if added else "⚠️ Такой канал уже есть.")
            removed = self.ats_notify.remove_channel_by(chat_id, thread_id)
            audit_log(user_id, role, source, "ats_chan_del", chat_id, "ok" if removed else "not_found")
            if removed:
                return _ok("🗑️ Канал удалён.")
            return _err(404, "⚠️ Канал не найден (канал из settings.yaml удаляется только в конфиге).")

        if action == "ecoflow_check":
            if self.ecoflow is None or not self.ecoflow.cfg.enabled:
                return _err(400, "⚠️ Delta2 (EcoFlow) не настроена.")
            try:
                data = await self.run_blocking(self.ecoflow.fetch_sync, force=True)
                soc = data.get("soc")
                soc_str = f"{soc:g}%" if soc is not None else "—"
                in_w = data.get("in_w") if data.get("in_w") is not None else "—"
                out_w = data.get("out_w") if data.get("out_w") is not None else "—"
                return _ok(f"🔋 {data.get('name', 'Delta2')}: {soc_str} • Вход {in_w} Вт / Выход {out_w} Вт")
            except Exception as e:
                return _err(500, f"❌ Ошибка опроса Delta2: {e}")

        # 1. Guest Wi-Fi Toggle (allowed for 'user' and 'admin')
        if action == "wifi_toggle":
            mode = str(payload.get("mode") or "off").lower()
            target_router = str(payload.get("router") or "all")
            if mode not in ("on", "off"):
                return _err(400, "⚠️ Некорректный режим Wi-Fi.")
            if target_router not in ("all", "openwrt", "unifi") and target_router not in self.router_clients:
                return _err(404, f"⚠️ Роутер '{target_router}' не найден.")

            errors: List[str] = []
            toggled_parts: List[str] = []

            async def _toggle_owrt(rname: str, client: OpenWrtClient):
                try:
                    await self.run_blocking(client.toggle_guest_wifi, mode)
                    toggled_parts.append(f"OpenWrt ({rname})")
                except Exception as e:
                    errors.append(f"OpenWrt {rname}: {e}")

            async def _toggle_unifi():
                try:
                    count = await self.run_blocking(self.unifi.toggle_guest_wlans, mode == "on")
                    if count > 0:
                        toggled_parts.append("UniFi Guest")
                except Exception as e:
                    errors.append(f"UniFi: {e}")

            coros = []
            if target_router != "unifi":
                targets = (
                    {target_router: self.router_clients[target_router]}
                    if target_router not in ("all", "openwrt")
                    else self.router_clients
                )
                for rname, client in targets.items():
                    coros.append(_toggle_owrt(rname, client))

            if target_router in ("all", "unifi") and self.unifi is not None:
                coros.append(_toggle_unifi())

            if coros:
                await asyncio.gather(*coros)

            label = "ВКЛЮЧЕН ✅" if mode == "on" else "ВЫКЛЮЧЕН 🌙"
            scope = " + ".join(toggled_parts) if toggled_parts else target_router
            audit_log(
                user_id,
                role,
                source,
                "wifi_toggle",
                f"{target_router}:{mode}",
                "partial_err" if errors else "ok",
            )
            if errors:
                return _err(
                    500,
                    f"⚠️ Гостевой Wi-Fi {label} ({scope}), но с ошибками:\n" + "\n".join(errors),
                    errors=errors,
                )
            return _ok(f"📶 Гостевой Wi-Fi {label} ({scope}).", errors=[])

        # 2. AdGuard Toggle (allowed for 'user' and 'admin')
        if action == "adguard_toggle":
            if self.adguard is None:
                return _err(400, "⚠️ AdGuard Home не настроен в settings.yaml.")
            enabled = bool(payload.get("enabled", True))
            raw_mins = payload.get("duration_minutes")
            duration_ms: Optional[int] = None
            if not enabled:
                if raw_mins is not None and raw_mins != "":
                    parsed_mins = parse_int(raw_mins, min_val=1, max_val=10080)
                    if parsed_mins is None:
                        return _err(400, "⚠️ Некорректная длительность паузы AdGuard (от 1 до 10080 мин).")
                    duration_ms = parsed_mins * 60 * 1000
                else:
                    duration_ms = self.adguard_default_duration_ms
            try:
                await self.run_blocking(self.adguard.set_protection, enabled, duration_ms)
                audit_log(
                    user_id,
                    role,
                    source,
                    "adguard_toggle",
                    "on" if enabled else f"off:{duration_ms}ms",
                    "ok",
                )
                if enabled:
                    return _ok("🛡️ Защита AdGuard Home ВКЛЮЧЕНА ✅")
                mins = int((duration_ms or 0) / 60000)
                return _ok(f"⏸️ Защита AdGuard Home приостановлена на {mins} мин.")
            except AdGuardError as e:
                audit_log(user_id, role, source, "adguard_toggle", str(enabled), "err")
                return _err(500, f"❌ Ошибка AdGuard: {e}")

        # 2b. UniFi WLAN Toggle (allowed for 'admin', or for 'user' if WLAN is marked is_guest)
        if action == "unifi_wlan_toggle":
            if self.unifi is None:
                return _err(400, "⚠️ UniFi Controller не настроен в settings.yaml.")
            wlan_id = validate_safe_id(payload.get("wlan_id"))
            if not wlan_id:
                return _err(400, "⚠️ Некорректный идентификатор сети UniFi.")
            wlan_name = sanitize_hostname(payload.get("name")) or wlan_id
            enabled = bool(payload.get("enabled", True))
            try:
                if not is_admin:
                    wlans = await self.run_blocking(self.unifi.get_wlans)
                    matched = next((w for w in wlans if w["id"] == wlan_id), None)
                    if not matched or not matched.get("is_guest"):
                        audit_log(user_id, role, source, "unifi_wlan_toggle", wlan_id, "denied")
                        return _err(403, "⛔ Обычным пользователям разрешено управлять только гостевыми сетями UniFi.")
                await self.run_blocking(self.unifi.toggle_wlan, wlan_id, enabled)
                audit_log(user_id, role, source, "unifi_wlan_toggle", f"{wlan_id}:{enabled}", "ok")
                state_str = "ВКЛЮЧЕНА ✅" if enabled else "ВЫКЛЮЧЕНА 🌙"
                return _ok(f"🛜 Сеть UniFi «{wlan_name}» {state_str}.")
            except UniFiError as e:
                audit_log(user_id, role, source, "unifi_wlan_toggle", wlan_id, "err")
                return _err(500, f"❌ Ошибка UniFi WLAN: {e}")

        # ---------------- Admin-Only Actions ----------------
        if not is_admin:
            audit_log(user_id, role, source, action or "unknown", "-", "denied")
            return _err(403, "⛔ Это действие доступно только администраторам.")

        # 2c. UniFi Admin Actions (Restart AP/Switch, LED toggle, PoE cycle)
        if action.startswith("unifi_"):
            if self.unifi is None:
                return _err(400, "⚠️ UniFi Controller не настроен в settings.yaml.")
            try:
                if action == "unifi_device_restart":
                    mac = normalize_mac(payload.get("mac"), reject_zero=True)
                    if not mac:
                        return _err(400, "⚠️ Некорректный MAC-адрес устройства.")
                    dname = sanitize_hostname(payload.get("name")) or mac
                    await self.run_blocking(self.unifi.restart_device, mac)
                    audit_log(user_id, role, source, action, mac, "ok")
                    return _ok(f"🔄 Перезагрузка точки/устройства UniFi «{dname}» запущена.")
                if action == "unifi_device_led":
                    dev_id = validate_safe_id(payload.get("device_id"))
                    if not dev_id:
                        return _err(400, "⚠️ Некорректный идентификатор устройства UniFi.")
                    mode = str(payload.get("mode") or "default").lower()
                    if mode not in ("on", "off", "default"):
                        return _err(400, "⚠️ Некорректный режим LED.")
                    dname = sanitize_hostname(payload.get("name")) or dev_id
                    await self.run_blocking(self.unifi.set_device_led, dev_id, mode)
                    audit_log(user_id, role, source, action, f"{dev_id}:{mode}", "ok")
                    return _ok(f"💡 Индикатор LED на «{dname}» переключен в режим: {mode.upper()}.")
                if action == "unifi_poe_cycle":
                    mac = normalize_mac(payload.get("mac"), reject_zero=True)
                    if not mac:
                        return _err(400, "⚠️ Некорректный MAC-адрес свитча.")
                    port_idx = parse_int(payload.get("port_idx"), min_val=1, max_val=64)
                    if port_idx is None:
                        return _err(400, "⚠️ Некорректный номер PoE-порта (ожидается 1–64).")
                    pname = sanitize_hostname(payload.get("name")) or f"Port {port_idx}"
                    await self.run_blocking(self.unifi.power_cycle_poe_port, mac, port_idx)
                    audit_log(user_id, role, source, action, f"{mac}:{port_idx}", "ok")
                    return _ok(f"⚡ Перезагрузка питания PoE запущена на порту «{pname}».")
            except Exception as e:
                audit_log(user_id, role, source, action, "-", "err")
                return _err(500, f"❌ Ошибка UniFi: {e}")

        # 3. Wake-on-LAN
        if action == "wol_wake":
            host_name = str(payload.get("host") or "").strip()
            host_cfg = self.wol_hosts.get(host_name)
            if not host_cfg:
                return _err(404, f"⚠️ Хост '{host_name}' не найден или не задан MAC.")
            clean_mac = normalize_mac(host_cfg.get("mac"), reject_zero=True)
            if not clean_mac:
                return _err(400, f"⚠️ Некорректный MAC для хоста '{host_name}'.")
            ip_broadcast = host_cfg.get("ip") or "255.255.255.255"
            try:
                await self.run_blocking(send_magic_packet, clean_mac, ip_address=ip_broadcast)
                audit_log(user_id, role, source, "wol_wake", f"{host_name}:{clean_mac}", "ok")
                return _ok(f"⚡ Magic Packet отправлен на {host_name} ({clean_mac}).")
            except Exception as e:
                audit_log(user_id, role, source, "wol_wake", host_name, "err")
                return _err(500, f"❌ Ошибка WOL для {host_name}: {e}")

        # 4. Router Reboot
        if action == "router_reboot":
            rname = str(payload.get("router") or "").strip()
            client = self.router_clients.get(rname)
            if not client:
                return _err(404, f"⚠️ Роутер '{rname}' не найден.")
            try:
                await self.run_blocking(client.reboot)
                audit_log(user_id, role, source, "router_reboot", rname, "ok")
                return _ok(f"🔄 Команда перезагрузки отправлена на роутер {rname}.")
            except OpenWrtError as e:
                audit_log(user_id, role, source, "router_reboot", rname, "err")
                return _err(500, f"❌ Не удалось перезагрузить {rname}: {e}")

        # 5. Whitelist User Add / Remove
        if action == "user_add":
            raw_target = (
                payload.get("target_user_id")
                if payload.get("target_user_id") is not None
                else payload.get("user_id")
            )
            target_uid = parse_int(raw_target, min_val=1)
            if target_uid is None:
                return _err(400, "⚠️ Некорректный Telegram ID.")
            self.access.add_user(target_uid)
            audit_log(user_id, role, source, "user_add", str(target_uid), "ok")
            return _ok(f"✅ Пользователь {target_uid} добавлен в белый список.", users=self.access.list_users())

        if action == "user_remove":
            raw_target = (
                payload.get("target_user_id")
                if payload.get("target_user_id") is not None
                else payload.get("user_id")
            )
            target_uid = parse_int(raw_target, min_val=1)
            if target_uid is None:
                return _err(400, "⚠️ Некорректный Telegram ID.")
            if target_uid in self.access.admin_user_ids and target_uid not in self.access.whitelisted_users:
                return _err(
                    400,
                    f"⚠️ Пользователь {target_uid} задан в settings.yaml (admin_user_ids) и не может быть удалён через файл whitelist.",
                )
            removed = self.access.remove_user(target_uid)
            audit_log(user_id, role, source, "user_remove", str(target_uid), "ok" if removed else "not_found")
            if removed:
                return _ok(f"🗑️ Пользователь {target_uid} удалён из белого списка.", users=self.access.list_users())
            return _err(404, f"⚠️ Пользователь {target_uid} не найден в файле белого списка.", users=self.access.list_users())

        return _err(400, f"⚠️ Неизвестная команда: {action}")
