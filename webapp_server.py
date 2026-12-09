import asyncio
import json
import logging
import mimetypes
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs

from adguard_client import AdGuardClient
from ats_client import AtsClient
from auth import AccessManager, AuthUser, verify_telegram_init_data
from control_plane import ControlPlane
from dtek_client import DtekClient
from ecoflow_client import EcoflowClient
from openwrt_client import OpenWrtClient
from unifi_client import UniFiClient

log = logging.getLogger("webapp")

WEBAPP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webapp")
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class WebAppServer:
    """
    Lightweight, zero-extra-dependency async HTTP & REST API server for Telegram Mini Apps.
    Delegates command execution and snapshot aggregation to ControlPlane.
    """

    def __init__(
        self,
        bot_token: str,
        access_manager: AccessManager,
        router_clients: Dict[str, OpenWrtClient],
        adguard_client: Optional[AdGuardClient],
        adguard_default_duration_ms: int,
        wol_hosts: Dict[str, Dict[str, str]],
        executor: ThreadPoolExecutor,
        host: str = "127.0.0.1",
        port: int = 8080,
        dev_mode: bool = False,
        dev_user_id: Optional[int] = None,
        ats_client: Optional[AtsClient] = None,
        ecoflow_client: Optional[EcoflowClient] = None,
        unifi_client: Optional[UniFiClient] = None,
        dtek_client: Optional[DtekClient] = None,
        control_plane: Optional[ControlPlane] = None,
        allowed_origins: Optional[List[str]] = None,
    ):
        self.bot_token = bot_token
        self.access = access_manager
        self.router_clients = router_clients
        self.adguard = adguard_client
        self.adguard_default_duration_ms = adguard_default_duration_ms
        self.wol_hosts = wol_hosts or {}
        self.executor = executor
        self.host = host
        self.port = port
        self.dev_mode = dev_mode
        self.dev_user_id = dev_user_id
        self.allowed_origins: List[str] = [
            o.strip().rstrip("/")
            for o in (allowed_origins or [])
            if isinstance(o, str) and o.strip() and o.strip() != "*"
        ]
        if self.dev_mode and self.host.strip().lower() not in LOOPBACK_HOSTS:
            raise ValueError(
                f"Refusing to enable WebAppServer dev_mode on non-loopback host {self.host!r}"
            )
        self.ats = ats_client
        self.ecoflow = ecoflow_client
        self.unifi = unifi_client
        self.dtek = dtek_client
        self.control_plane = control_plane or ControlPlane(
            access=access_manager,
            router_clients=router_clients,
            adguard=adguard_client,
            adguard_default_duration_ms=adguard_default_duration_ms,
            wol_hosts=self.wol_hosts,
            executor=executor,
            unifi=unifi_client,
            dtek=dtek_client,
            ats=ats_client,
            ecoflow=ecoflow_client,
        )
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> None:
        if self.dev_mode and self.host.strip().lower() not in LOOPBACK_HOSTS:
            raise ValueError(
                f"Refusing to enable WebAppServer dev_mode on non-loopback host {self.host!r}"
            )
        self._server = await asyncio.start_server(
            self._handle_connection, host=self.host, port=self.port
        )
        log.info(
            "Telegram Mini App HTTP server listening on http://%s:%d (dev_mode=%s)",
            self.host,
            self.port,
            self.dev_mode,
        )

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    # ---------------- HTTP Protocol Handler ----------------
    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            request_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not request_line:
                return
            parts = request_line.decode("utf-8", errors="replace").strip().split(" ")
            if len(parts) < 2:
                return
            method, raw_target = parts[0].upper(), parts[1]

            headers: Dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
                decoded = line.decode("utf-8", errors="replace").strip()
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            content_length = int(headers.get("content-length", "0") or "0")
            body_bytes = b""
            if 0 < content_length <= 1024 * 256:
                body_bytes = await asyncio.wait_for(
                    reader.readexactly(content_length), timeout=10.0
                )

            parsed_url = urlparse(raw_target)
            path = parsed_url.path
            query = parse_qs(parsed_url.query)
            cors_origin = self._resolve_cors_origin(headers)

            if method == "OPTIONS":
                if headers.get("origin") and not cors_origin and not self._is_origin_allowed_for_mutation(headers):
                    await self._send_response(writer, 403, b"", "text/plain")
                else:
                    await self._send_response(
                        writer, 204, b"", "text/plain", cors_origin=cors_origin
                    )
                return

            status, content, content_type = await self._route_request(
                method, path, query, headers, body_bytes
            )
            await self._send_response(
                writer, status, content, content_type, cors_origin=cors_origin
            )
        except Exception as e:
            log.debug("HTTP connection error: %s", e)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _resolve_cors_origin(self, headers: Dict[str, str]) -> str:
        origin = headers.get("origin", "").strip().rstrip("/")
        if origin and origin in self.allowed_origins:
            return origin
        return ""

    def _is_origin_allowed_for_mutation(self, headers: Dict[str, str]) -> bool:
        origin = headers.get("origin", "").strip().rstrip("/")
        if not origin:
            return True
        if origin in self.allowed_origins:
            return True
        host_hdr = headers.get("host", "").strip()
        if host_hdr and origin in (f"http://{host_hdr}", f"https://{host_hdr}"):
            return True
        return False

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        body: bytes,
        content_type: str = "application/json; charset=utf-8",
        cors_origin: str = "",
    ) -> None:
        reason = {
            200: "OK",
            204: "No Content",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            415: "Unsupported Media Type",
            500: "Internal Server Error",
        }.get(status, "OK")
        header_lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
        ]
        if cors_origin:
            header_lines.extend(
                [
                    f"Access-Control-Allow-Origin: {cors_origin}",
                    "Vary: Origin",
                    "Access-Control-Allow-Headers: Content-Type, X-Telegram-Init-Data, Authorization",
                    "Access-Control-Allow-Methods: GET, POST, OPTIONS",
                ]
            )
        header_lines.extend(
            [
                "Cache-Control: no-store",
                "Connection: close",
                "",
                "",
            ]
        )
        writer.write("\r\n".join(header_lines).encode("utf-8") + body)
        await writer.drain()

    def _json_response(self, status: int, payload: Dict[str, Any]) -> Tuple[int, bytes, str]:
        return (
            status,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    # ---------------- Authentication Helper ----------------
    def _authenticate(self, headers: Dict[str, str], query: Dict[str, list]) -> Optional[AuthUser]:
        init_data = headers.get("x-telegram-init-data", "").strip()
        if not init_data:
            auth_hdr = headers.get("authorization", "").strip()
            if auth_hdr.lower().startswith("tma "):
                init_data = auth_hdr[4:].strip()
        if not init_data and "initData" in query:
            init_data = query["initData"][0]

        if init_data:
            tg_user = verify_telegram_init_data(init_data, self.bot_token)
            if not tg_user:
                return None
            uid = int(tg_user["id"])
            role = self.access.get_role(uid)
            return AuthUser(
                user_id=uid,
                first_name=str(tg_user.get("first_name") or ""),
                last_name=str(tg_user.get("last_name") or ""),
                username=str(tg_user.get("username") or ""),
                role=role,
            )

        if self.dev_mode:
            dev_uid = self.dev_user_id
            if dev_uid is None:
                if self.access.admin_user_ids:
                    dev_uid = sorted(self.access.admin_user_ids)[0]
                elif self.access.whitelisted_users:
                    dev_uid = sorted(self.access.whitelisted_users)[0]
                else:
                    dev_uid = 100000001
            role = self.access.get_role(dev_uid)
            if role == "unauthorized" and not self.access.admin_user_ids:
                role = "admin"
            return AuthUser(
                user_id=dev_uid,
                first_name="Dev",
                last_name="Admin",
                username="dev_mode",
                role=role,
            )

        return None

    # ---------------- Router & Static Serving ----------------
    async def _route_request(
        self,
        method: str,
        path: str,
        query: Dict[str, list],
        headers: Dict[str, str],
        body_bytes: bytes,
    ) -> Tuple[int, bytes, str]:
        # Static & Entry routes for the Mini App
        if method == "GET" and path in ("/", "/app", "/home", "/network", "/unifi", "/dtek", "/admin", "/index.html"):
            return self._serve_static_file("index.html")

        if method == "GET" and path in ("/styles.css", "/app.js"):
            return self._serve_static_file(path.lstrip("/"))

        if method == "GET" and path.startswith("/js/"):
            return self._serve_static_file(path.lstrip("/"))

        if method == "GET" and path.startswith("/static/"):
            rel_path = path[len("/static/"):]
            return self._serve_static_file(rel_path)

        # Health check endpoint
        if method == "GET" and path == "/api/health":
            return self._json_response(200, {"ok": True})

        # All other /api/* endpoints require Telegram WebApp authentication
        if path.startswith("/api/"):
            if method == "POST":
                if not self._is_origin_allowed_for_mutation(headers):
                    return self._json_response(
                        403, {"ok": False, "error": "Cross-origin POST forbidden"}
                    )
                ctype = headers.get("content-type", "").split(";", 1)[0].strip().lower()
                if ctype != "application/json":
                    return self._json_response(
                        415, {"ok": False, "error": "Content-Type must be application/json"}
                    )

            user = self._authenticate(headers, query)
            if user is None:
                return self._json_response(
                    401,
                    {
                        "ok": False,
                        "error": "Не удалось проверить подпись Telegram Mini App (initData). Откройте приложение внутри Telegram.",
                    },
                )

            body: Dict[str, Any] = {}
            if body_bytes:
                try:
                    parsed = json.loads(body_bytes.decode("utf-8"))
                except ValueError:
                    return self._json_response(400, {"ok": False, "error": "Invalid JSON body"})
                if not isinstance(parsed, dict):
                    return self._json_response(400, {"ok": False, "error": "JSON body must be an object"})
                body = parsed

            return await self._handle_api(method, path, user, body)

        return self._json_response(404, {"ok": False, "error": "Not found"})

    def _serve_static_file(self, filename: str) -> Tuple[int, bytes, str]:
        safe_name = os.path.normpath(filename).lstrip(os.sep)
        full_path = os.path.join(WEBAPP_DIR, safe_name)
        if not os.path.abspath(full_path).startswith(os.path.abspath(WEBAPP_DIR)):
            return self._json_response(403, {"ok": False, "error": "Forbidden"})
        if not os.path.isfile(full_path):
            return self._json_response(404, {"ok": False, "error": f"File {safe_name} not found"})

        if full_path.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif full_path.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        else:
            ctype, _ = mimetypes.guess_type(full_path)
            if not ctype:
                ctype = "application/octet-stream"
            if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
                ctype += "; charset=utf-8"

        with open(full_path, "rb") as f:
            data = f.read()
        return 200, data, ctype

    # ---------------- API Business Logic ----------------
    async def _handle_api(
        self, method: str, path: str, user: AuthUser, body: Dict[str, Any]
    ) -> Tuple[int, bytes, str]:
        # 1. /api/me - accessible even to unauthorized users so they can see their Telegram ID
        if method == "GET" and path == "/api/me":
            apps = []
            if user.is_authorized:
                apps.append({
                    "id": "home",
                    "title": "Домашний пульт",
                    "subtitle": "Питание, Wi-Fi и защита AdGuard",
                    "icon": "home",
                })
            if user.is_admin:
                apps.append({
                    "id": "network",
                    "title": "Сеть и WOL",
                    "subtitle": "Роутеры OpenWrt, WOL и UniFi",
                    "icon": "network",
                })
                if self.control_plane.is_dtek_enabled_for_menu():
                    apps.append({
                        "id": "dtek",
                        "title": "Статистика ДТЕК-бота",
                        "subtitle": "Пользователи, нажатия, очереди",
                        "icon": "dtek",
                    })
                apps.append({
                    "id": "admin",
                    "title": "Доступ и Система",
                    "subtitle": "Управление белым списком",
                    "icon": "shield",
                })
            return self._json_response(
                200,
                {
                    "ok": True,
                    "user": user.to_dict(),
                    "apps": apps,
                },
            )

        if not user.is_authorized:
            return self._json_response(
                403,
                {
                    "ok": False,
                    "error": f"Нет доступа. Ваш Telegram ID: {user.user_id}",
                    "user": user.to_dict(),
                },
            )

        # Unified RPC-style endpoint for Local Server Mode
        if method == "POST" and path == "/api/rpc":
            action = str(body.get("action") or "")
            res = {"ok": True, "status_code": 200, "message": ""}
            if action and action != "get_state":
                res = await self.control_plane.execute_command(user.user_id, body, source="http_rpc")
            home_actions = {"wifi_toggle", "adguard_toggle", "ats_check", "ats_ev_dtek_only", "ats_ev_night_only", "ecoflow_check"}
            snap_scope = (
                "home"
                if action in home_actions or (action == "refresh_state" and body.get("tab") == "home")
                else None
            )
            snapshot = await self.control_plane.build_snapshot(
                user_id=user.user_id,
                first_name=user.first_name,
                last_name=user.last_name,
                username=user.username,
                scope=snap_scope,
                include_rpc=False,
            )
            snapshot["serverless"] = False
            status_code = int(res.get("status_code") or (200 if res.get("ok") else 500))
            return self._json_response(
                status_code,
                {
                    "ok": bool(res.get("ok")),
                    "message": res.get("message", ""),
                    "error": res.get("error"),
                    "snapshot": snapshot,
                },
            )

        # 2. Home App endpoints
        if method == "GET" and path == "/api/home":
            sections = await self.control_plane.fetch_home_sections(
                is_admin=user.is_admin,
                include_unifi_wlans=True,
            )
            return self._json_response(200, {"ok": True, **sections})

        if method == "POST" and path == "/api/ats/check":
            res = await self.control_plane.execute_command(
                user.user_id, {"action": "ats_check"}, source="http"
            )
            if not res["ok"]:
                return self._json_response(
                    int(res.get("status_code") or 500),
                    {"ok": False, "error": res.get("error") or res["message"]},
                )
            ats_data = await self.control_plane.fetch_ats_status(force=False, include_ip=user.is_admin)
            return self._json_response(200, {"ok": ats_data.get("ok", False), "ats": ats_data, "message": res["message"]})

        if method == "POST" and path == "/api/ecoflow/check":
            res = await self.control_plane.execute_command(
                user.user_id, {"action": "ecoflow_check"}, source="http"
            )
            if not res["ok"]:
                return self._json_response(
                    int(res.get("status_code") or 500),
                    {"ok": False, "error": res.get("error") or res["message"]},
                )
            ef_data = await self.control_plane.fetch_ecoflow_status(force=False)
            return self._json_response(200, {"ok": ef_data.get("ok", False), "ecoflow": ef_data, "message": res["message"]})

        if method == "POST" and path == "/api/wifi/toggle":
            mode = str(body.get("action") or body.get("mode") or "").lower()
            target_router = str(body.get("router") or "all")
            res = await self.control_plane.execute_command(
                user.user_id,
                {"action": "wifi_toggle", "mode": mode, "router": target_router},
                source="http",
            )
            if res["status_code"] in (400, 404):
                return self._json_response(res["status_code"], {"ok": False, "error": res["message"]})
            wifi_data = await self.control_plane.fetch_wifi_status()
            return self._json_response(
                200,
                {
                    "ok": bool(res["ok"]),
                    "errors": res.get("errors", []),
                    "message": res.get("message", ""),
                    "wifi": wifi_data,
                },
            )

        if method == "POST" and path == "/api/adguard/toggle":
            res = await self.control_plane.execute_command(
                user.user_id,
                {
                    "action": "adguard_toggle",
                    "enabled": body.get("enabled", True),
                    "duration_minutes": body.get("duration_minutes"),
                },
                source="http",
            )
            if not res["ok"]:
                return self._json_response(res["status_code"], {"ok": False, "error": res["message"]})
            adguard_data = await self.control_plane.fetch_adguard_status()
            return self._json_response(200, {"ok": True, "adguard": adguard_data, "message": res["message"]})

        # ---------------- Admin-Only Endpoints ----------------
        if not user.is_admin:
            return self._json_response(
                403,
                {"ok": False, "error": "Это действие доступно только администраторам."},
            )

        if method == "GET" and path == "/api/network":
            wifi_data = await self.control_plane.fetch_wifi_status()
            network_data = await self.control_plane.fetch_network_sections(
                ssids=wifi_data.get("ssids") or []
            )
            return self._json_response(200, {"ok": True, **network_data})

        if method == "GET" and path == "/api/dtek":
            dtek_data = await self.control_plane.fetch_dtek_section()
            return self._json_response(200, {"ok": True, "dtek": dtek_data})

        if method == "POST" and path == "/api/wol/wake":
            res = await self.control_plane.execute_command(
                user.user_id,
                {"action": "wol_wake", "host": body.get("host")},
                source="http",
            )
            return self._json_response(res["status_code"], {"ok": res["ok"], "message": res["message"], "error": res.get("error")})

        if method == "POST" and path == "/api/routers/reboot":
            res = await self.control_plane.execute_command(
                user.user_id,
                {"action": "router_reboot", "router": body.get("router")},
                source="http",
            )
            return self._json_response(res["status_code"], {"ok": res["ok"], "message": res["message"], "error": res.get("error")})

        if method == "GET" and path == "/api/admin/users":
            return self._json_response(
                200,
                {"ok": True, "users": self.access.list_users()},
            )

        if method == "POST" and path == "/api/admin/users":
            sub_action = str(body.get("action") or "").lower()
            if sub_action not in ("add", "remove"):
                return self._json_response(400, {"ok": False, "error": "action must be 'add' or 'remove'"})
            cmd_action = "user_add" if sub_action == "add" else "user_remove"
            res = await self.control_plane.execute_command(
                user.user_id,
                {"action": cmd_action, "user_id": body.get("user_id")},
                source="http",
            )
            payload: Dict[str, Any] = {
                "ok": res["ok"],
                "message": res["message"],
                "users": res.get("users", self.access.list_users()),
            }
            if not res["ok"]:
                payload["error"] = res.get("error") or res["message"]
            return self._json_response(res["status_code"], payload)

        return self._json_response(404, {"ok": False, "error": f"Unknown API endpoint: {method} {path}"})
