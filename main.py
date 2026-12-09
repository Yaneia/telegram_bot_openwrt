#!/usr/bin/env python3
import argparse
import asyncio
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union
import yaml

from wakeonlan import send_magic_packet

from adguard_client import AdGuardClient, AdGuardConfig, AdGuardError
from ats_client import AtsClient, build_ats_config_from_settings_or_env
from ats_notify_store import AtsNotifyStore, parse_channel
from auth import AccessManager, verify_telegram_init_data
from codec_utils import audit_log, parse_int, parse_verify_tls
from control_plane import ControlPlane
from dtek_client import DtekClient, DtekConfig
from ecoflow_client import EcoflowClient, build_ecoflow_config
from openwrt_client import OpenWrtClient, RouterConfig, OpenWrtError
from rpc_bridge import DEFAULT_RELAY_BASE, ServerlessRpcBridge, derive_rpc_credentials
from state_codec import encode_combined_snapshot_with_budget, verify_action_token
from unifi_client import UniFiClient, UniFiConfig
from webapp_server import WebAppServer

# ---------------- Logging ----------------
logging.basicConfig(
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
    level=logging.INFO,
)
log = logging.getLogger("bot")

_TOKEN_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]{20,}")


class _RedactTokenFilter(logging.Filter):
    """Hide Telegram bot tokens that httpx puts into request URLs."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
            if _TOKEN_RE.search(msg):
                record.msg = _TOKEN_RE.sub("bot<redacted>", msg)
                record.args = ()
        except Exception:
            pass
        return True

for _h in logging.getLogger().handlers:
    _h.addFilter(_RedactTokenFilter())


def setup_file_logging(cfg: Optional[Dict[str, Any]], base_dir: str) -> Optional[str]:
    """
    Rotating file log. Controlled by `logging:` in settings.yaml:
      enabled (default true), dir (default <base_dir>/log), level (default INFO),
      max_bytes (default 1 MiB), backup_count (default 3).
    Returns the log file path, or None when disabled / not possible.
    """
    cfg = cfg if isinstance(cfg, dict) else {}
    root = logging.getLogger()
    for h in list(root.handlers):
        if getattr(h, "_bot_file_handler", False):
            root.removeHandler(h)
            h.close()
    if cfg.get("enabled", True) is False:
        return None
    log_dir = str(cfg.get("dir") or os.path.join(base_dir, "log"))
    if not os.path.isabs(log_dir):
        log_dir = os.path.join(base_dir, log_dir)
    try:
        os.makedirs(log_dir, exist_ok=True)
        path = os.path.join(log_dir, "bot.log")
        handler = RotatingFileHandler(
            path,
            maxBytes=max(64 * 1024, int(cfg.get("max_bytes", 1024 * 1024))),
            backupCount=max(0, int(cfg.get("backup_count", 3))),
            encoding="utf-8",
        )
    except Exception as exc:
        log.warning("File logging disabled (cannot open log dir): %s", exc)
        return None
    handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)-7s | %(name)s | %(message)s")
    )
    handler.setLevel(getattr(logging, str(cfg.get("level", "INFO")).upper(), logging.INFO))
    handler.addFilter(_RedactTokenFilter())
    handler._bot_file_handler = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    # Root defaults to WARNING when no basicConfig ran; ensure records reach the handler.
    if root.level == logging.NOTSET or root.level > handler.level:
        root.setLevel(handler.level)
    log.info("File logging enabled: %s", path)
    return path

# ---------------- Paths & Settings ----------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WHITELIST_FILE = os.path.join(BASE_DIR, "whitelisted_users.txt")
SETTINGS_FILE = os.path.join(BASE_DIR, "settings.yaml")


def load_settings(settings_path: str = SETTINGS_FILE) -> Dict[str, Any]:
    if not os.path.exists(settings_path):
        raise RuntimeError(f"settings.yaml not found at {settings_path}")
    with open(settings_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    required = ["bot_token", "routers"]
    for k in required:
        if k not in data:
            raise RuntimeError(f"settings.yaml missing '{k}'")

    routers = data.get("routers") or {}
    if not isinstance(routers, dict) or not routers:
        raise RuntimeError("settings.yaml 'routers' must be a non-empty mapping")
    for name, rcfg in routers.items():
        for field in ("ip", "password"):
            if not rcfg.get(field):
                raise RuntimeError(f"settings.yaml router '{name}' is missing '{field}'")

    data.setdefault("wake_on_lan_hosts", {})
    data.setdefault("admin_user_ids", [])
    data.setdefault("webapp", {})
    return data


@dataclass
class BotRuntime:
    settings: Dict[str, Any]
    base_dir: str
    bot_token: str
    admin_user_ids: Set[int]
    wake_on_lan_hosts: Dict[str, Dict[str, str]]
    access_manager: AccessManager
    router_clients: Dict[str, OpenWrtClient]
    adguard: Optional[AdGuardClient]
    adguard_default_duration_ms: int
    unifi: Optional[UniFiClient]
    dtek: Optional[DtekClient]
    ats: Optional[AtsClient]
    ecoflow: Optional[EcoflowClient]
    webapp_static_url: str
    webapp_local_server_enabled: bool
    webapp_host: str
    webapp_port: int
    webapp_dev_mode: bool
    webapp_dev_user_id: Optional[int]
    chat_menu_enabled: bool
    rpc_bridge_enabled: bool
    rpc_creds: Optional[Dict[str, Any]]
    executor: ThreadPoolExecutor
    control_plane: ControlPlane
    webapp_server: WebAppServer
    rpc_verify_tls: Union[bool, str] = True
    rpc_relay_url: str = DEFAULT_RELAY_BASE
    rpc_bridge: Optional[ServerlessRpcBridge] = None
    ats_notify: Optional[AtsNotifyStore] = None
    _seen_action_tokens: OrderedDict = field(default_factory=OrderedDict, repr=False)
    _action_token_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def consume_signed_action_token(
        self, raw_token: str, user_id: int, max_age_sec: int = 300
    ) -> Optional[Dict[str, Any]]:
        """Verify HMAC-signed deep-link action token and enforce single-use replay protection."""
        data = verify_action_token(
            raw_token,
            self.bot_token,
            max_age_sec=max_age_sec,
            expected_user_id=user_id,
        )
        if data is None:
            return None
        now = time.time()
        with self._action_token_lock:
            stale_keys = [
                k for k, seen_ts in self._seen_action_tokens.items()
                if now - seen_ts > max_age_sec + 60
            ]
            for k in stale_keys:
                self._seen_action_tokens.pop(k, None)
            if raw_token in self._seen_action_tokens:
                return None
            self._seen_action_tokens[raw_token] = now
            while len(self._seen_action_tokens) > 512:
                self._seen_action_tokens.popitem(last=False)
        return data

    def get_user_rpc_creds(self, user_id: int) -> Optional[Dict[str, Any]]:
        if not self.rpc_bridge_enabled or not self.access_manager.is_authorized(user_id):
            return None
        return derive_rpc_credentials(
            self.bot_token,
            user_id=user_id,
            epoch=self.access_manager.get_user_epoch(user_id),
            relay_base=self.rpc_relay_url,
        )

    async def run_blocking(self, func, *args, **kwargs):
        return await self.control_plane.run_blocking(func, *args, **kwargs)

    async def build_user_state_tokens(
        self,
        user,
        bot_username: str = "",
        max_per_button_len: int = 1950,
    ) -> Dict[str, str]:
        snapshot = await self.control_plane.build_snapshot(
            user_id=user.id,
            first_name=getattr(user, "first_name", "") or "",
            last_name=getattr(user, "last_name", "") or "",
            username=getattr(user, "username", "") or "",
            bot_username=bot_username,
        )
        combined_tok = encode_combined_snapshot_with_budget(
            snapshot,
            max_len=max_per_button_len,
        )
        return {
            "combined": combined_tok,
            "home": combined_tok,
        }

    async def handle_rpc_request(self, req_data: Dict[str, Any]) -> Dict[str, Any]:
        """Handle background RPC requests from the Mini App with strict identity binding."""
        user_id = parse_int(req_data.get("_auth_user_id"), min_val=1) or 0
        if not self.access_manager.is_authorized(user_id):
            return {"ok": False, "status_code": 403, "error": "⛔ Нет доступа."}

        raw_init_data = str(req_data.get("init_data") or "").strip()
        if raw_init_data:
            tg_user = verify_telegram_init_data(raw_init_data, self.bot_token)
            tg_uid = parse_int((tg_user or {}).get("id"), min_val=1) if tg_user else None
            if tg_uid != user_id:
                audit_log(
                    user_id,
                    self.access_manager.get_role(user_id),
                    "rpc",
                    str(req_data.get("action") or "unknown"),
                    "init_data_mismatch",
                    "denied",
                )
                return {
                    "ok": False,
                    "status_code": 403,
                    "error": "⛔ Ошибка проверки подписи Telegram initData.",
                }

        action = str(req_data.get("action") or "")
        first_name = str(req_data.get("first_name") or "")
        username = str(req_data.get("username") or "")

        msg = ""
        if action and action != "get_state":
            res = await self.control_plane.execute_command(user_id, req_data, source="rpc")
            if not res.get("ok", True):
                return {
                    "ok": False,
                    "status_code": res.get("status_code", 400),
                    "error": str(
                        res.get("error") or res.get("message") or "Ошибка выполнения команды"
                    ),
                }
            msg = res.get("message", "")

        home_actions = {"wifi_toggle", "adguard_toggle", "ats_check", "ats_ev_dtek_only", "ats_ev_night_only", "ecoflow_check"}
        snap_scope = (
            "home"
            if action in home_actions or (action == "refresh_state" and req_data.get("tab") == "home")
            else None
        )

        fresh_snapshot = await self.control_plane.build_snapshot(
            user_id=user_id,
            first_name=first_name,
            username=username,
            scope=snap_scope,
            bot_username="",
        )
        return {
            "ok": True,
            "message": msg,
            "snapshot": fresh_snapshot,
        }

    async def execute_miniapp_command(self, user_id: int, payload: Dict[str, Any]) -> str:
        res = await self.control_plane.execute_command(user_id, payload, source="miniapp")
        return str(res.get("message") or "")

    async def shutdown(self) -> None:
        """Stop background tasks, close network clients/bridges, and shutdown thread executor."""
        if self.ecoflow is not None:
            await self.ecoflow.stop_background_monitor()
            self.ecoflow.close()
        if self.ats is not None:
            await self.ats.stop_background_monitor()
        if self.rpc_bridge is not None:
            self.rpc_bridge.stop()
            self.rpc_bridge = None
        await self.webapp_server.stop()

        for client in self.router_clients.values():
            client.close()
        if self.adguard is not None:
            self.adguard.close()
        if self.unifi is not None:
            self.unifi.close()
        self.executor.shutdown(wait=False, cancel_futures=True)


def create_runtime(
    settings_path: str = SETTINGS_FILE,
    whitelist_path: str = WHITELIST_FILE,
    settings_data: Optional[Dict[str, Any]] = None,
) -> BotRuntime:
    """Construct and wire BotRuntime without side effects at module import time."""
    settings = dict(settings_data) if settings_data is not None else load_settings(settings_path)
    settings.setdefault("wake_on_lan_hosts", {})
    settings.setdefault("admin_user_ids", [])
    settings.setdefault("webapp", {})

    base_dir = os.path.dirname(os.path.abspath(settings_path)) if settings_path else BASE_DIR
    setup_file_logging(settings.get("logging"), base_dir)

    adguard_cfg = settings.get("adguard")
    adguard: Optional[AdGuardClient] = None
    adguard_default_duration_ms = 600000
    if adguard_cfg and adguard_cfg.get("base_url"):
        timeout_cfg = adguard_cfg.get("timeout") or {}
        adguard_default_duration_ms = int(adguard_cfg.get("default_duration_ms", 600000))
        adguard = AdGuardClient(
            AdGuardConfig(
                base_url=adguard_cfg["base_url"],
                username=adguard_cfg.get("username", ""),
                password=adguard_cfg.get("password", ""),
                verify_tls=parse_verify_tls(adguard_cfg.get("verify_tls"), default=False),
                timeout=(int(timeout_cfg.get("connect", 5)), int(timeout_cfg.get("read", 10))),
            )
        )

    unifi_cfg = settings.get("unifi")
    unifi: Optional[UniFiClient] = None
    if unifi_cfg and (unifi_cfg.get("base_url") or unifi_cfg.get("username") or unifi_cfg.get("api_key")):
        raw_guest_wlans = unifi_cfg.get("guest_wlan_names") or []
        if isinstance(raw_guest_wlans, str):
            guest_wlans = [x.strip() for x in raw_guest_wlans.split(",") if x.strip()]
        else:
            guest_wlans = [str(x).strip() for x in raw_guest_wlans if x]
        unifi = UniFiClient(
            UniFiConfig(
                base_url=str(unifi_cfg.get("base_url") or "https://127.0.0.1:11443"),
                username=str(unifi_cfg.get("username") or ""),
                password=str(unifi_cfg.get("password") or ""),
                api_key=str(unifi_cfg.get("api_key") or ""),
                site=str(unifi_cfg.get("site") or "default"),
                verify_tls=parse_verify_tls(unifi_cfg.get("verify_tls"), default=False),
                is_unifi_os=unifi_cfg.get("is_unifi_os"),
                guest_wlan_names=guest_wlans,
            )
        )

    # DTEK analytics is opt-in (disabled when dtek: section is omitted from settings.yaml)
    dtek_cfg = settings.get("dtek")
    dtek: Optional[DtekClient] = None
    if isinstance(dtek_cfg, dict) and bool(dtek_cfg.get("enabled", True)):
        dtek = DtekClient(
            DtekConfig(
                db_path=str(dtek_cfg.get("db_path") or "").strip(),
                enabled=True,
            )
        )

    ats_parsed_cfg = build_ats_config_from_settings_or_env(settings.get("ats"), base_dir)
    ats: Optional[AtsClient] = AtsClient(ats_parsed_cfg) if ats_parsed_cfg else None

    ecoflow_parsed_cfg = build_ecoflow_config(settings.get("ecoflow"), base_dir)
    ecoflow: Optional[EcoflowClient] = EcoflowClient(ecoflow_parsed_cfg) if ecoflow_parsed_cfg else None

    bot_token = str(settings["bot_token"])
    wake_on_lan_hosts: Dict[str, Dict[str, str]] = settings.get("wake_on_lan_hosts") or {}
    admin_user_ids: Set[int] = {int(x) for x in (settings.get("admin_user_ids") or [])}

    access_manager = AccessManager(whitelist_path, admin_user_ids)

    webapp_cfg: Dict[str, Any] = settings.get("webapp") or {}
    raw_static_url = str(
        webapp_cfg.get("static_url")
        or webapp_cfg.get("public_url")
        or os.environ.get("TMA_STATIC_URL")
        or ""
    ).strip()
    if raw_static_url and not raw_static_url.endswith("/") and not raw_static_url.endswith(".html"):
        raw_static_url += "/"
    webapp_local_server_enabled = bool(webapp_cfg.get("enabled", False))
    if not raw_static_url and not webapp_local_server_enabled:
        log.warning(
            "webapp.static_url is not configured in settings.yaml; Mini App keyboard button will be hidden."
        )

    webapp_host = str(webapp_cfg.get("host", "127.0.0.1"))
    webapp_port = int(webapp_cfg.get("port", 8080))
    webapp_dev_mode = bool(
        webapp_cfg.get("dev_mode", False) or os.environ.get("TMA_DEV_MODE") == "1"
    )
    webapp_dev_user_id = (
        int(webapp_cfg["dev_user_id"]) if webapp_cfg.get("dev_user_id") else None
    )
    chat_menu_enabled = bool(
        webapp_cfg.get("chat_menu_enabled", settings.get("chat_menu_enabled", False))
    )
    rpc_bridge_enabled = bool(webapp_cfg.get("rpc_bridge", True))
    rpc_verify_tls = parse_verify_tls(webapp_cfg.get("rpc_verify_tls"), default=True)
    rpc_relay_url = (
        str(webapp_cfg.get("rpc_relay_url") or DEFAULT_RELAY_BASE).strip().rstrip("/")
        or DEFAULT_RELAY_BASE
    )

    def _rpc_creds_for_user(uid: int) -> Optional[Dict[str, Any]]:
        if not rpc_bridge_enabled or not access_manager.is_authorized(uid):
            return None
        return derive_rpc_credentials(
            bot_token,
            user_id=uid,
            epoch=access_manager.get_user_epoch(uid),
            relay_base=rpc_relay_url,
        )

    router_clients: Dict[str, OpenWrtClient] = {
        name: OpenWrtClient(
            RouterConfig(
                ip=rcfg["ip"],
                username=rcfg.get("username", "root"),
                password=rcfg["password"],
                verify_tls=parse_verify_tls(rcfg.get("verify_tls"), default=False),
                guest_network_device=rcfg.get("guest_network_device"),
            )
        )
        for name, rcfg in settings["routers"].items()
    }

    executor = ThreadPoolExecutor(max_workers=8)
    ats_notify_store = AtsNotifyStore(os.path.join(base_dir, "ats_notify.json"))
    control_plane = ControlPlane(
        access=access_manager,
        router_clients=router_clients,
        adguard=adguard,
        adguard_default_duration_ms=adguard_default_duration_ms,
        wol_hosts=wake_on_lan_hosts,
        executor=executor,
        unifi=unifi,
        dtek=dtek,
        ats=ats,
        ecoflow=ecoflow,
        ats_notify=ats_notify_store,
        rpc_creds_provider=_rpc_creds_for_user,
    )
    raw_origins = webapp_cfg.get("allowed_origins") or []
    if isinstance(raw_origins, str):
        allowed_origins = [x.strip() for x in raw_origins.split(",") if x.strip()]
    else:
        allowed_origins = [str(x).strip() for x in raw_origins if x]

    webapp_server = WebAppServer(
        bot_token=bot_token,
        access_manager=access_manager,
        router_clients=router_clients,
        adguard_client=adguard,
        adguard_default_duration_ms=adguard_default_duration_ms,
        wol_hosts=wake_on_lan_hosts,
        executor=executor,
        host=webapp_host,
        port=webapp_port,
        dev_mode=webapp_dev_mode,
        dev_user_id=webapp_dev_user_id,
        ats_client=ats,
        ecoflow_client=ecoflow,
        unifi_client=unifi,
        dtek_client=dtek,
        control_plane=control_plane,
        allowed_origins=allowed_origins,
    )

    return BotRuntime(
        settings=settings,
        base_dir=base_dir,
        bot_token=bot_token,
        admin_user_ids=admin_user_ids,
        wake_on_lan_hosts=wake_on_lan_hosts,
        access_manager=access_manager,
        router_clients=router_clients,
        adguard=adguard,
        adguard_default_duration_ms=adguard_default_duration_ms,
        unifi=unifi,
        dtek=dtek,
        ats=ats,
        ats_notify=ats_notify_store,
        ecoflow=ecoflow,
        webapp_static_url=raw_static_url,
        webapp_local_server_enabled=webapp_local_server_enabled,
        webapp_host=webapp_host,
        webapp_port=webapp_port,
        webapp_dev_mode=webapp_dev_mode,
        webapp_dev_user_id=webapp_dev_user_id,
        chat_menu_enabled=chat_menu_enabled,
        rpc_bridge_enabled=rpc_bridge_enabled,
        rpc_creds=None,
        executor=executor,
        control_plane=control_plane,
        webapp_server=webapp_server,
        rpc_verify_tls=rpc_verify_tls,
        rpc_relay_url=rpc_relay_url,
    )


# ---------------- Telegram Bot Setup ----------------
def format_webapp_url(static_url: str, app_name: str, state_token: str) -> str:
    """Build Mini App URL keeping state_token strictly inside #fragment (never HTTP query)."""
    base_url = static_url.split("#", 1)[0]
    sep = "&" if "?" in base_url else "?"
    return f"{base_url}{sep}app={app_name}#state={state_token}"


def build_bot_application(runtime: BotRuntime):
    from telegram import (
        Bot,
        Update,
        InlineKeyboardButton,
        InlineKeyboardMarkup,
        KeyboardButton,
        MenuButtonDefault,
        ReplyKeyboardMarkup,
        ReplyKeyboardRemove,
        WebAppInfo,
    )
    from telegram.error import BadRequest
    from telegram.ext import (
        Application,
        ApplicationBuilder,
        CommandHandler,
        CallbackQueryHandler,
        ContextTypes,
        MessageHandler,
        filters,
    )

    def create_reply_markup(rows: List[List[Tuple[str, str]]]) -> InlineKeyboardMarkup:
        return InlineKeyboardMarkup(
            [
                [InlineKeyboardButton(text, callback_data=data) for text, data in row]
                for row in rows
            ]
        )

    def _app_url(app_name: str, state_token: str) -> str:
        return format_webapp_url(runtime.webapp_static_url, app_name, state_token)

    def build_reply_keyboard_from_tokens(
        tokens: Dict[str, str]
    ) -> Optional[ReplyKeyboardMarkup]:
        if not runtime.webapp_static_url.startswith("https://") or not tokens:
            return None
        combined_tok = tokens.get("combined") or tokens.get("home") or ""
        rows: List[List[KeyboardButton]] = [
            [
                KeyboardButton(
                    "🎛️ Открыть пульт",
                    web_app=WebAppInfo(url=_app_url("home", combined_tok)),
                )
            ]
        ]
        util_row = [KeyboardButton("🔄 Обновить пульт")]
        if runtime.chat_menu_enabled:
            util_row.append(KeyboardButton("📋 Меню в чате"))
        rows.append(util_row)
        return ReplyKeyboardMarkup(rows, resize_keyboard=True)

    async def safe_reply_with_keyboard(
        message,
        text: str,
        user,
        bot_username: str = "",
        tokens: Optional[Dict[str, str]] = None,
    ):
        if not runtime.webapp_static_url.startswith("https://"):
            await message.reply_text(text)
            return None
        if tokens is None:
            tokens = await runtime.build_user_state_tokens(
                user, bot_username=bot_username, max_per_button_len=1950
            )
        reply_kb = build_reply_keyboard_from_tokens(tokens)
        try:
            await message.reply_text(text, reply_markup=reply_kb)
            return tokens
        except BadRequest as e:
            if "too long" in str(e).lower():
                log.warning("Reply markup exceeded limit (%s), retrying with compact budget...", e)
                tokens = await runtime.build_user_state_tokens(
                    user, bot_username=bot_username, max_per_button_len=1450
                )
                reply_kb = build_reply_keyboard_from_tokens(tokens)
                await message.reply_text(text, reply_markup=reply_kb)
                return tokens
            raise

    def build_inline_menu_markup(
        user_id: int, tokens: Optional[Dict[str, str]] = None
    ) -> InlineKeyboardMarkup:
        is_admin = runtime.access_manager.is_admin(user_id)
        button_rows: List[List[InlineKeyboardButton]] = []

        if runtime.webapp_static_url.startswith("https://") and tokens:
            home_tok = tokens.get("home", "")
            button_rows.append(
                [
                    InlineKeyboardButton(
                        "🏠 Открыть Домашний пульт (App)",
                        web_app=WebAppInfo(url=_app_url("home", home_tok)),
                    )
                ]
            )
            if is_admin:
                button_rows.append(
                    [
                        InlineKeyboardButton(
                            "📡 Сеть и WOL (App)",
                            web_app=WebAppInfo(url=_app_url("network", home_tok)),
                        ),
                        InlineKeyboardButton(
                            "🔐 Доступ (App)",
                            web_app=WebAppInfo(url=_app_url("admin", home_tok)),
                        ),
                    ]
                )

        menu_row = [
            InlineKeyboardButton("📶 WiFi", callback_data="menu_wifi"),
            InlineKeyboardButton("🛡️ AdGuard", callback_data="menu_system_adguard"),
        ]
        if is_admin and runtime.ats is not None and runtime.ats.cfg.enabled:
            menu_row.append(InlineKeyboardButton("⚡ АВР", callback_data="menu_ats"))
        button_rows.append(menu_row)
        if is_admin:
            button_rows.append(
                [
                    InlineKeyboardButton("⚙️ System & WOL", callback_data="menu_system"),
                    InlineKeyboardButton("🔐 Admin", callback_data="menu_admin"),
                ]
            )
        return InlineKeyboardMarkup(button_rows)

    async def ensure_authorized(update: Update) -> bool:
        user_id = update.effective_user.id if update.effective_user else None
        if not runtime.access_manager.is_authorized(user_id):
            target = update.message or (
                update.callback_query and update.callback_query.message
            )
            if target:
                await target.reply_text(
                    "You are not authorized to use this bot. Use /get_user_id to get your user ID.",
                    reply_markup=ReplyKeyboardRemove(),
                )
            return False
        return True

    async def ensure_admin(update: Update) -> bool:
        user_id = update.effective_user.id if update.effective_user else None
        if not runtime.access_manager.is_admin(user_id):
            if update.callback_query:
                await update.callback_query.answer("Admins only", show_alert=True)
            elif update.message:
                await update.message.reply_text("Admins only.")
            return False
        return True

    # ---------------- Commands & WebApp Data ----------------
    async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_authorized(update):
            return
        user = update.effective_user
        bot_username = context.bot.username or ""

        if context.args:
            start_arg = context.args[0]
            if start_arg.startswith("cmd_"):
                audit_log(
                    user.id,
                    runtime.access_manager.get_role(user.id),
                    "deeplink",
                    "unsigned_cmd",
                    "-",
                    "denied",
                )
                await safe_reply_with_keyboard(
                    update.message,
                    "⛔ Неподписанные deep-link команды отключены в целях безопасности.",
                    user,
                    bot_username,
                )
                return
            if start_arg.startswith("act_"):
                payload = runtime.consume_signed_action_token(
                    start_arg[4:], user_id=user.id, max_age_sec=300
                )
                if not payload:
                    audit_log(
                        user.id,
                        runtime.access_manager.get_role(user.id),
                        "deeplink",
                        "signed_act",
                        "-",
                        "denied",
                    )
                    await safe_reply_with_keyboard(
                        update.message,
                        "⛔ Ссылка команды недействительна, устарела или уже была использована.",
                        user,
                        bot_username,
                    )
                    return
                result_msg = await runtime.execute_miniapp_command(user.id, payload)
                await safe_reply_with_keyboard(update.message, result_msg, user, bot_username)
                return

        tokens = None
        if runtime.webapp_static_url.startswith("https://"):
            tokens = await safe_reply_with_keyboard(
                update.message,
                "🔒 Пульт готов (работает без открытых портов на роутере).\n"
                "Откройте нужное приложение кнопкой на нижней клавиатуре:",
                user,
                bot_username,
            )
        if runtime.chat_menu_enabled or not runtime.webapp_static_url.startswith("https://"):
            await update.message.reply_text(
                "Меню управления:",
                reply_markup=build_inline_menu_markup(user.id, tokens),
            )

    async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE):
        uid = update.effective_user.id if update.effective_user else None
        lines = [
            "ℹ️ Команды бота",
            "",
            "Для всех:",
            "/help — это сообщение",
            "/get_user_id (/getuserid) — показать свой Telegram ID (нужен, чтобы вас добавили в доступ)",
        ]
        if runtime.access_manager.is_authorized(uid):
            lines += [
                "",
                "Для авторизованных:",
                "/start — главное меню и кнопки мини-приложений",
                "/app — обновить кнопки пульта (мини-приложения)",
                "/ecoflow (/delta2) — состояние батареи EcoFlow Delta2",
                "/cancel — отменить ввод, который бот ждёт от вас",
            ]
        if runtime.access_manager.is_admin(uid):
            lines += [
                "",
                "Только для админов:",
                "/ats (/power) — статус АВР: активный ввод (DTEK / УК), фазы и нагрузка",
                "/ats_notify — подписка на уведомления АВР и каналы второго бота "
                "(то же есть на вкладке DTEK в мини-приложении)",
                "/dtek — статистика DTEK-бота: пользователи, активность, очереди, кэш",
                "/adduser <user_id> — добавить пользователя в белый список",
                "/userdel <user_id> — удалить пользователя из белого списка",
                "/listusers — список пользователей с доступом",
            ]
        lines += [
            "",
            "Остальное (гостевой Wi-Fi, AdGuard, WOL, UniFi, роутеры) — через кнопки меню /start и мини-приложение.",
        ]
        await update.message.reply_text("\n".join(lines))

    async def cmd_app(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_authorized(update):
            return
        user = update.effective_user
        if not runtime.webapp_static_url.startswith("https://"):
            await update.message.reply_text(
                "Укажите `webapp.static_url` (например, ссылку на ваш GitHub Pages) в `settings.yaml`."
            )
            return
        await safe_reply_with_keyboard(
            update.message,
            "🔄 Снимок состояния обновлён! Выберите приложение на нижней клавиатуре:",
            user,
            context.bot.username or "",
        )

    async def on_webapp_data(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_authorized(update):
            return
        user = update.effective_user
        raw_data = update.effective_message.web_app_data.data
        try:
            payload = json.loads(raw_data)
        except ValueError:
            await update.message.reply_text("⚠️ Ошибка формата данных от Mini App.")
            return

        result_text = await runtime.execute_miniapp_command(user.id, payload)
        await safe_reply_with_keyboard(
            update.message, result_text, user, context.bot.username or ""
        )

    async def cmd_get_user_id(update: Update, context: ContextTypes.DEFAULT_TYPE):
        uid = update.effective_user.id
        role = runtime.access_manager.get_role(uid)
        if role in ("admin", "user"):
            await update.message.reply_text(
                f"You're authorized ({role}) ✅\nYour user ID is {uid}."
            )
        else:
            await update.message.reply_text(
                "You're not authorized yet.\n"
                f"Share this user ID with an admin to get access: {uid}",
                reply_markup=ReplyKeyboardRemove(),
            )

    async def cmd_adduser(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_admin(update):
            return
        if len(context.args) != 1:
            await update.message.reply_text("Usage: /adduser <user_id>")
            return
        uid = parse_int(context.args[0], min_val=1)
        if uid is None:
            await update.message.reply_text("Usage: /adduser <user_id>")
            return
        runtime.access_manager.add_user(uid)
        audit_log(update.effective_user.id, "admin", "chat", "adduser", str(uid), "ok")
        await update.message.reply_text(f"User {uid} added ✅")

    async def cmd_userdel(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_admin(update):
            return
        if len(context.args) != 1:
            await update.message.reply_text("Usage: /userdel <user_id>")
            return
        uid = parse_int(context.args[0], min_val=1)
        if uid is None:
            await update.message.reply_text("Usage: /userdel <user_id>")
            return
        removed = runtime.access_manager.remove_user(uid)
        audit_log(
            update.effective_user.id,
            "admin",
            "chat",
            "userdel",
            str(uid),
            "ok" if removed else "not_found",
        )
        if removed:
            await update.message.reply_text(f"User {uid} removed ✅")
        else:
            await update.message.reply_text(f"User {uid} is not in the whitelist.")

    async def cmd_listusers(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_admin(update):
            return
        await update.message.reply_text(runtime.control_plane.format_user_list_text())

    async def cmd_dtek(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_admin(update):
            return
        if runtime.dtek is None or not runtime.dtek.cfg.enabled:
            await update.message.reply_text("⚠️ Интеграция с ДТЕК-ботом отключена в settings.yaml.")
            return
        try:
            st = await runtime.run_blocking(runtime.dtek.get_stats)
        except Exception as e:
            await update.message.reply_text(f"❌ Ошибка чтения БД ДТЕК-бота: {e}")
            return

        u = st.get("users") or {}
        c = st.get("clicks") or {}
        sl = st.get("slots") or {}
        nf = st.get("notifications") or {}

        lines = [
            "⚡ Статистика бота ДТЕК",
            f"👥 Пользователи: всего {u.get('total', 0)} (активных: {u.get('active', 0)})",
            f"📈 Активность: DAU (24ч): {u.get('dau_24h', 0)} • WAU (7д): {u.get('wau_7d', 0)} • Новых за 24ч: +{u.get('new_24h', 0)}",
            f"📍 Очереди: {sl.get('total', 0)} слотов у {u.get('with_slots', 0)} юзеров (2 очереди: {u.get('dual_slot', 0)})",
            f"🔔 Пушей отправлено: {nf.get('sent_24h', 0)} за 24ч • {nf.get('sent_7d', 0)} за 7д • {nf.get('sent_total', 0)} всего",
        ]
        if st.get("has_usage_events"):
            lines.append(
                f"👆 Нажатия команд/кнопок: {c.get('last_24h', 0)} за 24ч • {c.get('last_7d', 0)} за 7д • {c.get('total', 0)} всего"
            )
            top_acts = c.get("top_actions") or []
            if top_acts:
                top_str = ", ".join(f"{a['action']} ({a['total']})" for a in top_acts[:5])
                lines.append(f"🏆 Топ действий: {top_str}")
        else:
            lines.append("ℹ️ Счётчик нажатий команд (usage_events) ещё не активирован в БД ДТЕК.")

        regs = sl.get("regions") or []
        if regs:
            reg_str = ", ".join(f"{r['region']}: {r['slots']}" for r in regs)
            lines.append(f"🗺️ По регионам: {reg_str}")

        await update.message.reply_text("\n".join(lines))

    def get_ats_store() -> AtsNotifyStore:
        if runtime.ats_notify is None:
            runtime.ats_notify = AtsNotifyStore(os.path.join(runtime.base_dir, "ats_notify.json"))
        return runtime.ats_notify

    def _fmt_channel(chat_id: Any, thread_id: Optional[int]) -> str:
        return f"{chat_id}" + (f" (тред {thread_id})" if thread_id else "")

    def build_ats_notify_menu(uid: int) -> Tuple[str, "InlineKeyboardMarkup"]:
        store = get_ats_store()
        cfg = runtime.ats.cfg if runtime.ats is not None else None
        subscribed = store.is_subscribed(uid)
        lines = [
            "🔔 Уведомления АВР",
            f"Ваша подписка: {'включена ✅' if subscribed else 'выключена 🔕'}",
            "",
            "📡 Каналы второго бота:",
        ]
        rows: List[List[Tuple[str, str]]] = [
            [("🔕 Отписаться" if subscribed else "🔔 Подписаться", "ats_sub_toggle")]
        ]
        if cfg is not None and cfg.notify_chat_id:
            lines.append(f"• {_fmt_channel(cfg.notify_chat_id, cfg.notify_thread_id)} — из settings.yaml")
        channels = store.list_channels()
        for i, c in enumerate(channels):
            label = _fmt_channel(c["chat_id"], c.get("thread_id"))
            lines.append(f"• {label}")
            rows.append([(f"🗑 {label}", f"ats_chan_del:{i}")])
        if len(lines) == 4:
            lines.append("• не заданы")
        if cfg is None or not cfg.notify_bot_token:
            lines.append("")
            lines.append("⚠️ Токен второго бота не задан (ats.notify.bot_token) — каналы не будут получать сообщения.")
        rows.append([("➕ Добавить канал", "ats_chan_add")])
        rows.append([("⬅️ Back", "menu_ats")])
        return "\n".join(lines), create_reply_markup(rows)

    async def cmd_ats_notify(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_admin(update):
            return
        text, markup = build_ats_notify_menu(update.effective_user.id)
        await update.message.reply_text(text, reply_markup=markup)

    async def cmd_ats(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_admin(update):
            return
        if runtime.ats is None or not runtime.ats.cfg.enabled:
            await update.message.reply_text("⚠️ АВР не настроен (задайте секцию `ats:` в `settings.yaml`).")
            return
        try:
            raw = await runtime.run_blocking(runtime.ats.poll_sync, force=True)
            text = runtime.ats.format_chat_message(raw, include_ip=True)
        except Exception as e:
            text = f"❌ Ошибка опроса АВР: {e}"
        await update.message.reply_text(text)

    async def cmd_ecoflow(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await ensure_authorized(update):
            return
        if runtime.ecoflow is None or not runtime.ecoflow.cfg.enabled:
            await update.message.reply_text("⚠️ Delta2 не настроена (задайте секцию `ecoflow:` в `settings.yaml`).")
            return
        try:
            data = await runtime.run_blocking(runtime.ecoflow.fetch_sync, force=True)
            text = runtime.ecoflow.format_chat_message(data)
        except Exception as e:
            text = f"❌ Ошибка опроса Delta2: {e}"
        await update.message.reply_text(text)

    async def cmd_cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if "awaiting_admin_action" in context.user_data:
            context.user_data.pop("awaiting_admin_action", None)
            await update.message.reply_text("Canceled.")

    # ---------------- Callback Query (buttons) ----------------
    async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
        q = update.callback_query
        await q.answer()
        data = q.data or ""
        uid = update.effective_user.id if update.effective_user else 0

        if data == "menu_main":
            if not await ensure_authorized(update):
                return
            await q.edit_message_text(
                "Choose an option:", reply_markup=build_inline_menu_markup(uid)
            )
            return

        if data == "menu_ats":
            if not await ensure_admin(update):
                return
            if runtime.ats is None or not runtime.ats.cfg.enabled:
                await q.edit_message_text("⚠️ АВР не настроен.", reply_markup=create_reply_markup([[("⬅️ Back", "menu_main")]]))
                return
            try:
                raw = await runtime.run_blocking(runtime.ats.poll_sync, force=True)
                txt = runtime.ats.format_chat_message(raw, include_ip=True)
            except Exception as e:
                txt = f"❌ Ошибка опроса АВР: {e}"
            await q.edit_message_text(
                txt,
                reply_markup=create_reply_markup(
                    [
                        [("🔄 Обновить", "menu_ats")],
                        [("🔔 Уведомления", "menu_ats_notify")],
                        [("⬅️ Back", "menu_main")],
                    ]
                ),
            )
            return

        if data == "menu_ats_notify":
            if not await ensure_admin(update):
                return
            text, markup = build_ats_notify_menu(uid)
            await q.edit_message_text(text, reply_markup=markup)
            return

        if data == "ats_sub_toggle":
            if not await ensure_admin(update):
                return
            store = get_ats_store()
            new_state = not store.is_subscribed(uid)
            store.set_subscribed(uid, new_state)
            audit_log(uid, "admin", "callback", "ats_subscribe", str(new_state), "ok")
            text, markup = build_ats_notify_menu(uid)
            await q.edit_message_text(text, reply_markup=markup)
            return

        if data == "ats_chan_add":
            if not await ensure_admin(update):
                return
            context.user_data["awaiting_admin_action"] = "ats_chan_add"
            await q.edit_message_text(
                "Отправьте chat_id и (необязательно) номер треда через пробел, "
                "например: -1001234567890 42\n(или /cancel).\n"
                "Второй бот должен быть добавлен в этот чат.",
                reply_markup=create_reply_markup([[("⬅️ Back", "menu_ats_notify")]]),
            )
            return

        if data.startswith("ats_chan_del:"):
            if not await ensure_admin(update):
                return
            try:
                idx = int(data.split(":", 1)[1])
            except ValueError:
                idx = -1
            removed = get_ats_store().remove_channel(idx)
            audit_log(uid, "admin", "callback", "ats_chan_del", str(idx), "ok" if removed else "not_found")
            text, markup = build_ats_notify_menu(uid)
            await q.edit_message_text(text, reply_markup=markup)
            return

        if data == "menu_wifi":
            if not await ensure_authorized(update):
                return
            kb = create_reply_markup(
                [
                    [("Guest", "menu_wifi_guest")],
                    [("⬅️ Back", "menu_main")],
                ]
            )
            await q.edit_message_text("WiFi", reply_markup=kb)
            return

        if data == "menu_wifi_guest":
            if not await ensure_authorized(update):
                return
            kb = create_reply_markup(
                [
                    [("Enable", "wifi_guest_on"), ("Disable", "wifi_guest_off")],
                    [("⬅️ Back", "menu_wifi")],
                ]
            )
            await q.edit_message_text("Guest WiFi", reply_markup=kb)
            return

        if data in ("wifi_guest_on", "wifi_guest_off"):
            if not await ensure_authorized(update):
                return
            action = "on" if data.endswith("_on") else "off"
            errors = []
            for name, client in runtime.router_clients.items():
                try:
                    await runtime.run_blocking(client.toggle_guest_wifi, action)
                    log.info("Guest WiFi %s on %s OK", action, name)
                except OpenWrtError as e:
                    log.error("Guest WiFi %s on %s FAILED: %s", action, name, e)
                    errors.append(f"{name}: {e}")

            audit_log(
                uid,
                runtime.access_manager.get_role(uid),
                "chat_cb",
                "wifi_toggle",
                f"openwrt:{action}",
                "err" if errors else "ok",
            )
            status = "ENABLED" if action == "on" else "DISABLED"
            suffix = (
                ""
                if not errors
                else "\n\nErrors:\n" + "\n".join(f"- {e}" for e in errors)
            )
            kb = create_reply_markup(
                [
                    [("Enable", "wifi_guest_on"), ("Disable", "wifi_guest_off")],
                    [("⬅️ Back", "menu_wifi_guest")],
                ]
            )
            await q.edit_message_text(
                f"Guest WiFi is now {status}.{suffix}", reply_markup=kb
            )
            return

        if data == "menu_system_adguard":
            if not await ensure_authorized(update):
                return
            back_target = "menu_system" if runtime.access_manager.is_admin(uid) else "menu_main"
            if runtime.adguard is None:
                await q.edit_message_text(
                    "AdGuard is not configured (missing 'adguard' in settings.yaml).",
                    reply_markup=create_reply_markup([[("⬅️ Back", back_target)]]),
                )
                return

            kb = create_reply_markup(
                [
                    [
                        ("Protection ON", "adguard_prot_on"),
                        ("Protection OFF (10m)", "adguard_prot_off_10m"),
                    ],
                    [
                        ("Protection OFF (30m)", "adguard_prot_off_30m"),
                        ("Protection OFF (60m)", "adguard_prot_off_60m"),
                    ],
                    [("⬅️ Back", back_target)],
                ]
            )
            await q.edit_message_text("AdGuard Home", reply_markup=kb)
            return

        if data in (
            "adguard_prot_on",
            "adguard_prot_off_10m",
            "adguard_prot_off_30m",
            "adguard_prot_off_60m",
        ):
            if not await ensure_authorized(update):
                return
            if runtime.adguard is None:
                await q.answer("AdGuard not configured", show_alert=True)
                return

            enabled = data == "adguard_prot_on"
            duration_ms = None
            if not enabled:
                if data.endswith("_10m"):
                    duration_ms = 10 * 60 * 1000
                elif data.endswith("_30m"):
                    duration_ms = 30 * 60 * 1000
                elif data.endswith("_60m"):
                    duration_ms = 60 * 60 * 1000
                else:
                    duration_ms = runtime.adguard_default_duration_ms

            try:
                await runtime.run_blocking(runtime.adguard.set_protection, enabled, duration_ms)
                audit_log(
                    uid,
                    runtime.access_manager.get_role(uid),
                    "chat_cb",
                    "adguard_toggle",
                    "on" if enabled else f"off:{duration_ms}ms",
                    "ok",
                )
                if enabled:
                    msg = "AdGuard protection is now ENABLED ✅"
                else:
                    mins = int(duration_ms / 60000) if duration_ms else 0
                    msg = f"AdGuard protection is now DISABLED ⛔ for {mins} minutes."
            except AdGuardError as e:
                audit_log(uid, runtime.access_manager.get_role(uid), "chat_cb", "adguard_toggle", str(enabled), "err")
                msg = f"Failed to change AdGuard protection: {e}"

            await q.edit_message_text(
                msg,
                reply_markup=create_reply_markup([[("⬅️ Back", "menu_system_adguard")]]),
            )
            return

        if data == "menu_system":
            if not await ensure_admin(update):
                return
            kb = create_reply_markup(
                [
                    [("WOL", "menu_system_wol")],
                    [("Maintenance", "menu_system_this")],
                    [("AdGuard", "menu_system_adguard")],
                    [("⬅️ Back", "menu_main")],
                ]
            )
            await q.edit_message_text("System", reply_markup=kb)
            return

        if data == "menu_system_wol":
            if not await ensure_admin(update):
                return
            rows: List[List[Tuple[str, str]]] = []
            for idx, host in enumerate(sorted(runtime.wake_on_lan_hosts.keys())):
                rows.append([(f"Wake {host}", f"wol_i_{idx}")])
            rows.append([("⬅️ Back", "menu_system")])
            await q.edit_message_text(
                "Wake on LAN", reply_markup=create_reply_markup(rows)
            )
            return

        if data.startswith("wol_i_") or data.startswith("wol__"):
            if not await ensure_admin(update):
                return
            if data.startswith("wol_i_"):
                idx = parse_int(data[len("wol_i_"):], min_val=0)
                host_names = sorted(runtime.wake_on_lan_hosts.keys())
                host_name = host_names[idx] if (idx is not None and idx < len(host_names)) else ""
            else:
                host_name = data.split("__", 1)[1]
            host = runtime.wake_on_lan_hosts.get(host_name)
            if not host:
                await q.edit_message_text(
                    f"Unknown host '{host_name}'",
                    reply_markup=create_reply_markup([[("⬅️ Back", "menu_system_wol")]]),
                )
                return
            ip_broadcast = host.get("ip") or "255.255.255.255"
            mac = host.get("mac")
            try:
                if not mac:
                    raise ValueError("no MAC address configured")
                await runtime.run_blocking(send_magic_packet, mac, ip_address=ip_broadcast)
                audit_log(uid, "admin", "chat_cb", "wol_wake", f"{host_name}:{mac}", "ok")
                msg = f"Sent WOL packet to {host_name}."
            except (ValueError, OSError) as e:
                log.error("WOL to %s FAILED: %s", host_name, e)
                audit_log(uid, "admin", "chat_cb", "wol_wake", host_name, "err")
                msg = f"Failed to wake {host_name}: {e}"
            await q.edit_message_text(
                msg,
                reply_markup=create_reply_markup([[("⬅️ Back", "menu_system_wol")]]),
            )
            return

        if data == "menu_system_this":
            if not await ensure_admin(update):
                return
            kb = create_reply_markup(
                [[("Reboot", "menu_system_reboot")], [("⬅️ Back", "menu_system")]]
            )
            await q.edit_message_text("Maintenance", reply_markup=kb)
            return

        if data == "menu_system_reboot":
            if not await ensure_admin(update):
                return
            rows = [
                [(f"Reboot {name}", f"reb_i_{idx}")]
                for idx, name in enumerate(sorted(runtime.router_clients.keys()))
            ]
            rows.append([("⬅️ Back", "menu_system_this")])
            await q.edit_message_text("Reboot", reply_markup=create_reply_markup(rows))
            return

        if data.startswith("reb_i_") or data.startswith("reboot__"):
            if not await ensure_admin(update):
                return
            if data.startswith("reb_i_"):
                idx = parse_int(data[len("reb_i_"):], min_val=0)
                router_names = sorted(runtime.router_clients.keys())
                name = router_names[idx] if (idx is not None and idx < len(router_names)) else ""
            else:
                name = data.split("__", 1)[1]
            client = runtime.router_clients.get(name)
            if not client:
                await q.edit_message_text(
                    f"Unknown router '{name}'",
                    reply_markup=create_reply_markup(
                        [[("⬅️ Back", "menu_system_reboot")]]
                    ),
                )
                return
            try:
                await runtime.run_blocking(client.reboot)
                audit_log(uid, "admin", "chat_cb", "router_reboot", name, "ok")
                msg = f"Reboot triggered on {name}."
            except OpenWrtError as e:
                audit_log(uid, "admin", "chat_cb", "router_reboot", name, "err")
                msg = f"Failed to reboot {name}: {e}"
            await q.edit_message_text(
                msg,
                reply_markup=create_reply_markup([[("⬅️ Back", "menu_system_reboot")]]),
            )
            return

        if data == "menu_admin":
            if not await ensure_admin(update):
                return
            kb = create_reply_markup(
                [
                    [("Users management", "menu_admin_users")],
                    [("⬅️ Back", "menu_main")],
                ]
            )
            await q.edit_message_text("Admin", reply_markup=kb)
            return

        if data == "menu_admin_users":
            if not await ensure_admin(update):
                return
            kb = create_reply_markup(
                [
                    [("Get User ID", "admin_getuid")],
                    [("Add User", "admin_adduser"), ("Remove User", "admin_userdel")],
                    [("List Users", "admin_listusers")],
                    [("⬅️ Back", "menu_admin")],
                ]
            )
            await q.edit_message_text("Users management", reply_markup=kb)
            return

        if data == "admin_getuid":
            await q.edit_message_text(
                "Users management",
                reply_markup=create_reply_markup(
                    [
                        [("Get User ID ✅", "admin_getuid")],
                        [("⬅️ Back", "menu_admin_users")],
                    ]
                ),
            )
            await q.message.reply_text(f"Your user ID is {uid}")
            return

        if data == "admin_adduser":
            if not await ensure_admin(update):
                return
            context.user_data["awaiting_admin_action"] = "add"
            await q.edit_message_text(
                "Send the numeric Telegram user ID to add (or /cancel).",
                reply_markup=create_reply_markup([[("⬅️ Back", "menu_admin_users")]]),
            )
            return

        if data == "admin_userdel":
            if not await ensure_admin(update):
                return
            context.user_data["awaiting_admin_action"] = "del"
            await q.edit_message_text(
                "Send the numeric Telegram user ID to remove (or /cancel).",
                reply_markup=create_reply_markup([[("⬅️ Back", "menu_admin_users")]]),
            )
            return

        if data == "admin_listusers":
            if not await ensure_admin(update):
                return
            await q.edit_message_text(
                runtime.control_plane.format_user_list_text(),
                reply_markup=create_reply_markup([[("⬅️ Back", "menu_admin_users")]]),
            )
            return

        await q.edit_message_text(f"Unknown action: {data}")

    async def on_text_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
        text = (update.message.text or "").strip()

        if text == "🔄 Обновить пульт":
            await cmd_app(update, context)
            return
        if text == "📋 Меню в чате":
            if not await ensure_authorized(update):
                return
            await update.message.reply_text(
                "Быстрое меню в чате:",
                reply_markup=build_inline_menu_markup(update.effective_user.id),
            )
            return

        action = context.user_data.get("awaiting_admin_action")
        if not action:
            return
        if not await ensure_admin(update):
            context.user_data.pop("awaiting_admin_action", None)
            return

        if action == "ats_chan_add":
            parsed = parse_channel(text)
            if parsed is None:
                await update.message.reply_text(
                    "Формат: <chat_id> [thread_id], например -1001234567890 42 (или /cancel)."
                )
                return
            chat_id, thread_id = parsed
            added = get_ats_store().add_channel(chat_id, thread_id)
            audit_log(update.effective_user.id, "admin", "chat_text", "ats_chan_add", chat_id, "ok" if added else "dup")
            context.user_data.pop("awaiting_admin_action", None)
            menu_text, markup = build_ats_notify_menu(update.effective_user.id)
            prefix = "Канал добавлен ✅\n\n" if added else "Такой канал уже есть.\n\n"
            await update.message.reply_text(prefix + menu_text, reply_markup=markup)
            return

        target_uid = parse_int(text, min_val=1)
        if target_uid is None:
            await update.message.reply_text(
                "Please send a positive numeric user ID (or /cancel)."
            )
            return

        actor_uid = update.effective_user.id
        if action == "add":
            runtime.access_manager.add_user(target_uid)
            audit_log(actor_uid, "admin", "chat_text", "user_add", str(target_uid), "ok")
            await update.message.reply_text(f"User {target_uid} added ✅")
        elif action == "del":
            removed = runtime.access_manager.remove_user(target_uid)
            audit_log(
                actor_uid,
                "admin",
                "chat_text",
                "user_remove",
                str(target_uid),
                "ok" if removed else "not_found",
            )
            if removed:
                await update.message.reply_text(f"User {target_uid} removed ✅")
            else:
                await update.message.reply_text(
                    f"User {target_uid} is not in the whitelist."
                )

        context.user_data.pop("awaiting_admin_action", None)

    async def _notify_admins_ats_transition(
        application: Application,
        raw: Dict[str, Any],
        old_code: Optional[str],
        prev_duration_sec: int,
    ) -> None:
        mins, secs = divmod(prev_duration_sec, 60)
        hours, mins = divmod(mins, 60)
        if hours > 0:
            dur_str = f"{hours}ч {mins}м"
        elif mins > 0:
            dur_str = f"{mins}м {secs}с"
        else:
            dur_str = f"{secs}с"

        code_labels = {
            "SOURCE_A": "Source A (DTEK)",
            "SOURCE_B": "Source B (Управ. компания)",
            "SOURCE_B_FORCED": "Source B (УК принудительно)",
            "ALL_OFFLINE": "Оба ввода обесточены",
        }
        old_label = code_labels.get(old_code or "", old_code or "—")

        text = (
            f"{runtime.ats.format_transition_message(raw)}\n\n"
            f"⏱ Предыдущий режим ({old_label}) длился: {dur_str}"
        )
        store = get_ats_store()
        for admin_id in sorted(runtime.admin_user_ids):
            if not store.is_subscribed(admin_id):
                log.info("Уведомление АВР пропущено для админа %s (отписан)", admin_id)
                continue
            try:
                await application.bot.send_message(chat_id=admin_id, text=text)
            except Exception as exc:
                log.warning("Не удалось отправить уведомление АВР админу %s: %s", admin_id, exc)
            else:
                log.info("Уведомление АВР отправлено админу %s", admin_id)

        cfg = runtime.ats.cfg
        targets: List[Tuple[str, Optional[int]]] = []
        if cfg.notify_chat_id:
            targets.append((cfg.notify_chat_id, cfg.notify_thread_id))
        for c in store.list_channels():
            t = (str(c["chat_id"]), c.get("thread_id"))
            if t not in targets:
                targets.append(t)
        if cfg.notify_bot_token and targets:
            try:
                async with Bot(token=cfg.notify_bot_token) as ext_bot:
                    for chat_id, thread_id in targets:
                        try:
                            await ext_bot.send_message(
                                chat_id=chat_id, text=text, message_thread_id=thread_id
                            )
                        except Exception as exc:
                            log.warning(
                                "Не удалось отправить уведомление АВР в чат %s (тред %s): %s",
                                chat_id, thread_id, exc,
                            )
                        else:
                            log.info("Уведомление АВР отправлено в чат %s (тред %s)", chat_id, thread_id)
            except Exception as exc:
                log.warning("Не удалось инициализировать второго бота для уведомлений АВР: %s", exc)

    async def _notify_admins_ecoflow_low(application: Application, data: Dict[str, Any]) -> None:
        text = "⚠️ Низкий заряд батареи!\n\n" + runtime.ecoflow.format_chat_message(data)
        for admin_id in sorted(runtime.admin_user_ids):
            try:
                await application.bot.send_message(chat_id=admin_id, text=text)
            except Exception as exc:
                log.warning("Не удалось отправить уведомление Delta2 админу %s: %s", admin_id, exc)

    async def post_init(application: Application) -> None:
        if runtime.webapp_local_server_enabled:
            await runtime.webapp_server.start()
        else:
            log.info(
                "Running in Serverless Mini App mode (no inbound HTTP port opened on router)."
            )
        if runtime.rpc_bridge_enabled:
            runtime.rpc_bridge = ServerlessRpcBridge(
                bot_token=runtime.bot_token,
                loop=asyncio.get_running_loop(),
                handle_rpc_async=runtime.handle_rpc_request,
                access_manager=runtime.access_manager,
                relay_base=runtime.rpc_relay_url,
                verify_tls=runtime.rpc_verify_tls,
            )
            runtime.rpc_bridge.start()
        if runtime.ats is not None and runtime.ats.cfg.enabled:
            runtime.ats.start_background_monitor(
                executor=runtime.executor,
                on_transition=lambda raw, old_code, dur: _notify_admins_ats_transition(
                    application, raw, old_code, dur
                ),
            )
        if runtime.ecoflow is not None and runtime.ecoflow.cfg.enabled:
            runtime.ecoflow.start_background_monitor(
                executor=runtime.executor,
                on_low_battery=lambda data: _notify_admins_ecoflow_low(application, data),
            )
        try:
            await application.bot.set_chat_menu_button(menu_button=MenuButtonDefault())
        except Exception as e:
            log.debug("Could not reset default chat menu button: %s", e)

    async def post_shutdown(application: Application) -> None:
        await runtime.shutdown()

    app = (
        ApplicationBuilder()
        .token(runtime.bot_token)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .connect_timeout(20.0)
        .read_timeout(20.0)
        .write_timeout(20.0)
        .pool_timeout(20.0)
        .get_updates_connect_timeout(20.0)
        .get_updates_read_timeout(30.0)
        .build()
    )

    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("app", cmd_app))
    app.add_handler(CommandHandler("get_user_id", cmd_get_user_id))
    app.add_handler(CommandHandler("getuserid", cmd_get_user_id))
    app.add_handler(CommandHandler("adduser", cmd_adduser))
    app.add_handler(CommandHandler("userdel", cmd_userdel))
    app.add_handler(CommandHandler("listusers", cmd_listusers))
    app.add_handler(CommandHandler("dtek", cmd_dtek))
    app.add_handler(CommandHandler("ats", cmd_ats))
    app.add_handler(CommandHandler("ats_notify", cmd_ats_notify))
    app.add_handler(CommandHandler("power", cmd_ats))
    app.add_handler(CommandHandler("ecoflow", cmd_ecoflow))
    app.add_handler(CommandHandler("delta2", cmd_ecoflow))
    app.add_handler(CommandHandler("cancel", cmd_cancel))
    app.add_handler(CallbackQueryHandler(on_callback))
    app.add_handler(MessageHandler(filters.StatusUpdate.WEB_APP_DATA, on_webapp_data))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text_message))
    return app


async def run_webapp_standalone(runtime: BotRuntime) -> None:
    await runtime.webapp_server.start()
    log.info(
        "Running in standalone Mini App server mode on http://%s:%d",
        runtime.webapp_host,
        runtime.webapp_port,
    )
    stop_event = asyncio.Event()
    try:
        await stop_event.wait()
    finally:
        await runtime.webapp_server.stop()
        await runtime.shutdown()


def main():
    parser = argparse.ArgumentParser(description="OpenWrt Telegram Bot & Mini App Hub")
    parser.add_argument(
        "--webapp-only",
        action="store_true",
        help="Start only the local Telegram Mini App HTTP server for browser debugging",
    )
    parser.add_argument(
        "--config",
        default=SETTINGS_FILE,
        help="Path to settings.yaml configuration file",
    )
    args = parser.parse_args()

    runtime = create_runtime(settings_path=args.config)

    if args.webapp_only:
        asyncio.run(run_webapp_standalone(runtime))
        return

    app = build_bot_application(runtime)
    log.info("Bot is up.")
    # bootstrap_retries=-1: keep retrying on startup network errors (e.g. DNS /
    # WAN not ready yet at boot) instead of aborting and being respawned by procd.
    app.run_polling(bootstrap_retries=-1)


if __name__ == "__main__":
    main()
