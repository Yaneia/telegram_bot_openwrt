import copy
import gzip
import hashlib
import hmac
import json
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Optional

from adguard_client import AdGuardClient
from ats_client import AtsClient
from auth import AccessManager
from codec_utils import b64url_decode, b64url_encode, parse_int, safe_gzip_decompress
from control_plane import ControlPlane
from dtek_client import DtekClient
from ecoflow_client import EcoflowClient
from openwrt_client import OpenWrtClient
from unifi_client import UniFiClient


def encode_state_token(payload: Dict[str, Any]) -> str:
    """
    Serialize state dict into a compact token for URL fragment (#state=...).
    Uses gzip compression ('z.<b64url>') if it shrinks the payload, otherwise plain ('j.<b64url>').
    """
    raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = gzip.compress(raw_json, compresslevel=9)
    if len(compressed) < len(raw_json):
        return "z." + b64url_encode(compressed)
    return "j." + b64url_encode(raw_json)


def decode_state_token(token: str) -> Dict[str, Any]:
    """Decode a 'z.<b64url>' or 'j.<b64url>' state token."""
    if token.startswith("z."):
        raw = safe_gzip_decompress(b64url_decode(token[2:]))
        return json.loads(raw.decode("utf-8"))
    if token.startswith("j."):
        raw = b64url_decode(token[2:])
        return json.loads(raw.decode("utf-8"))
    raise ValueError("Unsupported state token prefix")


def sign_action_token(
    action_payload: Dict[str, Any],
    bot_token: str,
    user_id: Optional[int] = None,
) -> str:
    """Create a domain-separated 128-bit HMAC-signed single-use token for /start act_ deep-links."""
    if not bot_token:
        raise ValueError("bot_token is required")
    data = dict(action_payload)
    data["ts"] = int(time.time())
    data["n"] = os.urandom(6).hex()
    if user_id is not None:
        uid = parse_int(user_id, min_val=1)
        if uid is None:
            raise ValueError("user_id must be a positive integer")
        data["uid"] = uid
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = b64url_encode(raw)
    sig = hmac.new(
        bot_token.encode("utf-8"),
        b"tma-action-v2:" + b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()[:32]
    return f"{b64}.{sig}"


def verify_action_token(
    token: str,
    bot_token: str,
    max_age_sec: int = 300,
    expected_user_id: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Verify 128-bit HMAC-signed action token, anti-future-skew timestamp, and optional user_id binding."""
    if not token or not bot_token or "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    if not b64 or len(sig) != 32:
        return None
    expected = hmac.new(
        bot_token.encode("utf-8"),
        b"tma-action-v2:" + b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()[:32]
    if not hmac.compare_digest(sig.lower(), expected):
        return None
    try:
        data = json.loads(b64url_decode(b64).decode("utf-8"))
        if not isinstance(data, dict):
            return None
        ts = parse_int(data.get("ts"), min_val=1)
        if ts is None:
            return None
        now = time.time()
        if ts > now + 30:
            return None
        if max_age_sec > 0 and (now - ts) > max_age_sec:
            return None
        if expected_user_id is not None:
            exp_uid = parse_int(expected_user_id, min_val=1)
            tok_uid = parse_int(data.get("uid"), min_val=1)
            if exp_uid is None or tok_uid != exp_uid:
                return None
        return data
    except Exception:
        return None


async def build_serverless_snapshot(
    user_id: int,
    first_name: str,
    username: str,
    access: AccessManager,
    router_clients: Dict[str, OpenWrtClient],
    adguard: Optional[AdGuardClient],
    wol_hosts: Dict[str, Dict[str, str]],
    executor: ThreadPoolExecutor,
    bot_username: str = "",
    unifi: Optional[UniFiClient] = None,
    dtek: Optional[DtekClient] = None,
    ats: Optional[AtsClient] = None,
    ecoflow: Optional[EcoflowClient] = None,
    rpc_creds: Optional[Dict[str, Any]] = None,
    rpc_creds_provider: Optional[Callable[[int], Optional[Dict[str, Any]]]] = None,
    scope: Optional[str] = None,
) -> Dict[str, Any]:
    """Delegate snapshot collection to unified ControlPlane."""
    cp = ControlPlane(
        access=access,
        router_clients=router_clients,
        adguard=adguard,
        wol_hosts=wol_hosts,
        executor=executor,
        bot_username=bot_username,
        unifi=unifi,
        dtek=dtek,
        ats=ats,
        ecoflow=ecoflow,
        rpc_creds=rpc_creds,
        rpc_creds_provider=rpc_creds_provider,
    )
    return await cp.build_snapshot(
        user_id=user_id,
        first_name=first_name,
        username=username,
        scope=scope,
    )


def _short_ts(val: Any) -> str:
    """Compact ISO timestamps like '2026-12-01 18:20:45' -> '12-01 18:20' for tight URL budgets."""
    s = str(val or "")
    if len(s) >= 16 and s[:2] == "20" and s[4] == "-":
        return s[5:16]
    return s[:16]


def encode_combined_snapshot_with_budget(
    snapshot: Dict[str, Any],
    max_len: int = 1950,
) -> str:
    """
    Encode the complete combined snapshot (Home, Network & WOL, DTEK, Admin) into a single
    URL state token guaranteed <= max_len chars while preserving DTEK users, cache, and action stats.
    """
    snap_copy = copy.deepcopy(snapshot)

    # Step 0: Lossless cleanup of fields unused by the Mini App UI
    if isinstance(snap_copy.get("wifi"), dict) and snap_copy["wifi"].get("routers"):
        snap_copy["wifi"] = {
            **snap_copy["wifi"],
            "routers": [
                {k: r[k] for k in ("name", "ok", "enabled", "error") if k in r and r[k] is not None}
                for r in snap_copy["wifi"]["routers"]
            ],
        }
    if isinstance(snap_copy.get("ats"), dict) and snap_copy["ats"].get("ok"):
        a_copy = {k: v for k, v in snap_copy["ats"].items() if k != "ats_ip"}
        if isinstance(a_copy.get("phases"), list):
            a_copy["phases"] = [
                {k: v for k, v in ph.items() if k != "ip"}
                for ph in a_copy["phases"]
            ]
        if isinstance(a_copy.get("ev"), dict):
            a_copy["ev"] = {
                k: v
                for k, v in a_copy["ev"].items()
                if k in ("configured", "dtek_only", "night_only", "on", "work_state", "power_kw", "current_a")
            }
        snap_copy["ats"] = a_copy
    if isinstance(snap_copy.get("ecoflow"), dict):
        snap_copy["ecoflow"] = {k: v for k, v in snap_copy["ecoflow"].items() if k != "checked_ts"}
    if isinstance(snap_copy.get("adguard"), dict) and snap_copy["adguard"].get("enabled"):
        snap_copy["adguard"] = {
            k: v for k, v in snap_copy["adguard"].items() if k != "disabled_duration_ms"
        }
    if isinstance(snap_copy.get("routers"), list):
        clean_routers = []
        for r in snap_copy["routers"]:
            rc = {k: v for k, v in r.items() if k != "kernel"}
            if isinstance(rc.get("memory"), dict):
                rc["memory"] = {k: v for k, v in rc["memory"].items() if k != "available_bytes"}
            clean_routers.append(rc)
        snap_copy["routers"] = clean_routers

    token = encode_state_token(snap_copy)

    # Step 1: Strip PoE port details from UniFi devices first
    if len(token) > max_len and isinstance(snap_copy.get("unifi"), dict):
        u_copy = dict(snap_copy["unifi"])
        if u_copy.get("devices"):
            u_copy["devices"] = [{**d, "poe_ports": []} for d in u_copy["devices"]]
            snap_copy["unifi"] = u_copy
            token = encode_state_token(snap_copy)

    # Step 2: Defer heavy unifi.devices to background RPC before cutting DTEK data
    if len(token) > max_len and isinstance(snap_copy.get("unifi"), dict) and "devices" in snap_copy["unifi"]:
        u_copy = dict(snap_copy["unifi"])
        u_copy.pop("devices", None)
        snap_copy["unifi"] = u_copy
        token = encode_state_token(snap_copy)

    # Step 3: Compact DTEK timestamps & cap top lists while preserving unique_users, last_24h, cache, and 10 users
    if len(token) > max_len and isinstance(snap_copy.get("dtek"), dict) and snap_copy["dtek"].get("configured"):
        d_copy = dict(snap_copy["dtek"])
        if isinstance(d_copy.get("clicks"), dict):
            d_copy["clicks"] = {
                **d_copy["clicks"],
                "top_actions": [
                    {
                        "action": a.get("action"),
                        "event_type": a.get("event_type", ""),
                        "total": a.get("total", 0),
                        "last_24h": a.get("last_24h", 0),
                        "unique_users": a.get("unique_users", 0),
                    }
                    for a in (d_copy["clicks"].get("top_actions") or [])[:6]
                ],
            }
        if isinstance(d_copy.get("slots"), dict):
            d_copy["slots"] = {
                **d_copy["slots"],
                "top_queues": (d_copy["slots"].get("top_queues") or [])[:6],
            }
        if isinstance(d_copy.get("cache"), list):
            d_copy["cache"] = [
                {
                    "region": c.get("region"),
                    "emergency": bool(c.get("emergency")),
                    "source": c.get("source") or "",
                    "updated_at": _short_ts(c.get("updated_at")),
                }
                for c in d_copy["cache"]
            ]
        if isinstance(d_copy.get("recent_users"), list):
            d_copy["recent_users"] = [
                {
                    "user_id": u.get("user_id"),
                    "username": u.get("username") or "",
                    "first_name": (u.get("first_name") or "")[:20],
                    "thread_id": u.get("thread_id"),
                    "active": bool(u.get("active", True)),
                    "slots": u.get("slots") or [],
                    "updated_at": _short_ts(u.get("updated_at")),
                    "clicks_total": u.get("clicks_total", 0),
                    "clicks_24h": u.get("clicks_24h", 0),
                }
                for u in d_copy["recent_users"][:10]
            ]
        snap_copy["dtek"] = d_copy
        token = encode_state_token(snap_copy)

    # Step 4: Keep only guest WLANs in initial URL token (full WLANs + devices load via RPC)
    if len(token) > max_len and isinstance(snap_copy.get("unifi"), dict) and snap_copy["unifi"].get("wlans"):
        snap_copy["unifi"] = {
            **snap_copy["unifi"],
            "wlans": [w for w in snap_copy["unifi"]["wlans"] if w.get("is_guest")],
        }
        token = encode_state_token(snap_copy)

    # Step 5: Defer admin_users to background RPC so all 10 DTEK users stay in initial URL
    if len(token) > max_len and "admin_users" in snap_copy:
        snap_copy.pop("admin_users", None)
        token = encode_state_token(snap_copy)

    # Step 6: Trim DTEK recent_users gradually down to 5 if still over budget
    if len(token) > max_len and isinstance(snap_copy.get("dtek"), dict) and isinstance(snap_copy["dtek"].get("recent_users"), list):
        r_users = list(snap_copy["dtek"]["recent_users"])
        while len(token) > max_len and len(r_users) > 5:
            r_users.pop()
            snap_copy["dtek"] = {**snap_copy["dtek"], "recent_users": r_users}
            token = encode_state_token(snap_copy)

    # Step 7: Secondary trim (wol_hosts, dtek cache, remaining recent_users)
    if len(token) > max_len and snap_copy.get("wol_hosts"):
        snap_copy["wol_hosts"] = []
        token = encode_state_token(snap_copy)

    if len(token) > max_len and isinstance(snap_copy.get("dtek"), dict) and snap_copy["dtek"].get("cache"):
        snap_copy["dtek"] = {**snap_copy["dtek"], "cache": []}
        token = encode_state_token(snap_copy)

    if len(token) > max_len and isinstance(snap_copy.get("dtek"), dict) and isinstance(snap_copy["dtek"].get("recent_users"), list):
        r_users = list(snap_copy["dtek"]["recent_users"])
        while len(token) > max_len and r_users:
            r_users.pop()
            snap_copy["dtek"] = {**snap_copy["dtek"], "recent_users": r_users}
            token = encode_state_token(snap_copy)

    # Step 8: Hard <= max_len guarantee by dropping secondary sections before falling back to minimal bootstrap
    for key in ("routers", "unifi", "dtek", "ats", "ecoflow", "adguard", "wifi"):
        if len(token) <= max_len:
            break
        if key in snap_copy:
            snap_copy.pop(key, None)
            token = encode_state_token(snap_copy)

    if len(token) > max_len:
        minimal: Dict[str, Any] = {
            "serverless": True,
            "ts": snap_copy.get("ts", int(time.time())),
            "user": snap_copy.get("user", {}),
            "truncated": True,
        }
        if "rpc" in snap_copy:
            minimal["rpc"] = snap_copy["rpc"]
        token = encode_state_token(minimal)

    _d = snap_copy.get("dtek")
    logging.getLogger("state_codec").info(
        "combined state token: %d chars (budget %d), dtek recent_users kept: %d",
        len(token),
        max_len,
        len((_d or {}).get("recent_users") or []) if isinstance(_d, dict) else 0,
    )
    return token
