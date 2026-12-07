import asyncio
from collections import OrderedDict
import copy
import gzip
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
from typing import Dict, Any, Callable, Awaitable, Optional, Tuple, Union

import requests

from auth import AccessManager
from codec_utils import (
    b64url_decode,
    b64url_encode,
    parse_int,
    safe_gzip_decompress,
    suppress_insecure_tls_warning,
)
from state_codec import encode_state_token

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_AESGCM = True
except ImportError:
    AESGCM = None  # type: ignore
    HAS_AESGCM = False

log = logging.getLogger("rpc_bridge")

DEFAULT_RELAY_BASE = "https://ntfy.sh"
MAX_RPC_REPLY_BYTES = 3900
_REQ_ID_RE = re.compile(r"^[0-9a-fA-F]{12,32}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def derive_rpc_topic(bot_token: str) -> str:
    """Derive deterministic ntfy.sh request topic from BOT_TOKEN."""
    return (
        "owrt_q_"
        + hmac.new(bot_token.encode("utf-8"), b"tma-rpc-topic-v1", hashlib.sha256).hexdigest()[:16]
    )


def derive_user_rpc_key(bot_token: str, user_id: int, epoch: int = 0) -> str:
    """Derive a per-user 256-bit (64 hex chars) HMAC-SHA256 RPC key."""
    uid = parse_int(user_id, min_val=1)
    if uid is None:
        raise ValueError("user_id must be a positive integer")
    ep = int(epoch)
    if ep < 0:
        raise ValueError("epoch must be non-negative")
    return hmac.new(
        bot_token.encode("utf-8"),
        f"tma-rpc-user-v2:{uid}:{ep}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def derive_rpc_credentials(
    bot_token: str,
    user_id: int,
    epoch: int = 0,
    relay_base: str = DEFAULT_RELAY_BASE,
) -> Dict[str, Any]:
    """
    Derive RPC topic, relay URL, and per-user 256-bit encryption key from BOT_TOKEN + user_id + epoch.
    Passed inside the user-specific #state snapshot to an authorized Mini App user.
    """
    uid = parse_int(user_id, min_val=1)
    if uid is None:
        raise ValueError("user_id must be a positive integer")
    relay = (relay_base or DEFAULT_RELAY_BASE).strip().rstrip("/") or DEFAULT_RELAY_BASE
    creds: Dict[str, Any] = {
        "topic": derive_rpc_topic(bot_token),
        "uid": uid,
        "key": derive_user_rpc_key(bot_token, uid, epoch=epoch),
        "relay": relay,
    }
    if HAS_AESGCM:
        creds["alg"] = "a256gcm"
    return creds


def encrypt_user_rpc_request_aead(inner_text: str, user_id: int, user_key: str) -> str:
    """
    Encrypt and authenticate an outgoing RPC request using AES-256-GCM:
    'u3.<uid>.<iv24hex>.<b64url_ciphertext_and_tag>'.
    """
    if not HAS_AESGCM or AESGCM is None:
        raise RuntimeError("cryptography AESGCM is required for u3 packets")
    uid = parse_int(user_id, min_val=1)
    if uid is None or not _HEX64_RE.fullmatch(str(user_key or "")):
        raise ValueError("Valid user_id and 64-hex user_key are required")
    iv_bytes = os.urandom(12)
    iv_hex = iv_bytes.hex()
    aad = f"u3:{uid}:{iv_hex}".encode("ascii")
    ct = AESGCM(bytes.fromhex(user_key)).encrypt(iv_bytes, inner_text.encode("utf-8"), aad)
    return f"u3.{uid}.{iv_hex}.{b64url_encode(ct)}"


def decrypt_user_rpc_request_aead(
    packet: str,
    resolve_user_key: Callable[[int], Optional[str]],
) -> Optional[Tuple[int, str]]:
    """Verify AES-256-GCM tag and decrypt a 'u3.<uid>.<iv24hex>.<b64url>' packet."""
    if not HAS_AESGCM or AESGCM is None:
        return None
    try:
        parts = packet.strip().split(".")
        if len(parts) != 4 or parts[0] != "u3":
            return None
        _, raw_uid, iv_hex, b64_cipher = parts
        uid = parse_int(raw_uid, min_val=1)
        if uid is None or len(iv_hex) != 24:
            return None
        iv_bytes = bytes.fromhex(iv_hex)
        user_key = resolve_user_key(uid)
        if not user_key or not _HEX64_RE.fullmatch(user_key):
            return None
        ct = b64url_decode(b64_cipher)
        if len(ct) < 16 or len(ct) > 65536:
            return None
        aad = f"u3:{uid}:{iv_hex}".encode("ascii")
        plain_bytes = AESGCM(bytes.fromhex(user_key)).decrypt(iv_bytes, ct, aad)
        return uid, plain_bytes.decode("utf-8")
    except Exception:
        return None


def encrypt_rpc_aead_reply(raw_json_bytes: bytes, key_str: str) -> str:
    """Compress JSON bytes if smaller and encrypt as AES-256-GCM 'e3.<iv24hex>.<b64url>'."""
    if not HAS_AESGCM or AESGCM is None:
        raise RuntimeError("cryptography AESGCM is required for e3 packets")
    if not _HEX64_RE.fullmatch(str(key_str or "")):
        raise ValueError("64-hex user key is required for AES-256-GCM")
    gz_bytes = gzip.compress(raw_json_bytes, compresslevel=9)
    plain_bytes = gz_bytes if len(gz_bytes) < len(raw_json_bytes) else raw_json_bytes
    iv_bytes = os.urandom(12)
    iv_hex = iv_bytes.hex()
    aad = f"e3:{iv_hex}".encode("ascii")
    ct = AESGCM(bytes.fromhex(key_str)).encrypt(iv_bytes, plain_bytes, aad)
    return f"e3.{iv_hex}.{b64url_encode(ct)}"


def decrypt_rpc_aead_reply(packet: str, key_str: str) -> Optional[bytes]:
    """Verify AES-256-GCM tag and decrypt a 'e3.<iv24hex>.<b64url>' packet."""
    if not HAS_AESGCM or AESGCM is None:
        return None
    try:
        if not _HEX64_RE.fullmatch(str(key_str or "")):
            return None
        parts = packet.strip().split(".")
        if len(parts) != 3 or parts[0] != "e3":
            return None
        _, iv_hex, b64_cipher = parts
        if len(iv_hex) != 24:
            return None
        iv_bytes = bytes.fromhex(iv_hex)
        ct = b64url_decode(b64_cipher)
        if len(ct) < 16:
            return None
        aad = f"e3:{iv_hex}".encode("ascii")
        plain_bytes = AESGCM(bytes.fromhex(key_str)).decrypt(iv_bytes, ct, aad)
        if plain_bytes[:2] == b"\x1f\x8b":
            return safe_gzip_decompress(plain_bytes)
        return plain_bytes
    except Exception:
        return None


def _xor_keystream(data: bytes, key_str: str, nonce_str: str) -> bytes:
    out = bytearray(len(data))
    block_count = (len(data) + 31) // 32
    for i in range(block_count):
        seed = f"{key_str}:{nonce_str}:{i}".encode("ascii")
        ks = hashlib.sha256(seed).digest()
        start = i * 32
        end = min(start + 32, len(data))
        for j in range(start, end):
            out[j] = data[j] ^ ks[j - start]
    return bytes(out)


def encrypt_user_rpc_request(inner_text: str, user_id: int, user_key: str) -> str:
    """
    Encrypt and authenticate an outgoing RPC request as 'u2.<uid>.<nonce>.<mac>.<b64url>'.
    Uses XOR-SHA256 keystream + HMAC-SHA256 (32 hex chars) keyed with the per-user key.
    """
    uid = parse_int(user_id, min_val=1)
    if uid is None or not user_key:
        raise ValueError("Valid user_id and user_key are required")
    nonce_str = os.urandom(8).hex()
    plain_bytes = inner_text.encode("utf-8")
    cipher_bytes = _xor_keystream(plain_bytes, user_key, nonce_str)
    mac_prefix = f"{user_key}:{uid}:{nonce_str}:mac:".encode("ascii")
    mac_hex = hmac.new(
        user_key.encode("utf-8"),
        mac_prefix + cipher_bytes,
        hashlib.sha256,
    ).hexdigest()[:32]
    return f"u2.{uid}.{nonce_str}.{mac_hex}.{b64url_encode(cipher_bytes)}"


def decrypt_user_rpc_request(
    packet: str,
    resolve_user_key: Callable[[int], Optional[str]],
) -> Optional[Tuple[int, str]]:
    """
    Verify HMAC-SHA256 and decrypt a 'u2.<uid>.<nonce>.<mac>.<b64url>' RPC request packet.
    Returns (authenticated_uid, plaintext_str) or None if unauthorized/tampered.
    """
    try:
        parts = packet.strip().split(".")
        if len(parts) != 5 or parts[0] != "u2":
            return None
        _, raw_uid, nonce_str, mac_hex, b64_cipher = parts
        uid = parse_int(raw_uid, min_val=1)
        if uid is None or not nonce_str or len(mac_hex) != 32:
            return None
        user_key = resolve_user_key(uid)
        if not user_key:
            return None
        cipher_bytes = b64url_decode(b64_cipher)
        mac_prefix = f"{user_key}:{uid}:{nonce_str}:mac:".encode("ascii")
        expected_mac = hmac.new(
            user_key.encode("utf-8"),
            mac_prefix + cipher_bytes,
            hashlib.sha256,
        ).hexdigest()[:32]
        if not hmac.compare_digest(mac_hex.lower(), expected_mac):
            return None
        plain_bytes = _xor_keystream(cipher_bytes, user_key, nonce_str)
        return uid, plain_bytes.decode("utf-8")
    except Exception:
        return None


def encrypt_rpc_packet(inner_text: str, key_str: str) -> str:
    """
    Encrypt a string (such as a 'z.<gzip>' token or JSON string) into 'e1.<nonce>.<mac>.<b64url>'.
    Uses SHA-256 stream cipher + SHA-256 MAC so both Python stdlib and browser WebCrypto work natively.
    """
    nonce_str = os.urandom(8).hex()
    plain_bytes = inner_text.encode("utf-8")
    cipher_bytes = _xor_keystream(plain_bytes, key_str, nonce_str)
    mac_prefix = f"{key_str}:{nonce_str}:mac:".encode("ascii")
    mac_hex = hashlib.sha256(mac_prefix + cipher_bytes).hexdigest()[:24]
    return f"e1.{nonce_str}.{mac_hex}.{b64url_encode(cipher_bytes)}"


def decrypt_rpc_packet(packet: str, key_str: str) -> Optional[str]:
    """
    Verify MAC and decrypt an 'e1.<nonce>.<mac>.<b64url>' packet.
    Returns the decrypted inner UTF-8 string, or None if invalid.
    """
    try:
        parts = packet.strip().split(".")
        if len(parts) != 4 or parts[0] != "e1":
            return None
        _, nonce_str, mac_hex, b64_cipher = parts
        cipher_bytes = b64url_decode(b64_cipher)
        mac_prefix = f"{key_str}:{nonce_str}:mac:".encode("ascii")
        expected_mac = hashlib.sha256(mac_prefix + cipher_bytes).hexdigest()[:24]
        if not hmac.compare_digest(mac_hex, expected_mac):
            return None
        plain_bytes = _xor_keystream(cipher_bytes, key_str, nonce_str)
        return plain_bytes.decode("utf-8")
    except Exception:
        return None


def encrypt_rpc_gzip_bytes(raw_json_bytes: bytes, key_str: str) -> str:
    """
    Compress JSON bytes with gzip once, encrypt directly, and format as
    'e2.<nonce>.<mac>.<b64url>' (avoids double base64url overhead vs 'e1.').
    """
    nonce_str = os.urandom(8).hex()
    gz_bytes = gzip.compress(raw_json_bytes, compresslevel=9)
    plain_bytes = gz_bytes if len(gz_bytes) < len(raw_json_bytes) else raw_json_bytes
    cipher_bytes = _xor_keystream(plain_bytes, key_str, nonce_str)
    mac_prefix = f"{key_str}:{nonce_str}:mac:".encode("ascii")
    mac_hex = hashlib.sha256(mac_prefix + cipher_bytes).hexdigest()[:24]
    return f"e2.{nonce_str}.{mac_hex}.{b64url_encode(cipher_bytes)}"


def decrypt_rpc_gzip_bytes(packet: str, key_str: str) -> Optional[bytes]:
    """Verify MAC and decrypt an 'e2.<nonce>.<mac>.<b64url>' packet back to raw JSON bytes."""
    try:
        parts = packet.strip().split(".")
        if len(parts) != 4 or parts[0] != "e2":
            return None
        _, nonce_str, mac_hex, b64_cipher = parts
        cipher_bytes = b64url_decode(b64_cipher)
        mac_prefix = f"{key_str}:{nonce_str}:mac:".encode("ascii")
        expected_mac = hashlib.sha256(mac_prefix + cipher_bytes).hexdigest()[:24]
        if not hmac.compare_digest(mac_hex, expected_mac):
            return None
        plain_bytes = _xor_keystream(cipher_bytes, key_str, nonce_str)
        if plain_bytes[:2] == b"\x1f\x8b":
            return safe_gzip_decompress(plain_bytes)
        return plain_bytes
    except Exception:
        return None


def build_bounded_rpc_reply(
    response_dict: Dict[str, Any],
    key_str: str,
    use_v2: bool = True,
    max_bytes: int = MAX_RPC_REPLY_BYTES,
    use_aead: bool = False,
) -> str:
    """
    Encrypt response_dict for ntfy.sh while strictly keeping final UTF-8 packet length <= max_bytes
    (below ntfy's 4096-byte attachment threshold). Does not mutate response_dict.
    """
    def _encode_reply(resp_obj: Dict[str, Any]) -> str:
        if use_aead and HAS_AESGCM and _HEX64_RE.fullmatch(str(key_str or "")):
            raw_bytes = json.dumps(resp_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return encrypt_rpc_aead_reply(raw_bytes, key_str)
        if use_v2:
            raw_bytes = json.dumps(resp_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return encrypt_rpc_gzip_bytes(raw_bytes, key_str)
        return encrypt_rpc_packet(encode_state_token(resp_obj), key_str)

    resp_copy = copy.deepcopy(response_dict)
    pkt = _encode_reply(resp_copy)
    if len(pkt.encode("utf-8")) <= max_bytes:
        return pkt

    snap = resp_copy.get("snapshot")
    if isinstance(snap, dict):
        # 1. Strip unused wifi interfaces and PoE port details
        if isinstance(snap.get("wifi"), dict) and snap["wifi"].get("routers"):
            snap["wifi"]["routers"] = [
                {k: v for k, v in r.items() if k != "interfaces"}
                for r in snap["wifi"]["routers"]
            ]
        if isinstance(snap.get("unifi"), dict) and snap["unifi"].get("devices"):
            snap["unifi"]["devices"] = [{**d, "poe_ports": []} for d in snap["unifi"]["devices"]]
        pkt = _encode_reply(resp_copy)
        if len(pkt.encode("utf-8")) <= max_bytes:
            return pkt

        # 2. Cap DTEK top lists safely while keeping all fields
        if isinstance(snap.get("dtek"), dict) and snap["dtek"].get("configured"):
            d_copy = snap["dtek"]
            if isinstance(d_copy.get("clicks"), dict) and d_copy["clicks"].get("top_actions"):
                d_copy["clicks"]["top_actions"] = d_copy["clicks"]["top_actions"][:8]
            if isinstance(d_copy.get("recent_users"), list) and len(d_copy["recent_users"]) > 12:
                d_copy["recent_users"] = d_copy["recent_users"][:12]
            pkt = _encode_reply(resp_copy)
            if len(pkt.encode("utf-8")) <= max_bytes:
                return pkt

        # 3. Trim unifi devices one by one; if none fit, drop the 'devices' key so UI preserves cache/loading state
        if isinstance(snap.get("unifi"), dict) and isinstance(snap["unifi"].get("devices"), list):
            devs = snap["unifi"]["devices"]
            while len(pkt.encode("utf-8")) > max_bytes and devs:
                devs.pop()
                if not devs:
                    snap["unifi"].pop("devices", None)
                pkt = _encode_reply(resp_copy)
            if len(pkt.encode("utf-8")) <= max_bytes:
                return pkt

        # 4. Trim DTEK recent_users one by one down to 4 first, then to 0 if still over limit
        if isinstance(snap.get("dtek"), dict) and isinstance(snap["dtek"].get("recent_users"), list):
            r_users = snap["dtek"]["recent_users"]
            while len(pkt.encode("utf-8")) > max_bytes and len(r_users) > 4:
                r_users.pop()
                pkt = _encode_reply(resp_copy)

        # 5. Extreme fallback: drop secondary snapshot keys until under max_bytes
        if len(pkt.encode("utf-8")) > max_bytes and isinstance(snap.get("dtek"), dict) and snap["dtek"].get("cache"):
            snap["dtek"]["cache"] = []
            pkt = _encode_reply(resp_copy)

        if len(pkt.encode("utf-8")) > max_bytes and isinstance(snap.get("dtek"), dict) and isinstance(snap["dtek"].get("recent_users"), list):
            r_users = snap["dtek"]["recent_users"]
            while len(pkt.encode("utf-8")) > max_bytes and r_users:
                r_users.pop()
                pkt = _encode_reply(resp_copy)

        for drop_key in ("admin_users", "wol_hosts", "routers", "unifi", "dtek", "ats", "ecoflow", "adguard", "wifi"):
            if len(pkt.encode("utf-8")) <= max_bytes:
                break
            if drop_key in snap:
                snap.pop(drop_key, None)
                pkt = _encode_reply(resp_copy)

    # Final safety net even if message or snapshot itself is abnormally huge
    if len(pkt.encode("utf-8")) > max_bytes:
        minimal: Dict[str, Any] = {
            "ok": bool(resp_copy.get("ok", True)),
            "message": str(resp_copy.get("message") or "")[:240],
            "truncated": True,
        }
        if resp_copy.get("error"):
            minimal["error"] = str(resp_copy["error"])[:240]
        pkt = _encode_reply(minimal)

    return pkt


class ServerlessRpcBridge:
    """
    Zero-port outbound HTTPS RPC bridge for the Telegram Mini App.
    Listens on an outbound HTTPS stream (ntfy.sh) and executes Mini App commands in real time
    so the Mini App never closes and never spams the Telegram chat.
    """

    def __init__(
        self,
        bot_token: str,
        loop: asyncio.AbstractEventLoop,
        handle_rpc_async: Optional[Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]]] = None,
        handle_rpc_Async: Optional[Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]]] = None,
        access_manager: Optional[AccessManager] = None,
        resolve_user_key: Optional[Callable[[int], Optional[str]]] = None,
        relay_base: str = DEFAULT_RELAY_BASE,
        verify_tls: Union[bool, str] = True,
    ):
        handler = handle_rpc_async or handle_rpc_Async
        if handler is None:
            raise ValueError("handle_rpc_async callback is required")
        if resolve_user_key is None and access_manager is None:
            raise ValueError("access_manager or resolve_user_key callback is required")

        def _default_resolve_key(uid: int) -> Optional[str]:
            assert access_manager is not None
            if not access_manager.is_authorized(uid):
                return None
            return derive_user_rpc_key(
                bot_token,
                uid,
                epoch=access_manager.get_user_epoch(uid),
            )

        self.relay_base = (relay_base or DEFAULT_RELAY_BASE).rstrip("/")
        self.verify_tls: Union[bool, str] = verify_tls
        self.req_topic = derive_rpc_topic(bot_token)
        self._resolve_user_key = resolve_user_key or _default_resolve_key
        self.loop = loop
        self.handle_rpc_async = handler
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._replay_lock = threading.Lock()
        self._seen_req_ids: OrderedDict[str, float] = OrderedDict()
        self._pub_lock = threading.Lock()
        self._pub_session = requests.Session()
        self._pub_session.verify = self.verify_tls
        self._listen_session_lock = threading.Lock()
        self._listen_session: Optional[requests.Session] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._listen_loop, name="tma-rpc-bridge", daemon=True
        )
        self._thread.start()
        log.info("Serverless RPC Bridge active (zero inbound ports, background Mini App sync enabled).")

    def stop(self) -> None:
        self._stop_event.set()
        with self._listen_session_lock:
            if self._listen_session is not None:
                try:
                    self._listen_session.close()
                except Exception:
                    pass
                self._listen_session = None
        with self._pub_lock:
            try:
                self._pub_session.close()
            except Exception:
                pass
        if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=3.0)

    def close(self) -> None:
        """Alias for stop() to match client resource cleanup interface."""
        self.stop()

    def _post_reply(self, res_url: str, data_bytes: bytes) -> None:
        with self._pub_lock:
            last_exc: Optional[Exception] = None
            for attempt in range(2):
                try:
                    with suppress_insecure_tls_warning(self.verify_tls):
                        resp = self._pub_session.post(
                            res_url,
                            data=data_bytes,
                            headers={"Title": "rpc", "Cache": "yes"},
                            timeout=(4, 8),
                            verify=self.verify_tls,
                        )
                    resp.raise_for_status()
                    return
                except requests.RequestException as exc:
                    last_exc = exc
                    try:
                        self._pub_session.close()
                    except Exception:
                        pass
                    self._pub_session = requests.Session()
                    self._pub_session.verify = self.verify_tls
                    if attempt == 0:
                        time.sleep(0.25)
            if last_exc is not None:
                raise last_exc

    def _validate_and_record_request(self, req_id: str, raw_ts: Any) -> bool:
        """Validate strict req_id format, timestamp freshness (-120s..+30s), and LRU/TTL replay cache."""
        if not isinstance(req_id, str) or not _REQ_ID_RE.fullmatch(req_id):
            return False
        req_ts = parse_int(raw_ts, min_val=1)
        if req_ts is None:
            return False
        now = time.time()
        if req_ts < now - 120 or req_ts > now + 30:
            return False
        with self._replay_lock:
            stale = [k for k, seen_at in self._seen_req_ids.items() if now - seen_at > 180]
            for k in stale:
                self._seen_req_ids.pop(k, None)
            if req_id in self._seen_req_ids:
                return False
            self._seen_req_ids[req_id] = now
            while len(self._seen_req_ids) > 1024:
                self._seen_req_ids.popitem(last=False)
        return True

    def _new_listen_session(self) -> requests.Session:
        session = requests.Session()
        session.verify = self.verify_tls
        with self._listen_session_lock:
            old = self._listen_session
            self._listen_session = session
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        return session

    def _listen_loop(self) -> None:
        session = self._new_listen_session()
        first_connect = True
        backoff = 1.0
        try:
            while not self._stop_event.is_set():
                since_param = "15s" if first_connect else "60s"
                stream_url = f"{self.relay_base}/{self.req_topic}/json?since={since_param}"
                try:
                    with suppress_insecure_tls_warning(self.verify_tls):
                        cm = session.get(stream_url, stream=True, timeout=(6, 65))
                    with cm as resp:
                        if resp.status_code != 200:
                            retry_after = parse_int(resp.headers.get("Retry-After"), min_val=1)
                            wait_s = max(backoff, float(retry_after or (10.0 if resp.status_code == 429 else 2.0)))
                            log.warning(
                                "RPC stream HTTP %s from %s; reconnecting in %.1fs",
                                resp.status_code,
                                self.relay_base,
                                wait_s,
                            )
                            session = self._new_listen_session()
                            backoff = min(backoff * 2.0, 20.0)
                            self._stop_event.wait(wait_s)
                            continue
                        first_connect = False
                        for raw_line in resp.iter_lines(decode_unicode=True):
                            if self._stop_event.is_set():
                                break
                            if not raw_line:
                                continue
                            backoff = 1.0
                            try:
                                ev = json.loads(raw_line)
                            except ValueError:
                                continue
                            if not isinstance(ev, dict) or ev.get("event") != "message":
                                continue
                            msg_text = ev.get("message") or ""
                            if not isinstance(msg_text, str):
                                continue
                            if msg_text.startswith("u3."):
                                auth_res = decrypt_user_rpc_request_aead(msg_text, self._resolve_user_key)
                            elif msg_text.startswith("u2."):
                                auth_res = decrypt_user_rpc_request(msg_text, self._resolve_user_key)
                            else:
                                continue
                            if not auth_res:
                                continue
                            auth_uid, decrypted = auth_res
                            try:
                                req_data = json.loads(decrypted)
                            except ValueError:
                                continue
                            if not isinstance(req_data, dict):
                                continue
                            req_id = str(req_data.get("req_id") or "")
                            if not self._validate_and_record_request(req_id, req_data.get("ts")):
                                continue

                            asyncio.run_coroutine_threadsafe(
                                self._process_and_reply(req_id, auth_uid, req_data),
                                self.loop,
                            )
                except Exception as e:
                    if not self._stop_event.is_set():
                        log.warning("RPC stream reconnect (%s); retrying in %.1fs", e, backoff)
                        session = self._new_listen_session()
                        self._stop_event.wait(backoff)
                        backoff = min(backoff * 2.0, 20.0)
        finally:
            try:
                session.close()
            except Exception:
                pass
            with self._listen_session_lock:
                if self._listen_session is session:
                    self._listen_session = None

    async def _process_and_reply(
        self,
        req_id: str,
        auth_uid: int,
        req_data: Dict[str, Any],
    ) -> None:
        if not isinstance(req_id, str) or not _REQ_ID_RE.fullmatch(req_id):
            return
        reply_key = self._resolve_user_key(auth_uid)
        if not reply_key:
            return

        # Pin authenticated caller ID without overwriting payload["user_id"] (used by user_add/user_remove)
        safe_req = {**req_data, "_auth_user_id": auth_uid}
        try:
            response_dict = await self.handle_rpc_async(safe_req)
        except Exception as e:
            log.warning("RPC handler error: %s", e)
            response_dict = {"ok": False, "error": str(e)}

        try:
            reply_key = self._resolve_user_key(auth_uid) or reply_key
            ver_num = parse_int(req_data.get("v")) or 1
            use_v2 = ver_num >= 2
            use_aead = (ver_num >= 3) and HAS_AESGCM
            encrypted_reply = build_bounded_rpc_reply(
                response_dict, reply_key, use_v2=use_v2, use_aead=use_aead
            )
            reply_bytes = encrypted_reply.encode("utf-8")
            res_topic = f"owrt_r_{req_id}"
            res_url = f"{self.relay_base}/{res_topic}"
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None,
                self._post_reply,
                res_url,
                reply_bytes,
            )
            log.info(
                "RPC reply sent for request %s (uid=%s, %s, %d bytes)",
                req_id,
                auth_uid,
                req_data.get("action"),
                len(reply_bytes),
            )
        except Exception as e:
            log.warning("Failed to publish RPC reply for %s: %s", req_id, e)
