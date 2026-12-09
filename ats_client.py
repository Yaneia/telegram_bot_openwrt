import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
from dataclasses import dataclass, field
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import re
import socket
import struct
import threading
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple
import zlib

log = logging.getLogger("ats")

TUYA_TCP_PORT = 6668

CMD_SESS_KEY_NEG_START = 0x03
CMD_SESS_KEY_NEG_RESP = 0x04
CMD_SESS_KEY_NEG_FINISH = 0x05
CMD_CONTROL = 0x07
CMD_HEART_BEAT = 0x09
CMD_DP_QUERY = 0x0A
CMD_CONTROL_NEW = 0x0D
CMD_DP_QUERY_NEW = 0x10
CMD_UPDATEDPS = 0x12

NO_VERSION_HEADER_CMDS = {
    CMD_SESS_KEY_NEG_START,
    CMD_SESS_KEY_NEG_RESP,
    CMD_SESS_KEY_NEG_FINISH,
    CMD_HEART_BEAT,
    CMD_DP_QUERY,
    CMD_DP_QUERY_NEW,
    CMD_UPDATEDPS,
}


class AtsError(RuntimeError):
    pass


def _get_crypto():
    """Lazy import of cryptography so missing OpenWrt opkg package never aborts bot startup."""
    try:
        from cryptography.hazmat.primitives import padding as sym_padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return sym_padding, Cipher, algorithms, modes, AESGCM
    except ImportError as exc:
        raise AtsError(
            "Для работы модуля АВР на OpenWrt нужен пакет cryptography "
            "(opkg update && opkg install python3-cryptography)"
        ) from exc


def _aes_ecb_encrypt(key: bytes, data: bytes, pad: bool = True) -> bytes:
    sym_padding, Cipher, algorithms, modes, _ = _get_crypto()
    if pad:
        padder = sym_padding.PKCS7(128).padder()
        data = padder.update(data) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(data) + enc.finalize()


def _aes_ecb_decrypt(key: bytes, data: bytes, unpad: bool = True) -> bytes:
    sym_padding, Cipher, algorithms, modes, _ = _get_crypto()
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    raw = dec.update(data) + dec.finalize()
    if unpad:
        unpadder = sym_padding.PKCS7(128).unpadder()
        return unpadder.update(raw) + unpadder.finalize()
    return raw


def _extract_json_object(buf: bytes) -> Optional[Dict[str, Any]]:
    start = buf.find(b"{")
    end = buf.rfind(b"}")
    if start != -1 and end != -1 and end > start:
        try:
            return json.loads(buf[start : end + 1].decode("utf-8", errors="replace"))
        except Exception:
            return None
    return None


def _measure_tcp_rtt(ip: str, port: int = TUYA_TCP_PORT, timeout: float = 0.7) -> Tuple[bool, Optional[float]]:
    t0 = time.perf_counter()
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        rtt_ms = (time.perf_counter() - t0) * 1000.0
        sock.close()
        return True, round(rtt_ms, 2)
    except Exception:
        return False, None


class TuyaLocalSession:
    """Outbound-only Tuya LAN TCP:6668 session supporting protocol v3.5, v3.4, and v3.3."""

    def __init__(
        self,
        ip: str,
        local_key: str,
        dev_id: Optional[str] = None,
        version: float = 3.5,
        connect_timeout: float = 1.2,
        io_timeout: float = 1.8,
    ):
        self.ip = ip
        self.real_key = local_key.encode("latin1")
        if len(self.real_key) != 16:
            raise ValueError(f"Local key должен быть ровно 16 байт, получено: {len(self.real_key)}")
        self.dev_id = dev_id or ""
        self.version = version
        self.connect_timeout = connect_timeout
        self.io_timeout = io_timeout
        self.seqno = 1
        self.session_key = self.real_key
        self.sock: Optional[socket.socket] = None
        self.tcp_connected = False
        self.rx_buf = bytearray()

    def connect(self) -> None:
        self.sock = socket.create_connection((self.ip, TUYA_TCP_PORT), timeout=self.connect_timeout)
        self.tcp_connected = True
        self.sock.settimeout(self.io_timeout)
        self.session_key = self.real_key
        if self.version in (3.4, 3.5):
            self._negotiate_session_key()

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def _pack_packet(self, cmd: int, payload: bytes, encrypt: bool = True) -> bytes:
        _, _, _, _, AESGCM = _get_crypto()
        seq = self.seqno
        self.seqno += 1

        if self.version >= 3.3 and cmd not in NO_VERSION_HEADER_CMDS:
            ver_str = f"{self.version:.1f}".encode("ascii")
            payload = ver_str + (b"\x00" * 12) + payload

        if self.version == 3.5:
            iv = os.urandom(12)
            length = 12 + len(payload) + 16
            header = struct.pack(">IHIII", 0x00006699, 0, seq, cmd, length)
            aad = header[4:18]
            ct_tag = AESGCM(self.session_key).encrypt(iv, payload, aad)
            return header + iv + ct_tag + struct.pack(">I", 0x00009966)

        if self.version == 3.4:
            enc_payload = _aes_ecb_encrypt(self.session_key, payload, pad=True) if encrypt else payload
            length = len(enc_payload) + 36
            header = struct.pack(">IIII", 0x000055AA, seq, cmd, length)
            sig = hmac.new(self.session_key, header + enc_payload, hashlib.sha256).digest()
            return header + enc_payload + sig + struct.pack(">I", 0x0000AA55)

        enc_payload = _aes_ecb_encrypt(self.session_key, payload, pad=True) if (self.version == 3.3 and encrypt) else payload
        length = len(enc_payload) + 8
        header = struct.pack(">IIII", 0x000055AA, seq, cmd, length)
        crc = zlib.crc32(header + enc_payload) & 0xFFFFFFFF
        return header + enc_payload + struct.pack(">II", crc, 0x0000AA55)

    def _try_extract_frame(self) -> Optional[Tuple[int, int, bytes]]:
        _, _, _, _, AESGCM = _get_crypto()
        while len(self.rx_buf) >= 4:
            prefix = struct.unpack(">I", self.rx_buf[:4])[0]
            if prefix in (0x000055AA, 0x00006699):
                break
            del self.rx_buf[0]

        if len(self.rx_buf) < 16:
            return None

        prefix = struct.unpack(">I", self.rx_buf[:4])[0]

        if prefix == 0x00006699:
            if len(self.rx_buf) < 18:
                return None
            _, _unk, _seq, cmd, length = struct.unpack(">IHIII", self.rx_buf[:18])
            total_len = 18 + length + 4
            if len(self.rx_buf) < total_len:
                return None
            frame = bytes(self.rx_buf[:total_len])
            del self.rx_buf[:total_len]

            aad = frame[4:18]
            iv = frame[18:30]
            ct_and_tag = frame[30 : 18 + length]
            dec = AESGCM(self.session_key).decrypt(iv, ct_and_tag, aad)
            if len(dec) >= 4 and struct.unpack(">I", dec[:4])[0] == 0:
                dec = dec[4:]
            if len(dec) >= 15 and dec[:3] in (b"3.3", b"3.4", b"3.5"):
                dec = dec[15:]
            return cmd, 0, dec

        _, _seq, cmd, length = struct.unpack(">IIII", self.rx_buf[:16])
        total_len = 16 + length
        if len(self.rx_buf) < total_len:
            return None
        frame = bytes(self.rx_buf[:total_len])
        del self.rx_buf[:total_len]

        if self.version == 3.4:
            body = frame[16 : total_len - 36]
            rx_hmac = frame[total_len - 36 : total_len - 4]
            calc_hmac = hmac.new(self.session_key, frame[: total_len - 36], hashlib.sha256).digest()
            if not hmac.compare_digest(rx_hmac, calc_hmac):
                raise ValueError("Ошибка HMAC-SHA256")
            retcode = 0
            if len(body) >= 4 and (len(body) - 4) % 16 == 0:
                retcode = struct.unpack(">I", body[:4])[0]
                body = body[4:]
            dec = _aes_ecb_decrypt(self.session_key, body, unpad=True) if body else b""
            if len(dec) >= 15 and dec[:3] in (b"3.3", b"3.4", b"3.5"):
                dec = dec[15:]
            return cmd, retcode, dec

        body = frame[16 : total_len - 8]
        retcode = 0
        if len(body) >= 4 and ((len(body) - 4) % 16 == 0 or body[:4] == b"\x00\x00\x00\x00"):
            retcode = struct.unpack(">I", body[:4])[0]
            body = body[4:]
        dec = body
        if self.version == 3.3 and len(body) > 0 and len(body) % 16 == 0:
            try:
                dec = _aes_ecb_decrypt(self.session_key, body, unpad=True)
            except Exception:
                dec = body
        if len(dec) >= 15 and dec[:3] in (b"3.1", b"3.2", b"3.3"):
            dec = dec[15:]
        return cmd, retcode, dec

    def _recv_frame(self, wait_timeout: Optional[float] = None) -> Optional[Tuple[int, int, bytes]]:
        if not self.sock:
            return None
        prev_timeout = self.sock.gettimeout()
        effective = wait_timeout if wait_timeout is not None else self.io_timeout
        self.sock.settimeout(effective)
        try:
            deadline = time.monotonic() + effective
            while True:
                parsed = self._try_extract_frame()
                if parsed is not None:
                    return parsed
                if time.monotonic() >= deadline:
                    return None
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise ConnectionError("Устройство закрыло TCP-соединение.")
                self.rx_buf.extend(chunk)
        except socket.timeout:
            return None
        finally:
            if self.sock:
                try:
                    self.sock.settimeout(prev_timeout)
                except Exception:
                    pass

    def _negotiate_session_key(self) -> None:
        _, _, _, _, AESGCM = _get_crypto()
        assert self.sock is not None
        local_nonce = os.urandom(16)
        self.sock.sendall(self._pack_packet(CMD_SESS_KEY_NEG_START, local_nonce))

        resp = self._recv_frame(wait_timeout=self.io_timeout)
        if not resp:
            raise TimeoutError(f"Нет ответа на SESS_KEY_NEG_START (v{self.version})")
        cmd, _ret, payload = resp
        if cmd != CMD_SESS_KEY_NEG_RESP or len(payload) < 48:
            raise ValueError(f"Неожиданный ответ рукопожатия v{self.version}: cmd={cmd}, len={len(payload)}")

        remote_nonce = payload[:16]
        remote_hmac = payload[16:48]
        expected_hmac = hmac.new(self.real_key, local_nonce, hashlib.sha256).digest()
        if not hmac.compare_digest(remote_hmac, expected_hmac):
            raise ValueError("Не совпал HMAC ответа устройства — неверный local key!")

        finish_hmac = hmac.new(self.real_key, remote_nonce, hashlib.sha256).digest()
        self.sock.sendall(self._pack_packet(CMD_SESS_KEY_NEG_FINISH, finish_hmac))

        xored = bytes(a ^ b for a, b in zip(local_nonce, remote_nonce))
        if self.version == 3.4:
            self.session_key = _aes_ecb_encrypt(self.real_key, xored, pad=False)[:16]
        else:
            ct_and_tag = AESGCM(self.real_key).encrypt(local_nonce[:12], xored, None)
            self.session_key = ct_and_tag[:16]

    def send_json(self, cmd: int, obj: Optional[Dict[str, Any]] = None) -> None:
        assert self.sock is not None
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8") if obj is not None else b"{}"
        self.sock.sendall(self._pack_packet(cmd, raw))

    def _drain_messages(
        self,
        merged_dps: Dict[str, Any],
        duration: float,
        stop_after_dps_idle: Optional[float] = None,
    ) -> bool:
        end = time.monotonic() + duration
        got_dps = False
        while time.monotonic() < end:
            rem = max(0.05, end - time.monotonic())
            frame = self._recv_frame(wait_timeout=min(0.25, rem))
            if not frame:
                continue
            _cmd, _retcode, payload = frame
            parsed = _extract_json_object(payload)
            if parsed is None:
                continue
            dps = parsed.get("dps")
            if dps is None and isinstance(parsed.get("data"), dict):
                dps = parsed["data"].get("dps")
            if isinstance(dps, dict):
                for k, v in dps.items():
                    merged_dps[str(k)] = v
                got_dps = True
                if stop_after_dps_idle is not None:
                    end = min(end, time.monotonic() + stop_after_dps_idle)
            if not self.dev_id:
                found_id = parsed.get("devId") or parsed.get("gwId") or (parsed.get("data") or {}).get("devId")
                if isinstance(found_id, str):
                    self.dev_id = found_id
        return got_dps

    def set_dps(self, dps_updates: Dict[str, Any]) -> Dict[str, Any]:
        now_ts = int(time.time())
        if self.version >= 3.4:
            self.send_json(CMD_CONTROL_NEW, {"protocol": 5, "t": now_ts, "data": {"dps": dps_updates}})
        else:
            self.send_json(
                CMD_CONTROL,
                {"devId": self.dev_id, "uid": self.dev_id, "t": str(now_ts), "dps": dps_updates},
            )
        ack_dps: Dict[str, Any] = {}
        self._drain_messages(ack_dps, duration=0.8)
        return ack_dps

    def query_fast(self, refresh_dp_ids: Optional[List[int]] = None, listen_seconds: float = 0.5) -> Dict[str, Any]:
        merged_dps: Dict[str, Any] = {}
        if self.version >= 3.4:
            self.send_json(CMD_DP_QUERY_NEW, {})
        else:
            self.send_json(
                CMD_DP_QUERY,
                {"gwId": self.dev_id, "devId": self.dev_id, "uid": self.dev_id, "t": str(int(time.time()))},
            )
        self._drain_messages(
            merged_dps,
            duration=min(listen_seconds, 0.35) if refresh_dp_ids else listen_seconds,
            stop_after_dps_idle=0.12 if refresh_dp_ids else None,
        )

        if refresh_dp_ids:
            try:
                self.send_json(CMD_UPDATEDPS, {"dpId": refresh_dp_ids})
                self._drain_messages(
                    merged_dps,
                    duration=max(0.75, listen_seconds),
                    stop_after_dps_idle=0.2,
                )
            except Exception:
                pass
        return merged_dps


def parse_phase_meter_telemetry(dps: Dict[str, Any]) -> Dict[str, Any]:
    """Decode single-phase Tuya smart breaker telemetry DPs."""
    out: Dict[str, Any] = {}
    if isinstance(dps.get("16"), bool):
        out["relay_on"] = dps["16"]
    if isinstance(dps.get("116"), int):
        out["voltage_V"] = round(dps["116"] / 10.0, 1)
    if isinstance(dps.get("117"), int):
        out["current_A"] = round(dps["117"] / 1000.0, 3)
    if isinstance(dps.get("118"), int):
        out["power_W"] = dps["118"]
    if isinstance(dps.get("105"), int):
        out["frequency_Hz"] = round(dps["105"] / 10.0, 1)
    if isinstance(dps.get("104"), int):
        out["power_factor"] = round(dps["104"] / 1000.0, 3)
    if isinstance(dps.get("1"), int):
        out["total_energy_kWh"] = round(dps["1"] / 100.0, 2)
    if isinstance(dps.get("15"), int):
        out["leakage_mA"] = dps["15"]
    if isinstance(dps.get("9"), int):
        out["fault_code"] = dps["9"]
    return out


@dataclass
class WitnessDeviceSpec:
    label: str
    ip: str
    local_key: str
    dev_id: Optional[str] = None
    version: float = 3.5


@dataclass
class EvChargerSpec:
    enabled: bool = True
    ip: str = ""
    local_key: str = ""
    dev_id: Optional[str] = None
    version: float = 3.5
    switch_dp: str = "18"
    dtek_only: bool = True
    night_only: bool = False
    start_delay_sec: int = 300


@dataclass
class AtsConfig:
    enabled: bool = True
    ip: str = ""
    local_key: str = ""
    device_id: Optional[str] = None
    version: float = 3.5
    enforce_source_a: bool = True
    poll_interval_sec: float = 15.0
    notify_admins: bool = True
    notify_bot_token: str = ""
    notify_chat_id: str = ""
    notify_thread_id: Optional[int] = None
    state_file: str = ""  # persisted mode/since_ts (survives restarts); empty = in-memory only
    witnesses: List[WitnessDeviceSpec] = field(default_factory=list)
    ev_charger: Optional[EvChargerSpec] = None


def build_ats_config_from_settings_or_env(raw_cfg: Optional[Dict[str, Any]], base_dir: str) -> Optional[AtsConfig]:
    """
    Загружает конфигурацию АВР из `settings.yaml` (секция `ats:`),
    при необходимости дополняя полями из корневого `.env` и переменных окружения процесса.
    """
    env_map: Dict[str, str] = {}
    env_path = os.path.join(base_dir, ".env")
    if os.path.isfile(env_path):
        try:
            with open(env_path, "r", encoding="utf-8") as f:
                for raw_line in f:
                    s = raw_line.strip()
                    if not s or s.startswith("#") or "=" not in raw_line:
                        continue
                    k, v = raw_line.split("=", 1)
                    k = k.strip()
                    v = v.strip()
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                        v = v[1:-1]
                    if k and k not in env_map:
                        env_map[k] = v
        except Exception as exc:
            log.warning("Не удалось прочитать %s: %s", env_path, exc)

    for k, v in os.environ.items():
        if k.startswith("ATS_") or k.startswith("WITNESS_") or k.startswith("EV_CHARGER_"):
            env_map[k] = v

    cfg_dict = raw_cfg or {}
    if cfg_dict.get("enabled") is False:
        return None

    ip = str(cfg_dict.get("ip") or env_map.get("ATS_IP") or "").strip()
    local_key = str(cfg_dict.get("local_key") or env_map.get("ATS_LOCAL_KEY") or "").strip()
    if not ip or not local_key:
        return None

    dev_id = str(cfg_dict.get("device_id") or env_map.get("ATS_DEVICE_ID") or "").strip() or None
    ver_raw = cfg_dict.get("version") or env_map.get("ATS_VERSION") or 3.5
    try:
        version = float(ver_raw)
    except (TypeError, ValueError):
        version = 3.5

    enforce_a = bool(cfg_dict.get("enforce_source_a", True))
    poll_interval = max(5.0, float(cfg_dict.get("poll_interval_sec", 15.0)))
    notify_admins = bool(cfg_dict.get("notify_admins", True))

    notify_cfg = cfg_dict.get("notify") if isinstance(cfg_dict.get("notify"), dict) else {}
    notify_bot_token = str(notify_cfg.get("bot_token") or env_map.get("ATS_NOTIFY_BOT_TOKEN") or "").strip()
    notify_chat_id = str(notify_cfg.get("chat_id") or env_map.get("ATS_NOTIFY_CHAT_ID") or "").strip()
    thread_raw = notify_cfg.get("thread_id") or env_map.get("ATS_NOTIFY_THREAD_ID")
    try:
        notify_thread_id = int(thread_raw) if thread_raw not in (None, "") else None
    except (TypeError, ValueError):
        notify_thread_id = None

    witnesses: List[WitnessDeviceSpec] = []
    raw_witnesses = cfg_dict.get("witnesses")
    if isinstance(raw_witnesses, list) and raw_witnesses:
        for idx, item in enumerate(raw_witnesses):
            if not isinstance(item, dict):
                continue
            w_ip = str(item.get("ip") or "").strip()
            w_key = str(item.get("local_key") or item.get("key") or "").strip()
            if not w_ip or not w_key:
                continue
            w_lbl = str(item.get("label") or item.get("name") or chr(ord("a") + idx)).strip()
            w_id = str(item.get("device_id") or item.get("id") or "").strip() or None
            w_ver = float(item.get("version", 3.5))
            witnesses.append(WitnessDeviceSpec(label=w_lbl, ip=w_ip, local_key=w_key, dev_id=w_id, version=w_ver))
    elif isinstance(raw_witnesses, dict) and raw_witnesses:
        for lbl, item in raw_witnesses.items():
            if not isinstance(item, dict):
                continue
            w_ip = str(item.get("ip") or "").strip()
            w_key = str(item.get("local_key") or item.get("key") or "").strip()
            if not w_ip or not w_key:
                continue
            w_id = str(item.get("device_id") or item.get("id") or "").strip() or None
            w_ver = float(item.get("version", 3.5))
            witnesses.append(WitnessDeviceSpec(label=str(lbl), ip=w_ip, local_key=w_key, dev_id=w_id, version=w_ver))
    else:
        tags = sorted(
            k[len("WITNESS_") : -len("_IP")]
            for k in env_map
            if k.startswith("WITNESS_") and k.endswith("_IP") and len(k) > len("WITNESS__IP")
        )
        for tag in tags:
            w_ip = env_map.get(f"WITNESS_{tag}_IP", "").strip()
            w_key = env_map.get(f"WITNESS_{tag}_KEY", "").strip()
            w_id = env_map.get(f"WITNESS_{tag}_ID", "").strip() or None
            w_ver_s = env_map.get(f"WITNESS_{tag}_VERSION", "").strip()
            w_ver = float(w_ver_s) if w_ver_s else 3.5
            if w_ip and w_key:
                witnesses.append(
                    WitnessDeviceSpec(label=tag.lower(), ip=w_ip, local_key=w_key, dev_id=w_id, version=w_ver)
                )

    ev_charger: Optional[EvChargerSpec] = None
    ev_cfg = cfg_dict.get("ev_charger") if isinstance(cfg_dict.get("ev_charger"), dict) else {}
    ev_enabled = ev_cfg.get("enabled", True) is not False
    ev_ip = str(ev_cfg.get("ip") or env_map.get("EV_CHARGER_IP") or "").strip()
    ev_key = str(ev_cfg.get("local_key") or ev_cfg.get("key") or env_map.get("EV_CHARGER_LOCAL_KEY") or "").strip()
    if ev_enabled and ev_ip and ev_key:
        ev_id = str(ev_cfg.get("device_id") or ev_cfg.get("id") or env_map.get("EV_CHARGER_DEVICE_ID") or "").strip() or None
        try:
            ev_ver = float(ev_cfg.get("version") or env_map.get("EV_CHARGER_VERSION") or 3.5)
        except (TypeError, ValueError):
            ev_ver = 3.5
        ev_dp = str(ev_cfg.get("switch_dp") or env_map.get("EV_CHARGER_SWITCH_DP") or "18").strip() or "18"
        raw_dtek_only = ev_cfg.get("dtek_only")
        if raw_dtek_only is None and "EV_CHARGER_DTEK_ONLY" in env_map:
            raw_dtek_only = env_map["EV_CHARGER_DTEK_ONLY"].strip().lower() not in ("0", "false", "no", "off")
        ev_dtek_only = True if raw_dtek_only is None else bool(raw_dtek_only)
        raw_night_only = ev_cfg.get("night_only")
        if raw_night_only is None and "EV_CHARGER_NIGHT_ONLY" in env_map:
            raw_night_only = env_map["EV_CHARGER_NIGHT_ONLY"].strip().lower() not in ("0", "false", "no", "off")
        ev_night_only = False if raw_night_only is None else bool(raw_night_only)
        try:
            ev_delay = max(0, int(ev_cfg.get("start_delay_sec") or env_map.get("EV_CHARGER_START_DELAY_SEC") or 300))
        except (TypeError, ValueError):
            ev_delay = 300
        ev_charger = EvChargerSpec(
            enabled=True,
            ip=ev_ip,
            local_key=ev_key,
            dev_id=ev_id,
            version=ev_ver,
            switch_dp=ev_dp,
            dtek_only=ev_dtek_only,
            night_only=ev_night_only,
            start_delay_sec=ev_delay,
        )

    return AtsConfig(
        enabled=True,
        ip=ip,
        local_key=local_key,
        device_id=dev_id,
        version=version,
        enforce_source_a=enforce_a,
        poll_interval_sec=poll_interval,
        notify_admins=notify_admins,
        notify_bot_token=notify_bot_token,
        notify_chat_id=notify_chat_id,
        notify_thread_id=notify_thread_id,
        state_file=os.path.join(base_dir, "ats_state.json"),
        witnesses=witnesses,
        ev_charger=ev_charger,
    )


def _probe_witness_device(spec: WitnessDeviceSpec) -> Dict[str, Any]:
    t0 = time.perf_counter()
    res: Dict[str, Any] = {
        "label": spec.label,
        "ip": spec.ip,
        "device_id": spec.dev_id,
        "online": False,
        "via": None,
        "rtt_ms": None,
        "telemetry": {},
        "error": None,
    }
    sess = TuyaLocalSession(
        ip=spec.ip,
        local_key=spec.local_key,
        dev_id=spec.dev_id,
        version=spec.version,
        connect_timeout=1.2,
        io_timeout=1.8,
    )
    initial_connect_timed_out = False
    try:
        sess.connect()
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        dps = sess.query_fast(refresh_dp_ids=[1, 9, 15, 16, 104, 105, 116, 117, 118], listen_seconds=0.45)
        res["online"] = True
        res["via"] = f"tuya_tcp_v{spec.version:.1f}"
        res["rtt_ms"] = rtt_ms
        res["telemetry"] = parse_phase_meter_telemetry(dps)
        if sess.dev_id:
            res["device_id"] = sess.dev_id
        return res
    except (TimeoutError, socket.timeout) as exc:
        initial_connect_timed_out = not sess.tcp_connected
        res["error"] = str(exc)
    except Exception as exc:
        res["error"] = str(exc)
    finally:
        sess.close()

    if sess.tcp_connected:
        res["online"] = True
        res["via"] = "tcp_6668_busy"
        return res

    if not initial_connect_timed_out:
        tcp_ok, rtt_ms = _measure_tcp_rtt(spec.ip, TUYA_TCP_PORT, timeout=0.7)
        if tcp_ok:
            res["online"] = True
            res["via"] = "tcp_6668_busy"
            res["rtt_ms"] = rtt_ms
    return res


def _check_ats_and_witnesses(
    cfg: AtsConfig,
    witness_pool: ThreadPoolExecutor,
    enforce_source_a: bool = True,
    manual_ats_updates: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Выполняет цикл проверки вводов и снятия телеметрии фаз:
      1. Если АВР онлайн -> активен Source A (при DP 1 == False и enforce_source_a возвращает DP 1 -> True).
      2. Если АВР офлайн и хотя бы одна фаза (a/b/c) онлайн -> активен Source B.
      3. Если и АВР, и все фазы офлайн -> ALL_OFFLINE.
    """
    # Trigger lazy crypto import early so missing cryptography surfaces clearly even when offline
    _get_crypto()

    result: Dict[str, Any] = {
        "checked_at": dt.datetime.now().astimezone().isoformat(),
        "active_source": None,
        "state_code": None,
        "reason": "",
        "enforced_to_source_a": False,
        "ats": {
            "ip": cfg.ip,
            "device_id": cfg.device_id,
            "online": False,
            "rtt_ms": None,
            "dps": {},
            "error": None,
        },
        "witnesses": [],
        "witnesses_online_count": 0,
        "witnesses_total_count": len(cfg.witnesses),
        "totals": {"total_power_W": None, "voltages_V": {}},
    }

    ats_online = False
    tcp_seen_open = False
    attempts = ((1.2, 1.8), (0.9, 1.5))

    for attempt_idx, (c_to, io_to) in enumerate(attempts):
        t0 = time.perf_counter()
        sess = TuyaLocalSession(
            ip=cfg.ip,
            local_key=cfg.local_key,
            dev_id=cfg.device_id,
            version=cfg.version,
            connect_timeout=c_to,
            io_timeout=io_to,
        )
        try:
            sess.connect()
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            if manual_ats_updates:
                sess.set_dps(manual_ats_updates)

            dps = sess.query_fast(refresh_dp_ids=[1, 7, 14, 15], listen_seconds=0.5)
            if enforce_source_a and not manual_ats_updates and dps.get("1") is False:
                sess.set_dps({"1": True})
                refreshed = sess.query_fast(refresh_dp_ids=[1], listen_seconds=0.45)
                dps.update(refreshed)
                dps.setdefault("1", True)
                result["enforced_to_source_a"] = True

            ats_online = True
            result["ats"]["online"] = True
            result["ats"]["rtt_ms"] = rtt_ms
            result["ats"]["dps"] = dps
            if sess.dev_id:
                result["ats"]["device_id"] = sess.dev_id
            result["ats"]["error"] = None
            break
        except Exception as exc:
            if sess.tcp_connected:
                tcp_seen_open = True
            result["ats"]["error"] = str(exc)
            if attempt_idx == 0:
                time.sleep(0.2)
        finally:
            sess.close()

    if not ats_online and tcp_seen_open:
        ats_online = True
        result["ats"]["online"] = True
        result["ats"]["via"] = "tcp_6668_busy"

    if cfg.witnesses:
        by_idx: Dict[int, Dict[str, Any]] = {}
        fut_map = {witness_pool.submit(_probe_witness_device, w): idx for idx, w in enumerate(cfg.witnesses)}
        for fut in as_completed(fut_map):
            idx = fut_map[fut]
            by_idx[idx] = fut.result()
        witness_results = [by_idx[i] for i in range(len(cfg.witnesses))]
        result["witnesses"] = witness_results
        result["witnesses_online_count"] = sum(1 for w in witness_results if w["online"])

        powers = [w["telemetry"]["power_W"] for w in witness_results if "power_W" in w.get("telemetry", {})]
        if powers:
            result["totals"]["total_power_W"] = sum(powers)
        result["totals"]["voltages_V"] = {
            w["label"]: w["telemetry"]["voltage_V"]
            for w in witness_results
            if "voltage_V" in w.get("telemetry", {})
        }

    if ats_online:
        sw1 = result["ats"]["dps"].get("1")
        if sw1 is False:
            result["active_source"] = "B"
            result["state_code"] = "SOURCE_B_FORCED"
            result["reason"] = "АВР онлайн (DTEK физически есть), но DP 1 = False (принудительно выбран Source B — УК)"
        else:
            result["active_source"] = "A"
            result["state_code"] = "SOURCE_A"
            if result["enforced_to_source_a"]:
                result["reason"] = "АВР онлайн -> автоматически переключен с УК на Source A (DTEK)"
            else:
                result["reason"] = "АВР онлайн -> активен основной ввод Source A (DTEK)"
    else:
        online_labels = [w["label"].upper() for w in result["witnesses"] if w["online"]]
        if online_labels:
            result["active_source"] = "B"
            result["state_code"] = "SOURCE_B"
            result["reason"] = (
                f"АВР офлайн (нет DTEK), фазы после АВР онлайн "
                f"[{', '.join(online_labels)}] -> активен резерв Source B (УК)"
            )
        else:
            result["active_source"] = "NONE"
            result["state_code"] = "ALL_OFFLINE"
            result["reason"] = "И АВР, и все фазы после АВР офлайн -> оба ввода обесточены либо нет связи"

    return result


def _parse_ev_power_kw(raw_val: Any) -> Optional[float]:
    if not isinstance(raw_val, (int, float)) or isinstance(raw_val, bool):
        return None
    if raw_val <= 0:
        return 0.0
    if raw_val >= 500:
        return round(float(raw_val) / 1000.0, 2)
    return round(float(raw_val) / 10.0, 2)


def _sync_ev_charger_device(spec: EvChargerSpec, target_on: Optional[bool] = None) -> Dict[str, Any]:
    """Query EV charger state via Tuya local TCP and optionally switch DP `spec.switch_dp`."""
    res: Dict[str, Any] = {
        "online": False,
        "on": None,
        "work_state": None,
        "power_kw": None,
        "current_a": None,
        "error": None,
    }
    sess = TuyaLocalSession(
        ip=spec.ip,
        local_key=spec.local_key,
        dev_id=spec.dev_id,
        version=spec.version,
        connect_timeout=1.5,
        io_timeout=2.0,
    )
    try:
        sess.connect()
        dps = sess.query_fast(listen_seconds=0.5)
        if sess.dev_id and not spec.dev_id:
            spec.dev_id = sess.dev_id
        dp_key = str(spec.switch_dp)
        curr_on = dps.get(dp_key) if isinstance(dps.get(dp_key), bool) else None
        if target_on is not None and curr_on is not target_on:
            sess.set_dps({dp_key: bool(target_on)})
            refreshed = sess.query_fast(listen_seconds=0.35)
            dps.update(refreshed)
            if isinstance(dps.get(dp_key), bool):
                curr_on = dps[dp_key]
            else:
                curr_on = bool(target_on)
        res["online"] = True
        res["on"] = curr_on
        if isinstance(dps.get("3"), str):
            res["work_state"] = dps["3"]
        res["power_kw"] = _parse_ev_power_kw(dps.get("9"))
        if isinstance(dps.get("4"), (int, float)) and not isinstance(dps.get("4"), bool):
            res["current_a"] = round(float(dps["4"]), 1)
    except Exception as exc:
        res["error"] = str(exc)
    finally:
        sess.close()
    return res


class AtsClient:
    """
    Потокобезопасный клиент контроля АВР (Source A / Source B) и 3 фазных автоматов для OpenWrt.
    Исключает одновременные TCP-подключения к Tuya-устройствам (`clientLink=1`) и кэширует последний опрос.
    """

    def __init__(self, cfg: AtsConfig):
        self.cfg = cfg
        self._io_lock = threading.Lock()
        self._witness_pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="ats-wit")
        self._last_raw: Optional[Dict[str, Any]] = None
        self._last_polled_mono: float = 0.0
        self._state_since_ts: int = 0
        self._last_state_code: Optional[str] = None
        self._enforced_total: int = 0
        self._ev_dtek_only: bool = bool(cfg.ev_charger.dtek_only) if cfg.ev_charger else True
        self._ev_night_only: bool = bool(cfg.ev_charger.night_only) if cfg.ev_charger else False
        self._load_persisted_state()
        # Mode known before this process started (used by the monitor to keep durations across restarts)
        self._boot_code: Optional[str] = self._last_state_code
        self._boot_since_ts: int = self._state_since_ts
        self._ev_source_a_since_mono: Optional[float] = None
        self._ev_started_for_current_a: bool = self._boot_code == "SOURCE_A" and not self._ev_night_only
        self._ev_last_status: Dict[str, Any] = {}
        self._bg_task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._closed: bool = False

    def _load_persisted_state(self) -> None:
        path = self.cfg.state_file
        if not path or not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            code = data.get("state_code")
            since = int(data.get("since_ts") or 0)
            if code and since > 0:
                self._last_state_code = str(code)
                self._state_since_ts = since
            self._enforced_total = int(data.get("enforced_total") or 0)
            if "ev_dtek_only" in data and isinstance(data["ev_dtek_only"], bool):
                self._ev_dtek_only = data["ev_dtek_only"]
            if "ev_night_only" in data and isinstance(data["ev_night_only"], bool):
                self._ev_night_only = data["ev_night_only"]
        except Exception as exc:
            log.warning("Не удалось прочитать состояние АВР %s: %s", path, exc)

    def _save_persisted_state(self) -> None:
        path = self.cfg.state_file
        if not path:
            return
        try:
            tmp = f"{path}.tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "state_code": self._last_state_code,
                        "since_ts": self._state_since_ts,
                        "enforced_total": self._enforced_total,
                        "ev_dtek_only": self._ev_dtek_only,
                        "ev_night_only": self._ev_night_only,
                    },
                    f,
                )
            os.replace(tmp, path)
        except Exception as exc:
            log.warning("Не удалось сохранить состояние АВР %s: %s", path, exc)

    def is_ev_dtek_only(self) -> bool:
        return bool(self._ev_dtek_only)

    def is_ev_night_only(self) -> bool:
        return bool(self._ev_night_only)

    def set_ev_dtek_only(self, enabled: bool) -> bool:
        self._ev_dtek_only = bool(enabled)
        if not self._ev_dtek_only:
            self._ev_source_a_since_mono = None
            if not self._ev_night_only:
                self._ev_started_for_current_a = False
        else:
            # If currently on Source A, don't auto-start unexpectedly unless it was off -> on transition
            if self._last_raw and self._last_raw.get("active_source") == "A":
                self._ev_source_a_since_mono = time.monotonic()
                self._ev_started_for_current_a = True
        self._save_persisted_state()
        return self._ev_dtek_only

    def set_ev_night_only(self, enabled: bool) -> bool:
        self._ev_night_only = bool(enabled)
        if not self._ev_night_only and not self._ev_dtek_only:
            self._ev_started_for_current_a = False
        self._save_persisted_state()
        return self._ev_night_only

    @staticmethod
    def _is_night_tariff_now(now_dt: Optional[dt.datetime] = None) -> bool:
        cur = now_dt or dt.datetime.now().astimezone()
        return cur.hour >= 23 or cur.hour < 7

    def reconcile_ev_charger_sync(
        self,
        raw: Optional[Dict[str, Any]] = None,
        now_dt: Optional[dt.datetime] = None,
    ) -> Dict[str, Any]:
        """Enforce EV charging policies: DTEK-only (with 5-min delay) and/or night tariff (23:00-07:00)."""
        spec = self.cfg.ev_charger
        if spec is None or not spec.enabled:
            return {}
        if raw is None:
            raw = self._last_raw
        if raw is None:
            return dict(self._ev_last_status)

        target_on: Optional[bool] = None
        if not self._ev_dtek_only and not self._ev_night_only:
            self._ev_source_a_since_mono = None
            self._ev_started_for_current_a = False
        else:
            dtek_present = raw.get("active_source") == "A"
            if self._ev_dtek_only:
                if not dtek_present:
                    self._ev_source_a_since_mono = None
                    dtek_ready = False
                else:
                    now_m = time.monotonic()
                    if self._ev_source_a_since_mono is None:
                        self._ev_source_a_since_mono = now_m
                    dtek_ready = (now_m - self._ev_source_a_since_mono) >= spec.start_delay_sec
            else:
                self._ev_source_a_since_mono = None
                dtek_ready = True

            night_ok = (not self._ev_night_only) or self._is_night_tariff_now(now_dt)

            if (self._ev_dtek_only and not dtek_present) or (self._ev_night_only and not night_ok):
                self._ev_started_for_current_a = False
                target_on = False
            elif dtek_ready and night_ok:
                if not self._ev_started_for_current_a:
                    target_on = True
                    self._ev_started_for_current_a = True

        status = _sync_ev_charger_device(spec, target_on=target_on)
        if target_on is False and status.get("online"):
            log.info("Зарядка авто (%s): выключена (ограничение DTEK/ночной тариф)", spec.ip)
        elif target_on is True and status.get("online"):
            log.info("Зарядка авто (%s): включена (условия DTEK/ночной тариф выполнены)", spec.ip)
        elif status.get("error"):
            log.debug("Зарядка авто (%s) недоступна: %s", spec.ip, status["error"])
        self._ev_last_status = status
        return dict(status)

    def close(self) -> None:
        """Shutdown internal witness thread pool idempotently."""
        if self._closed:
            return
        self._closed = True
        try:
            self._witness_pool.shutdown(wait=False)
        except Exception:
            pass

    def poll_sync(
        self,
        force: bool = False,
        max_age_sec: float = 10.0,
        manual_ats_updates: Optional[Dict[str, Any]] = None,
        override_enforce_a: Optional[bool] = None,
    ) -> Dict[str, Any]:
        now_m = time.monotonic()
        if (
            not force
            and manual_ats_updates is None
            and override_enforce_a is None
            and self._last_raw is not None
            and (now_m - self._last_polled_mono) <= max_age_sec
        ):
            return copy.deepcopy(self._last_raw)

        with self._io_lock:
            now_m = time.monotonic()
            if (
                not force
                and manual_ats_updates is None
                and override_enforce_a is None
                and self._last_raw is not None
                and (now_m - self._last_polled_mono) <= max_age_sec
            ):
                return copy.deepcopy(self._last_raw)

            enforce_a = self.cfg.enforce_source_a if override_enforce_a is None else override_enforce_a
            raw = _check_ats_and_witnesses(
                cfg=self.cfg,
                witness_pool=self._witness_pool,
                enforce_source_a=enforce_a,
                manual_ats_updates=manual_ats_updates,
            )

            if raw["ats"].get("device_id") and not self.cfg.device_id:
                self.cfg.device_id = raw["ats"]["device_id"]
            for w_res, w_spec in zip(raw.get("witnesses") or [], self.cfg.witnesses):
                if w_res.get("device_id") and not w_spec.dev_id:
                    w_spec.dev_id = w_res["device_id"]

            now_unix = int(time.time())
            code = raw.get("state_code")
            if code != self._last_state_code:
                self._state_since_ts = now_unix
                self._last_state_code = code
                self._save_persisted_state()
            if raw.get("enforced_to_source_a"):
                self._enforced_total += 1
                self._save_persisted_state()

            raw["state_since_ts"] = self._state_since_ts or now_unix
            raw["enforced_total"] = self._enforced_total
            raw["checked_ts"] = now_unix

            self._last_raw = raw
            self._last_polled_mono = time.monotonic()
            return copy.deepcopy(raw)

    def get_miniapp_snapshot(self, force: bool = False, include_ip: bool = False) -> Dict[str, Any]:
        """Компактное представление для `#state=...` и RPC (IP включается только для admin)."""
        try:
            if (
                not force
                and self._last_raw is not None
                and (time.monotonic() - self._last_polled_mono) <= 60.0
            ):
                raw = self._last_raw
            else:
                raw = self.poll_sync(force=force, max_age_sec=12.0)
        except Exception as exc:
            return {"configured": True, "ok": False, "error": str(exc)}

        phases = []
        for w in raw.get("witnesses") or []:
            t = w.get("telemetry") or {}
            ph: Dict[str, Any] = {
                "label": w["label"],
                "online": bool(w.get("online")),
                "v": t.get("voltage_V"),
                "a": t.get("current_A"),
                "w": t.get("power_W"),
            }
            if include_ip and w.get("ip"):
                ph["ip"] = w.get("ip")
            phases.append(ph)

        ats_info = raw.get("ats") or {}
        snap: Dict[str, Any] = {
            "configured": True,
            "ok": True,
            "source": raw.get("active_source"),
            "state_code": raw.get("state_code"),
            "since_ts": int(raw.get("state_since_ts") or int(time.time())),
            "total_w": (raw.get("totals") or {}).get("total_power_W"),
            "phases": phases,
        }
        if include_ip and ats_info.get("ip"):
            snap["ats_ip"] = ats_info.get("ip")
        if self.cfg.ev_charger is not None and self.cfg.ev_charger.enabled:
            night_ok = (not self._ev_night_only) or self._is_night_tariff_now()
            wait_sec: Optional[int] = None
            if (
                self._ev_dtek_only
                and night_ok
                and raw.get("active_source") == "A"
                and not self._ev_started_for_current_a
                and self._ev_source_a_since_mono is not None
            ):
                rem = int(round(self.cfg.ev_charger.start_delay_sec - (time.monotonic() - self._ev_source_a_since_mono)))
                if rem > 0:
                    wait_sec = rem
            ev_snap: Dict[str, Any] = {
                "configured": True,
                "dtek_only": bool(self._ev_dtek_only),
                "night_only": bool(self._ev_night_only),
                "online": bool(self._ev_last_status.get("online")),
                "on": self._ev_last_status.get("on"),
                "work_state": self._ev_last_status.get("work_state"),
                "wait_sec": wait_sec,
            }
            is_charging = (
                self._ev_last_status.get("on") is True
                or self._ev_last_status.get("work_state") == "charger_charging"
            )
            if is_charging:
                if self._ev_last_status.get("power_kw") is not None:
                    ev_snap["power_kw"] = self._ev_last_status["power_kw"]
                if self._ev_last_status.get("current_a") is not None:
                    ev_snap["current_a"] = self._ev_last_status["current_a"]
            snap["ev"] = ev_snap
        return snap

    def format_transition_message(self, raw: Dict[str, Any]) -> str:
        """Короткое уведомление о смене режима: заголовок и причина."""
        src = raw.get("active_source")
        header = {
            "A": "🟢 Питание: Source A (DTEK)",
            "B": "🟡 Питание: Source B (Управ. компания)",
            "NONE": "🔴 Питание: НЕТ СВЯЗИ / ОБА ВВОДА ОБЕСТОЧЕНЫ",
        }.get(src, f"⚡ Питание: {src}")
        return f"{header}\nℹ️ {raw.get('reason', '')}"

    def format_chat_message(self, raw: Optional[Dict[str, Any]] = None, include_ip: bool = True) -> str:
        if raw is None:
            raw = self.poll_sync(force=True)
        src = raw.get("active_source")
        header = {
            "A": "🟢 Питание: Source A (DTEK)",
            "B": "🟡 Питание: Source B (Управ. компания)",
            "NONE": "🔴 Питание: НЕТ СВЯЗИ / ОБА ВВОДА ОБЕСТОЧЕНЫ",
        }.get(src, f"⚡ Питание: {src}")

        lines = [header, f"ℹ️ {raw.get('reason', '')}"]
        ats_info = raw.get("ats") or {}
        ip_suffix = f" ({ats_info.get('ip')})" if include_ip and ats_info.get("ip") else ""
        if ats_info.get("online"):
            dps = ats_info.get("dps") or {}
            dp_details = (
                f", DP1={dps.get('1')}, возврат питания={dps.get('14')!r}"
                if include_ip
                else ""
            )
            rtt_part = f" ({ats_info.get('rtt_ms')} мс)" if ats_info.get("rtt_ms") is not None else ""
            lines.append(f"🔌 АВР{ip_suffix}: онлайн{rtt_part}{dp_details}")
        else:
            lines.append(f"🔌 АВР{ip_suffix}: офлайн (ввод DTEK обесточен)")

        witnesses = raw.get("witnesses") or []
        if witnesses:
            lines.append("")
            lines.append(
                f"📊 Фазы после АВР (онлайн {raw.get('witnesses_online_count', 0)}/{raw.get('witnesses_total_count', 0)}):"
            )
            for w in witnesses:
                w_ip = f" {w['ip']}" if include_ip and w.get("ip") else ""
                if not w.get("online"):
                    lines.append(f"  • [{w['label'].upper()}]{w_ip}: офлайн")
                    continue
                t = w.get("telemetry") or {}
                if t:
                    lines.append(
                        f"  • [{w['label'].upper()}]{w_ip}: {t.get('voltage_V', '—')} В | "
                        f"{t.get('current_A', '—')} А | {t.get('power_W', '—')} Вт | "
                        f"{t.get('frequency_Hz', '—')} Гц"
                    )
                else:
                    lines.append(f"  • [{w['label'].upper()}]{w_ip}: онлайн")
            total_w = (raw.get("totals") or {}).get("total_power_W")
            if total_w is not None:
                lines.append(f"⚡ Суммарная нагрузка: {total_w} Вт")

        return "\n".join(lines)

    def start_background_monitor(
        self,
        executor: ThreadPoolExecutor,
        on_transition: Optional[Callable[[Dict[str, Any], Optional[str], int], Awaitable[None]]] = None,
    ) -> None:
        if self._bg_task is not None:
            return
        self._stop_event = asyncio.Event()
        self._bg_task = asyncio.create_task(self._monitor_loop(executor, on_transition))

    async def stop_background_monitor(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._bg_task is not None:
            self._bg_task.cancel()
            try:
                await self._bg_task
            except asyncio.CancelledError:
                pass
            self._bg_task = None
        self.close()

    async def _monitor_loop(
        self,
        executor: ThreadPoolExecutor,
        on_transition: Optional[Callable[[Dict[str, Any], Optional[str], int], Awaitable[None]]],
    ) -> None:
        log.info(
            "Запущен фоновый мониторинг АВР (интервал %.0fс, удержание Source A=%s, контрольных фаз=%d)",
            self.cfg.poll_interval_sec,
            self.cfg.enforce_source_a,
            len(self.cfg.witnesses),
        )
        loop = asyncio.get_running_loop()
        prev_code: Optional[str] = self._boot_code
        prev_since_ts: int = self._boot_since_ts or int(time.time())
        if prev_code is not None:
            log.info("Восстановлен режим АВР после перезапуска: %s (с %s)", prev_code, prev_since_ts)

        while self._stop_event is not None and not self._stop_event.is_set():
            try:
                raw = await loop.run_in_executor(executor, lambda: self.poll_sync(force=True))
                if self.cfg.ev_charger is not None and self.cfg.ev_charger.enabled:
                    await loop.run_in_executor(executor, lambda: self.reconcile_ev_charger_sync(raw))
                curr_code = raw.get("state_code")
                now_ts = int(time.time())

                if raw.get("enforced_to_source_a"):
                    log.info("АВР онлайн в состоянии B -> автоматически переключен на Source A (DP 1 = True)")

                if prev_code is None:
                    prev_code = curr_code
                    prev_since_ts = now_ts
                    log.info("Начальный статус АВР: %s (%s)", raw.get("active_source"), raw.get("reason"))
                elif curr_code != prev_code:
                    prev_duration_sec = max(0, now_ts - prev_since_ts)
                    old_code = prev_code
                    prev_code = curr_code
                    prev_since_ts = now_ts
                    log.info(
                        "Смена ввода АВР: %s -> %s (предыдущий режим длился %dс)",
                        old_code,
                        curr_code,
                        prev_duration_sec,
                    )
                    if on_transition is not None and self.cfg.notify_admins:
                        try:
                            await on_transition(raw, old_code, prev_duration_sec)
                        except Exception as cb_exc:
                            log.warning("Ошибка отправки уведомления о смене ввода АВР: %s", cb_exc)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.warning("Ошибка фонового опроса АВР: %s", exc)

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.cfg.poll_interval_sec)
            except asyncio.TimeoutError:
                pass
