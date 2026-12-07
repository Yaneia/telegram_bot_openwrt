import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple

import requests

log = logging.getLogger("ecoflow")

ECOFLOW_EU_API_URL = "https://api-e.ecoflow.com"
ECOFLOW_US_API_URL = "https://api-a.ecoflow.com"
ECOFLOW_GLOBAL_API_URL = "https://api.ecoflow.com"

_REGION_URLS = {
    "eu": ECOFLOW_EU_API_URL,
    "europe": ECOFLOW_EU_API_URL,
    "us": ECOFLOW_US_API_URL,
    "na": ECOFLOW_US_API_URL,
    "americas": ECOFLOW_US_API_URL,
    "global": ECOFLOW_GLOBAL_API_URL,
}

_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")


class EcoflowError(RuntimeError):
    pass


@dataclass
class EcoflowConfig:
    enabled: bool = True
    access_key: str = ""
    secret_key: str = ""
    device_sn: str = ""
    api_url: str = ECOFLOW_EU_API_URL
    name: str = "Delta2"
    low_battery_percent: int = 20
    notify_admins: bool = True
    timeout_sec: float = 5.0
    poll_interval_sec: float = 30.0


def _load_dotenv_map(base_dir: Optional[str]) -> Dict[str, str]:
    env_map: Dict[str, str] = {}
    if base_dir:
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
        if k.startswith("ECOFLOW_"):
            env_map[k] = v
    return env_map


def build_ecoflow_config(
    raw_cfg: Optional[Dict[str, Any]],
    base_dir: Optional[str] = None,
) -> Optional[EcoflowConfig]:
    cfg_dict = raw_cfg or {}
    if cfg_dict.get("enabled") is False:
        return None

    env_map = _load_dotenv_map(base_dir)
    access_key = str(cfg_dict.get("access_key") or env_map.get("ECOFLOW_ACCESS_KEY") or "").strip()
    secret_key = str(cfg_dict.get("secret_key") or env_map.get("ECOFLOW_SECRET_KEY") or "").strip()
    if not access_key or not secret_key:
        return None

    device_sn = str(cfg_dict.get("device_sn") or env_map.get("ECOFLOW_DEVICE_SN") or "").strip()
    raw_api_url = str(cfg_dict.get("api_url") or env_map.get("ECOFLOW_API_URL") or "").strip()
    if not raw_api_url:
        region = str(cfg_dict.get("region") or env_map.get("ECOFLOW_REGION") or "eu").strip().lower()
        raw_api_url = _REGION_URLS.get(region, ECOFLOW_EU_API_URL)
    api_url = raw_api_url.rstrip("/")

    name = str(cfg_dict.get("name") or env_map.get("ECOFLOW_NAME") or "Delta2").strip() or "Delta2"

    return EcoflowConfig(
        enabled=True,
        access_key=access_key,
        secret_key=secret_key,
        device_sn=device_sn,
        api_url=api_url,
        name=name,
        low_battery_percent=max(0, min(95, int(cfg_dict.get("low_battery_percent", 20)))),
        notify_admins=bool(cfg_dict.get("notify_admins", True)),
        timeout_sec=max(1.0, float(cfg_dict.get("timeout_sec", 5.0))),
        poll_interval_sec=max(5.0, float(cfg_dict.get("poll_interval_sec", 30.0))),
    )


def sign_ecoflow_request(
    access_key: str,
    secret_key: str,
    params: Optional[Dict[str, Any]] = None,
    nonce: Optional[str] = None,
    timestamp_ms: Optional[str] = None,
) -> Dict[str, str]:
    """Build EcoFlow Open API HMAC-SHA256 authentication headers."""
    nonce_val = str(nonce or (secrets.randbelow(900000) + 100000))
    ts_val = str(timestamp_ms or int(time.time() * 1000))

    auth_str = f"accessKey={access_key}&nonce={nonce_val}&timestamp={ts_val}"
    if params:
        param_str = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
        sign_str = f"{param_str}&{auth_str}"
    else:
        sign_str = auth_str

    signature = hmac.new(
        secret_key.encode("utf-8"),
        sign_str.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return {
        "accessKey": access_key,
        "nonce": nonce_val,
        "timestamp": ts_val,
        "sign": signature,
    }


def _normalize_quota_key(key: str) -> str:
    snake = _CAMEL_RE.sub(r"\1_\2", key).replace(".", "_").lower()
    if not snake.startswith("ecoflow_"):
        snake = f"ecoflow_{snake}"
    return snake


def flatten_quota_data(data: Any, prefix: str = "") -> Dict[str, float]:
    """
    Flatten EcoFlow /iot-open/sign/device/quota/all `data` payload into normalized
    lowercase metric names (matching `ecoflow_<module>_<field>`).
    """
    metrics: Dict[str, float] = {}
    if not isinstance(data, dict):
        return metrics

    for raw_k, raw_v in data.items():
        full_key = f"{prefix}.{raw_k}" if prefix else str(raw_k)
        if isinstance(raw_v, dict):
            metrics.update(flatten_quota_data(raw_v, prefix=full_key))
            continue
        if isinstance(raw_v, bool) or raw_v is None:
            continue
        if isinstance(raw_v, (int, float)):
            val = float(raw_v)
        elif isinstance(raw_v, str):
            try:
                val = float(raw_v.strip())
            except ValueError:
                continue
        else:
            continue

        if val != val:  # NaN check
            continue
        metrics[_normalize_quota_key(full_key)] = val

    return metrics


def _pick_metric(
    metrics: Dict[str, float],
    exact_candidates: Tuple[str, ...],
    suffix_candidates: Tuple[str, ...] = (),
) -> Optional[float]:
    for cand in exact_candidates:
        if cand in metrics:
            return metrics[cand]
    for suf in suffix_candidates:
        for k, v in metrics.items():
            if k.endswith(suf):
                return v
    return None


def _pick_valid_remain(
    metrics: Dict[str, float],
    exact_candidates: Tuple[str, ...],
    suffix_candidates: Tuple[str, ...] = (),
) -> Optional[float]:
    """Return the first remaining-time metric strictly within (0, 60000) minutes."""
    for cand in exact_candidates:
        val = metrics.get(cand)
        if val is not None and 0 < val < 60000:
            return val
    for suf in suffix_candidates:
        for k, val in metrics.items():
            if k.endswith(suf) and 0 < val < 60000:
                return val
    return None


class EcoflowClient:
    """Direct client for EcoFlow Developer Open API (Delta 2 + Extra Battery)."""

    def __init__(self, cfg: EcoflowConfig):
        self.cfg = cfg
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._resolved_sn: Optional[str] = None
        self._last_data: Optional[Dict[str, Any]] = None
        self._last_fetched_mono: float = 0.0
        self._bg_task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None

    def close(self) -> None:
        """Close the underlying HTTP session."""
        with self._lock:
            try:
                self._session.close()
            except Exception:
                pass

    def _api_get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        headers = sign_ecoflow_request(self.cfg.access_key, self.cfg.secret_key, params=params)
        url = f"{self.cfg.api_url}{path}"
        try:
            resp = self._session.get(url, params=params, headers=headers, timeout=self.cfg.timeout_sec)
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise EcoflowError(f"Нет связи с EcoFlow API ({self.cfg.api_url}): {exc}") from exc

        try:
            payload = resp.json()
        except ValueError as exc:
            raise EcoflowError("EcoFlow API вернул некорректный JSON") from exc

        if not isinstance(payload, dict):
            raise EcoflowError("EcoFlow API вернул неожиданный формат ответа")

        code = str(payload.get("code", ""))
        if code != "0":
            msg = str(payload.get("message") or "неизвестная ошибка")
            raise EcoflowError(f"EcoFlow API ошибка ({code}): {msg}")

        return payload.get("data")

    def _resolve_device_sn(self) -> str:
        if self.cfg.device_sn:
            return self.cfg.device_sn
        if self._resolved_sn:
            return self._resolved_sn

        devices = self._api_get("/iot-open/sign/device/list")
        if not isinstance(devices, list) or not devices:
            raise EcoflowError("В аккаунте EcoFlow не найдено ни одного устройства")

        chosen = None
        for dev in devices:
            if isinstance(dev, dict) and dev.get("online") == 1 and dev.get("sn"):
                chosen = str(dev["sn"]).strip()
                break
        if not chosen:
            for dev in devices:
                if isinstance(dev, dict) and dev.get("sn"):
                    chosen = str(dev["sn"]).strip()
                    break

        if not chosen:
            raise EcoflowError("Не удалось определить серийный номер устройства EcoFlow")

        self._resolved_sn = chosen
        return chosen

    def fetch_sync(self, force: bool = False, max_age_sec: float = 3.0) -> Dict[str, Any]:
        with self._lock:
            now_m = time.monotonic()
            if (
                not force
                and self._last_data is not None
                and (now_m - self._last_fetched_mono) <= max_age_sec
            ):
                return dict(self._last_data)

            sn = self._resolve_device_sn()
            raw_data = self._api_get("/iot-open/sign/device/quota/all", params={"sn": sn})

        metrics = flatten_quota_data(raw_data)
        if not metrics:
            raise EcoflowError("EcoFlow API вернул пустые метрики (устройство не в сети)")

        # Combined display SoC (Delta 2 + Extra Battery)
        soc = _pick_metric(
            metrics,
            (
                "ecoflow_ems_f32_lcd_show_soc",
                "ecoflow_bms_ems_status_f32_lcd_show_soc",
                "ecoflow_ems_lcd_show_soc",
                "ecoflow_bms_ems_status_lcd_show_soc",
                "ecoflow_pd_soc",
                "ecoflow_soc",
            ),
            ("_f32_lcd_show_soc", "_lcd_show_soc", "_pd_soc"),
        )
        main_soc = _pick_metric(
            metrics,
            (
                "ecoflow_bms_master_f32_show_soc",
                "ecoflow_bms_bms_status_f32_show_soc",
                "ecoflow_bms_master_soc",
                "ecoflow_bms_bms_status_soc",
            ),
            ("_bms_master_soc", "_bms_status_soc"),
        )
        extra_soc = _pick_metric(
            metrics,
            (
                "ecoflow_bms_slave_f32_show_soc",
                "ecoflow_bms_slave_soc",
                "ecoflow_bms_slave1_f32_show_soc",
                "ecoflow_bms_slave1_soc",
                "ecoflow_bms_slave_1_f32_show_soc",
                "ecoflow_bms_slave_1_soc",
            ),
            ("_bms_slave_soc", "_bms_slave_1_soc", "_slave_f32_show_soc"),
        )

        if soc is None and main_soc is not None:
            soc = main_soc

        in_w = _pick_metric(
            metrics,
            ("ecoflow_pd_watts_in_sum", "ecoflow_watts_in_sum", "ecoflow_inv_input_watts"),
            ("_watts_in_sum", "_input_watts"),
        )
        if in_w is None:
            ac_in = _pick_metric(metrics, ("ecoflow_inv_ac_in_watts",), ("_ac_in_watts",))
            pv_in = _pick_metric(metrics, ("ecoflow_mppt_in_watts",), ("_mppt_in_watts",))
            if ac_in is not None or pv_in is not None:
                in_w = (ac_in or 0.0) + (pv_in or 0.0)

        out_w = _pick_metric(
            metrics,
            ("ecoflow_pd_watts_out_sum", "ecoflow_watts_out_sum", "ecoflow_inv_output_watts"),
            ("_watts_out_sum", "_output_watts"),
        )

        in_val = int(round(in_w)) if in_w is not None else 0
        out_val = int(round(out_w)) if out_w is not None else 0
        if in_val > out_val and in_val > 5:
            state = "charging"
        elif out_val > 5:
            state = "discharging"
        else:
            state = "idle"

        pd_remain = _pick_metric(
            metrics,
            ("ecoflow_pd_remain_time", "ecoflow_remain_time"),
            ("_pd_remain_time",),
        )
        remain_min: Optional[float] = None
        if pd_remain is not None and 0 < abs(pd_remain) < 60000:
            if state == "discharging" or (pd_remain < 0 and state != "charging"):
                remain_min = abs(pd_remain)
            elif state == "charging" and pd_remain > 0:
                remain_min = pd_remain

        if remain_min is None:
            if state == "charging":
                remain_min = _pick_valid_remain(
                    metrics,
                    ("ecoflow_ems_chg_remain_time", "ecoflow_bms_ems_status_chg_remain_time"),
                    ("_chg_remain_time",),
                )
            elif state == "discharging":
                remain_min = _pick_valid_remain(
                    metrics,
                    ("ecoflow_ems_dsg_remain_time", "ecoflow_bms_ems_status_dsg_remain_time"),
                    ("_dsg_remain_time",),
                )
            elif state == "idle":
                remain_min = _pick_valid_remain(
                    metrics,
                    ("ecoflow_ems_dsg_remain_time", "ecoflow_bms_ems_status_dsg_remain_time"),
                    ("_dsg_remain_time",),
                )

        temp_c = _pick_metric(
            metrics,
            ("ecoflow_bms_master_temp", "ecoflow_bms_bms_status_temp", "ecoflow_inv_out_temp"),
            ("_bms_master_temp", "_bms_status_temp"),
        )

        rem_val = int(round(remain_min)) if remain_min is not None and 0 < remain_min < 60000 else None

        data: Dict[str, Any] = {
            "name": self.cfg.name,
            "soc": round(max(0.0, min(100.0, soc)), 1) if soc is not None else None,
            "main_soc": round(max(0.0, min(100.0, main_soc)), 1) if main_soc is not None else None,
            "extra_soc": round(max(0.0, min(100.0, extra_soc)), 1) if extra_soc is not None else None,
            "in_w": in_val if in_w is not None else None,
            "out_w": out_val if out_w is not None else None,
            "remain_min": rem_val,
            "temp_c": int(round(temp_c)) if temp_c is not None else None,
            "state": state,
            "checked_ts": int(time.time()),
        }
        with self._lock:
            self._last_data = data
            self._last_fetched_mono = time.monotonic()
            return dict(data)

    def get_miniapp_snapshot(self, force: bool = False) -> Dict[str, Any]:
        try:
            data = self.fetch_sync(force=force, max_age_sec=3.0)
            return {"configured": True, "ok": True, **data}
        except Exception as exc:
            return {"configured": True, "ok": False, "name": self.cfg.name, "error": str(exc)}

    @staticmethod
    def _format_remain(mins: Optional[int]) -> str:
        if mins is None or mins <= 0:
            return "—"
        h, m = divmod(int(mins), 60)
        if h >= 24:
            d, h2 = divmod(h, 24)
            return f"{d}д {h2}ч"
        if h > 0:
            return f"{h}ч {m}м"
        return f"{m}м"

    def format_chat_message(self, data: Optional[Dict[str, Any]] = None) -> str:
        if data is None:
            data = self.fetch_sync(force=True)
        soc = data.get("soc")
        soc_str = f"{soc:g}%" if soc is not None else "—"
        state_lbl = {
            "charging": "⚡ Заряжается",
            "discharging": "🔋 Питает нагрузку",
            "idle": "⏸️ Ожидание",
        }.get(data.get("state") or "", "🔋 Онлайн")

        lines = [
            f"🔋 {data.get('name', 'Delta2')}: {soc_str} ({state_lbl})",
            f"🔌 Вход: {data.get('in_w') if data.get('in_w') is not None else '—'} Вт • "
            f"Выход: {data.get('out_w') if data.get('out_w') is not None else '—'} Вт",
            f"⏱ Осталось: {self._format_remain(data.get('remain_min'))}",
        ]
        if data.get("main_soc") is not None or data.get("extra_soc") is not None:
            m_s = f"{data['main_soc']:g}%" if data.get("main_soc") is not None else "—"
            e_s = f"{data['extra_soc']:g}%" if data.get("extra_soc") is not None else "—"
            lines.append(f"🪫 Батареи: основная {m_s} • доп. {e_s}")
        if data.get("temp_c") is not None:
            lines.append(f"🌡️ Температура: {data['temp_c']}°C")
        return "\n".join(lines)

    def start_background_monitor(
        self,
        executor: ThreadPoolExecutor,
        on_low_battery: Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None,
    ) -> None:
        if self._bg_task is not None or not self.cfg.notify_admins or self.cfg.low_battery_percent <= 0:
            return
        self._stop_event = asyncio.Event()
        self._bg_task = asyncio.create_task(self._monitor_loop(executor, on_low_battery))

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

    async def _monitor_loop(
        self,
        executor: ThreadPoolExecutor,
        on_low_battery: Optional[Callable[[Dict[str, Any]], Awaitable[None]]],
    ) -> None:
        loop = asyncio.get_running_loop()
        alerted_low = False
        thresh = self.cfg.low_battery_percent

        while self._stop_event is not None and not self._stop_event.is_set():
            try:
                data = await loop.run_in_executor(executor, lambda: self.fetch_sync(force=True))
                soc = data.get("soc")
                if soc is not None:
                    if soc <= thresh and data.get("state") == "discharging" and not alerted_low:
                        alerted_low = True
                        if on_low_battery is not None:
                            await on_low_battery(data)
                    elif soc >= min(100, thresh + 5):
                        alerted_low = False
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.debug("EcoFlow background poll skipped: %s", exc)

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.cfg.poll_interval_sec)
            except asyncio.TimeoutError:
                pass
