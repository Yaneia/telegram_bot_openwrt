import {
  $,
  escapeHtml,
  formatCountdown,
  formatRemainMinutes,
  formatUptime,
  haptic,
  showToast,
  state,
} from "./state.js";
import { apiCall, dispatchAction, executeRpcCommand, sendServerlessCommand } from "./transport.js";

export function renderHome() {
  renderAtsSection(state.ats);
  renderEcoflowSection(state.ecoflow);
  renderWifiSection(state.wifi);
  renderAdguardSection(state.adguard);
}

export function renderAtsSection(ats) {
  const card = $("ats-power-card");
  if (!card) return;
  if (!ats || !ats.configured) {
    card.hidden = true;
    return;
  }
  card.hidden = false;

  const badge = $("ats-status-badge");
  const sub = $("ats-summary-subtitle");
  const totalsGrid = $("ats-totals-grid");
  const phasesGrid = $("ats-phases-grid");

  if (!ats.ok) {
    badge.className = "status-badge status-err";
    badge.textContent = "Ошибка";
    sub.textContent = ats.error || "Не удалось опросить АВР";
    totalsGrid.hidden = true;
    phasesGrid.hidden = true;
    return;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const durSec = ats.since_ts ? Math.max(0, nowSec - Number(ats.since_ts)) : 0;
  const durStr = durSec >= 60 ? ` • ${formatUptime(durSec)}` : "";

  if (ats.source === "A") {
    badge.className = "status-badge status-on";
    badge.textContent = "🟢 Source A (DTEK)";
    sub.textContent = `Ввод DTEK активен${durStr}`;
  } else if (ats.source === "B") {
    badge.className = "status-badge status-warn";
    badge.textContent = "🟡 Source B (УК)";
    sub.textContent =
      ats.state_code === "SOURCE_B_FORCED"
        ? `Принудительно УК (DTEK есть)${durStr}`
        : `Нет DTEK, питание от УК${durStr}`;
  } else {
    badge.className = "status-badge status-err";
    badge.textContent = "🔴 Офлайн";
    sub.textContent = `DTEK и УК недоступны${durStr}`;
  }

  const phases = Array.isArray(ats.phases) ? ats.phases : [];
  const onlineCount = phases.filter((p) => p.online).length;

  if (phases.length > 0 || ats.total_w !== null) {
    totalsGrid.hidden = false;
    $("ats-total-power").textContent =
      ats.total_w !== null && ats.total_w !== undefined ? `${ats.total_w} Вт` : "—";
    $("ats-phases-count").textContent = `${onlineCount} / ${phases.length}`;
  } else {
    totalsGrid.hidden = true;
  }

  if (phases.length > 0) {
    phasesGrid.hidden = false;
    phasesGrid.innerHTML = phases
      .map((ph) => {
        const name = `Фаза ${escapeHtml(String(ph.label || "").toUpperCase())}`;
        if (!ph.online) {
          return `
            <div class="metric-chip">
              <span class="metric-chip-label"><span class="dot dot-offline"></span> ${name}</span>
              <span class="metric-chip-val">Офлайн</span>
              <span class="ats-phase-sub">—</span>
            </div>
          `;
        }
        const vStr = ph.v !== null && ph.v !== undefined ? `${ph.v} В` : "Онлайн";
        const subParts = [];
        if (ph.w !== null && ph.w !== undefined) subParts.push(`${ph.w} Вт`);
        if (ph.a !== null && ph.a !== undefined) subParts.push(`${ph.a} А`);
        return `
          <div class="metric-chip">
            <span class="metric-chip-label"><span class="dot dot-online"></span> ${name}</span>
            <span class="metric-chip-val">${escapeHtml(vStr)}</span>
            <span class="ats-phase-sub">${escapeHtml(subParts.join(" • ") || "—")}</span>
          </div>
        `;
      })
      .join("");
  } else {
    phasesGrid.hidden = true;
  }

  const evWrap = $("ats-ev-wrap");
  const evChk = $("ats-ev-dtek-only-chk");
  const evSub = $("ats-ev-sub");
  const evNightWrap = $("ats-ev-night-wrap");
  const evNightChk = $("ats-ev-night-only-chk");
  const evNightSub = $("ats-ev-night-sub");
  if (evWrap && evChk && evSub) {
    const ev = ats.ev;
    if (!ev || !ev.configured) {
      evWrap.hidden = true;
      if (evNightWrap) evNightWrap.hidden = true;
    } else {
      evWrap.hidden = false;
      evChk.checked = Boolean(ev.dtek_only);
      const stateParts = [];
      const isCharging = ev.on === true || ev.work_state === "charger_charging";
      if (isCharging) {
        stateParts.push("Зарядка: Вкл");
        if (ev.power_kw !== null && ev.power_kw !== undefined && ev.power_kw > 0) {
          stateParts.push(`${ev.power_kw} кВт`);
        }
        if (ev.current_a !== null && ev.current_a !== undefined) {
          stateParts.push(`лимит ${ev.current_a} А`);
        }
      } else if (ev.on === false) {
        stateParts.push("Зарядка: Выкл");
      }
      if (ev.dtek_only && ev.wait_sec && ev.wait_sec > 0) {
        const waitStr = ev.wait_sec < 60 ? `${ev.wait_sec} сек` : formatUptime(ev.wait_sec);
        stateParts.push(`включится через ${waitStr}`);
      } else {
        stateParts.push(ev.dtek_only ? "контроль вкл (запуск +5 мин)" : "контроль выкл");
      }
      evSub.textContent = stateParts.join(" • ");
      evChk.onchange = async () => {
        const wanted = evChk.checked;
        evChk.disabled = true;
        try {
          await dispatchAction({ action: "ats_ev_dtek_only", enabled: wanted });
        } catch (_) {
          evChk.checked = !wanted;
        } finally {
          evChk.disabled = false;
        }
      };

      if (evNightWrap && evNightChk && evNightSub) {
        evNightWrap.hidden = false;
        evNightChk.checked = Boolean(ev.night_only);
        evNightSub.textContent = ev.night_only
          ? "23:00 – 07:00 • контроль вкл"
          : "23:00 – 07:00 • контроль выкл";
        evNightChk.onchange = async () => {
          const wanted = evNightChk.checked;
          evNightChk.disabled = true;
          try {
            await dispatchAction({ action: "ats_ev_night_only", enabled: wanted });
          } catch (_) {
            evNightChk.checked = !wanted;
          } finally {
            evNightChk.disabled = false;
          }
        };
      }
    }
  }
}

export async function handleAtsCheck() {
  const btn = $("btn-ats-check");
  if (state.serverless) {
    if (state.rpc && state.rpc.topic && state.rpc.key) {
      if (btn) btn.disabled = true;
      try {
        await executeRpcCommand({ action: "ats_check" });
      } finally {
        if (btn) btn.disabled = false;
      }
      return;
    }
    sendServerlessCommand({ action: "ats_check" });
    return;
  }
  if (btn) btn.disabled = true;
  haptic("light");
  try {
    const res = await apiCall("/api/ats/check", { method: "POST" });
    if (res.ats) {
      state.ats = res.ats;
      renderAtsSection(state.ats);
    }
    haptic("success");
    showToast("Статус АВР и фаз обновлён ⚡");
  } catch (err) {
    haptic("error");
    showToast(err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

export function renderEcoflowSection(ef) {
  const card = $("ecoflow-card");
  if (!card) return;
  if (!ef || !ef.configured) {
    card.hidden = true;
    return;
  }
  card.hidden = false;

  const titleEl = $("ecoflow-title");
  const sub = $("ecoflow-subtitle");
  const badge = $("ecoflow-status-badge");
  const progWrap = $("ecoflow-progress-wrap");
  const socBar = $("ecoflow-soc-bar");
  const statsGrid = $("ecoflow-stats-grid");

  if (titleEl) titleEl.textContent = ef.name || "Delta2";

  if (!ef.ok) {
    badge.className = "status-badge status-err";
    badge.textContent = "Офлайн";
    sub.textContent = ef.error || "Нет связи с EcoFlow API";
    progWrap.hidden = true;
    statsGrid.hidden = true;
    return;
  }

  const soc = ef.soc;
  const socNum = soc !== null && soc !== undefined ? Number(soc) : null;
  if (socNum !== null) {
    badge.className =
      "status-badge " +
      (socNum >= 50 ? "status-on" : socNum >= 20 ? "status-warn" : "status-err");
    badge.textContent = `${socNum}%`;
    progWrap.hidden = false;
    socBar.style.width = `${Math.max(0, Math.min(100, socNum))}%`;
    socBar.style.background =
      socNum >= 50
        ? "var(--success-color)"
        : socNum >= 20
          ? "var(--warning-color)"
          : "var(--danger-color)";
  } else {
    badge.className = "status-badge status-neutral";
    badge.textContent = "—";
    progWrap.hidden = true;
  }

  const stText =
    ef.state === "charging"
      ? "⚡ Заряжается"
      : ef.state === "discharging"
        ? "🔋 Питает нагрузку"
        : "⏸️ Ожидание";
  const tempPart = ef.temp_c !== null && ef.temp_c !== undefined ? ` • ${ef.temp_c}°C` : "";
  sub.textContent = `${stText}${tempPart}`;

  statsGrid.hidden = false;
  $("ecoflow-in-w").textContent =
    ef.in_w !== null && ef.in_w !== undefined ? `${ef.in_w} Вт` : "—";
  $("ecoflow-out-w").textContent =
    ef.out_w !== null && ef.out_w !== undefined ? `${ef.out_w} Вт` : "—";
  $("ecoflow-remain").textContent = formatRemainMinutes(ef.remain_min);

  const hasSplit =
    (ef.main_soc !== null && ef.main_soc !== undefined) ||
    (ef.extra_soc !== null && ef.extra_soc !== undefined);
  const batBox = $("ecoflow-batteries-box");
  if (hasSplit) {
    batBox.hidden = false;
    const mStr = ef.main_soc !== null && ef.main_soc !== undefined ? `${ef.main_soc}%` : "—";
    const eStr = ef.extra_soc !== null && ef.extra_soc !== undefined ? `${ef.extra_soc}%` : "—";
    $("ecoflow-batteries").textContent = `${mStr} / ${eStr}`;
    $("ecoflow-batteries-label").textContent = "Осн. / Доп.";
  } else {
    batBox.hidden = true;
  }
}

export async function handleEcoflowCheck() {
  const btn = $("btn-ecoflow-check");
  if (state.serverless) {
    if (state.rpc && state.rpc.topic && state.rpc.key) {
      if (btn) btn.disabled = true;
      try {
        await executeRpcCommand({ action: "ecoflow_check" });
      } finally {
        if (btn) btn.disabled = false;
      }
      return;
    }
    sendServerlessCommand({ action: "ecoflow_check" });
    return;
  }
  if (btn) btn.disabled = true;
  haptic("light");
  try {
    const res = await apiCall("/api/ecoflow/check", { method: "POST" });
    if (res.ecoflow) {
      state.ecoflow = res.ecoflow;
      renderEcoflowSection(state.ecoflow);
    }
    haptic("success");
    showToast("Данные Delta2 обновлены 🔋");
  } catch (err) {
    haptic("error");
    showToast(err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

export function renderWifiSection(wifi) {
  if (!wifi) return;
  const badge = $("wifi-global-badge");
  const sub = $("wifi-summary-subtitle");
  const ssidsBox = $("wifi-ssids-box");
  const toggleBtn = $("btn-wifi-toggle");

  const routers = wifi.routers || [];
  const okRouters = routers.filter((r) => r.ok);
  const owrtOn = okRouters.some((r) => r.enabled);

  const guestWlans =
    state.unifi && state.unifi.wlans
      ? state.unifi.wlans.filter((w) => w.is_guest)
      : [];
  const hasUnifiGuest = guestWlans.length > 0;
  const unifiOn = guestWlans.some((w) => w.enabled);

  const anyOn = owrtOn || unifiOn;
  const allOn = owrtOn && (!hasUnifiGuest || unifiOn);

  if (okRouters.length === 0 && routers.length > 0 && !hasUnifiGuest) {
    badge.className = "status-badge status-err";
    badge.textContent = "Ошибка связи";
    sub.textContent = "Роутеры недоступны по RPC";
  } else if (allOn && anyOn) {
    badge.className = "status-badge status-on";
    badge.textContent = "Включен";
    sub.textContent = hasUnifiGuest
      ? "Гостевая сеть активна на OpenWrt и UniFi"
      : "Гостевая сеть активна на роутере OpenWrt";
  } else if (anyOn) {
    badge.className = "status-badge status-warn";
    badge.textContent = "Частично";
    sub.textContent = `OpenWrt: ${owrtOn ? "Вкл" : "Выкл"}${hasUnifiGuest ? " • UniFi: " + (unifiOn ? "Вкл" : "Выкл") : ""}`;
  } else {
    badge.className = "status-badge status-off";
    badge.textContent = "Выключен";
    sub.textContent = "Гостевая сеть отключена везде";
  }

  const allSsids = [...(wifi.ssids || [])];
  guestWlans.forEach((w) => {
    if (w.name && !allSsids.includes(w.name)) allSsids.push(w.name);
  });

  if (allSsids.length > 0) {
    ssidsBox.hidden = false;
    ssidsBox.innerHTML = allSsids
      .map((s) => `<span class="ssid-pill">📶 SSID: <strong>${escapeHtml(s)}</strong></span>`)
      .join("");
  } else {
    ssidsBox.hidden = true;
  }

  if (toggleBtn) {
    const nextAction = anyOn ? "off" : "on";
    toggleBtn.dataset.action = nextAction;
    toggleBtn.className = `btn btn-block ${anyOn ? "btn-secondary" : "btn-success"}`;
    toggleBtn.textContent = anyOn
      ? "🌙 Выключить гостевой Wi-Fi"
      : "⚡ Включить гостевой Wi-Fi";
  }
}

export async function handleWifiToggle(action, router = "all", btnEl = null) {
  const toggleBtn = btnEl || $("btn-wifi-toggle");
  if (state.serverless) {
    if (state.rpc && state.rpc.topic && state.rpc.key) {
      if (toggleBtn) toggleBtn.disabled = true;
      try {
        await executeRpcCommand({ action: "wifi_toggle", mode: action, router });
      } finally {
        if (toggleBtn) toggleBtn.disabled = false;
      }
      return;
    }
    sendServerlessCommand({ action: "wifi_toggle", mode: action, router });
    return;
  }
  haptic("medium");
  if (toggleBtn) toggleBtn.disabled = true;
  try {
    const res = await apiCall("/api/wifi/toggle", {
      method: "POST",
      body: { action, router },
    });
    state.wifi = res.wifi;
    renderWifiSection(state.wifi);
    haptic("success");
    showToast(
      action === "on"
        ? "Гостевой Wi-Fi включен ✅"
        : "Гостевой Wi-Fi выключен 🌙"
    );
  } catch (err) {
    haptic("error");
    showToast(err.message);
  } finally {
    if (toggleBtn) toggleBtn.disabled = false;
  }
}

export function renderAdguardSection(ag) {
  if (!ag) return;
  const badge = $("adguard-status-badge");
  const sub = $("adguard-summary-subtitle");
  const timerBanner = $("adguard-timer-banner");
  const statsGrid = $("adguard-stats-grid");
  const controls = $("adguard-controls");

  if (state.adguardTimerInterval) {
    clearInterval(state.adguardTimerInterval);
    state.adguardTimerInterval = null;
  }

  if (!ag.configured) {
    badge.className = "status-badge status-off";
    badge.textContent = "Не настроен";
    sub.textContent = "Секция adguard не задана в settings.yaml";
    timerBanner.hidden = true;
    statsGrid.hidden = true;
    controls.hidden = true;
    return;
  }

  if (!ag.ok) {
    badge.className = "status-badge status-err";
    badge.textContent = "Ошибка";
    sub.textContent = ag.error || "AdGuard Home недоступен";
    timerBanner.hidden = true;
    statsGrid.hidden = true;
    controls.hidden = false;
    return;
  }

  controls.hidden = false;
  if (ag.enabled) {
    badge.className = "status-badge status-on";
    badge.textContent = "Защита активна";
    sub.textContent = ag.version
      ? `AdGuard Home ${ag.version} • Фильтрация работает`
      : "DNS-фильтрация активна";
    timerBanner.hidden = true;
  } else {
    badge.className = "status-badge status-warn";
    badge.textContent = "На паузе";
    sub.textContent = "Фильтрация временно отключена";

    let remMs = Number(ag.disabled_duration_ms || 0);
    if (state.serverless && state.snapshotTs > 0 && remMs > 0) {
      const elapsedMs = Math.max(0, Date.now() - state.snapshotTs * 1000);
      remMs = Math.max(0, remMs - elapsedMs);
    }

    if (remMs > 0) {
      timerBanner.hidden = false;
      state.adguardRemainingSec = Math.ceil(remMs / 1000);
      $("adguard-countdown").textContent = `Авто-включение через ${formatCountdown(state.adguardRemainingSec)}`;
      state.adguardTimerInterval = setInterval(() => {
        state.adguardRemainingSec -= 1;
        if (state.adguardRemainingSec <= 0) {
          clearInterval(state.adguardTimerInterval);
          $("adguard-countdown").textContent = "Таймер истёк (защита включена)";
        } else {
          $("adguard-countdown").textContent = `Авто-включение через ${formatCountdown(state.adguardRemainingSec)}`;
        }
      }, 1000);
    } else {
      timerBanner.hidden = false;
      $("adguard-countdown").textContent = "Отключена до ручного включения";
    }
  }

  if (ag.stats && typeof ag.stats.dns_queries === "number") {
    statsGrid.hidden = false;
    $("ag-stat-queries").textContent = ag.stats.dns_queries.toLocaleString("ru-RU");
    $("ag-stat-blocked").textContent = ag.stats.blocked_filtering.toLocaleString("ru-RU");
    $("ag-stat-percent").textContent = `${ag.stats.blocked_percent}%`;
    $("ag-stat-latency").textContent = `${ag.stats.avg_processing_ms} мс`;
  } else {
    statsGrid.hidden = true;
  }
}

export async function handleAdguardToggle(enabled, durationMinutes = null) {
  if (state.serverless) {
    sendServerlessCommand({
      action: "adguard_toggle",
      enabled,
      duration_minutes: durationMinutes,
    });
    return;
  }
  haptic("medium");
  try {
    const res = await apiCall("/api/adguard/toggle", {
      method: "POST",
      body: { enabled, duration_minutes: durationMinutes },
    });
    state.adguard = res.adguard;
    renderAdguardSection(state.adguard);
    haptic("success");
    if (enabled) {
      showToast("Защита AdGuard включена 🛡️");
    } else {
      const remMs = Number((res.adguard && res.adguard.disabled_duration_ms) || 0);
      const mins = durationMinutes !== null && durationMinutes !== undefined
        ? Number(durationMinutes)
        : (remMs > 0 ? Math.round(remMs / 60000) : null);
      showToast(
        mins
          ? `AdGuard на паузе (${mins} мин) ⏸️`
          : "AdGuard поставлен на паузу ⏸️"
      );
    }
  } catch (err) {
    haptic("error");
    showToast(err.message);
  }
}
