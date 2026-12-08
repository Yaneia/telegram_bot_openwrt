import {
  $,
  APP_META,
  formatSnapshotAge,
  haptic,
  showToast,
  state,
  tg,
} from "./js/state.js";
import {
  decodeStateToken,
  detectInitialApp,
  extractHashStateToken,
  resolveTelegramContext,
} from "./js/crypto.js";
import {
  apiCall,
  executeRpcCommand,
  sendServerlessCommand,
  setSnapshotHandler,
} from "./js/transport.js";
import {
  handleAdguardToggle,
  handleAtsCheck,
  handleEcoflowCheck,
  handleWifiToggle,
  renderHome,
} from "./js/render-home.js";
import { renderNetwork } from "./js/render-network.js";
import { renderDtek } from "./js/render-dtek.js";
import { renderAdmin } from "./js/render-admin.js";

if (tg) {
  tg.ready();
  tg.expand();
}

let autoRefreshTimer = null;
let autoRefreshInFlight = false;
let lastHomeRefreshMs = 0;

function renderActiveTab() {
  if (state.activeTab === "home") renderHome();
  else if (state.activeTab === "network") renderNetwork();
  else if (state.activeTab === "dtek") renderDtek();
  else if (state.activeTab === "admin") renderAdmin();
}

function applySnapshotToState(snap, opts = {}) {
  if (!snap) return;
  const skipHome = Boolean(opts.skipHomeFields);
  if (!skipHome) {
    if (snap.ts) state.snapshotTs = snap.ts;
    if (snap.wifi !== undefined) state.wifi = snap.wifi;
    if (snap.adguard !== undefined) state.adguard = snap.adguard;
    if (snap.ats !== undefined) state.ats = snap.ats;
    if (snap.ecoflow !== undefined) state.ecoflow = snap.ecoflow;
    lastHomeRefreshMs = Date.now();
  }
  if (snap.routers !== undefined) state.routers = snap.routers || [];
  if (snap.wol_hosts !== undefined) state.wolHosts = snap.wol_hosts || [];
  if (snap.unifi !== undefined) {
    if (
      state.unifi &&
      state.unifi.devices &&
      snap.unifi &&
      snap.unifi.ok !== false &&
      snap.unifi.devices === undefined
    ) {
      state.unifi = Object.assign({}, state.unifi, snap.unifi, {
        devices: state.unifi.devices,
      });
    } else {
      state.unifi = snap.unifi;
    }
  }
  if (snap.dtek !== undefined) state.dtek = snap.dtek;
  if (snap.routers !== undefined) state.atsNotify = snap.ats_notify || null;
  if (snap.admin_users !== undefined) {
    state.adminUsers = snap.admin_users || [];
    state.adminUsersSyncFailed = false;
  }

  // Unlock full bottom tab navigation once complete snapshot arrives via RPC
  if (state.user && state.user.is_admin && snap.routers !== undefined) {
    state.scopedApp = null;
    $("nav-tab-network").hidden = false;
    $("nav-tab-dtek").hidden = !((state.dtek && state.dtek.configured) || state.atsNotify);
    $("nav-tab-admin").hidden = false;
    $("bottom-nav").hidden = false;
  }

  if (state.serverless) {
    const age = formatSnapshotAge(state.snapshotTs);
    $("app-subtitle").textContent = `🔒 Без эндпоинта${age ? " • " + age : ""}`;
  }
  renderActiveTab();
}

setSnapshotHandler(applySnapshotToState);

async function switchTab(tabName) {
  if (!state.user || !state.user.is_authorized) return;
  if (tabName === "unifi") tabName = "network";
  if ((tabName === "network" || tabName === "dtek" || tabName === "admin") && !state.user.is_admin) {
    tabName = "home";
  }
  state.activeTab = tabName;

  const meta = APP_META[tabName] || APP_META.home;
  $("app-icon").textContent = meta.icon;
  $("app-title").textContent = meta.title;
  if (state.serverless) {
    const age = formatSnapshotAge(state.snapshotTs);
    $("app-subtitle").textContent = `🔒 Без эндпоинта${age ? " • " + age : ""}`;
  } else {
    $("app-subtitle").textContent = meta.subtitle;
  }

  $("screen-unauthorized").hidden = true;
  $("screen-home").hidden = tabName !== "home";
  $("screen-network").hidden = tabName !== "network";
  $("screen-dtek").hidden = tabName !== "dtek";
  $("screen-admin").hidden = tabName !== "admin";

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });

  await refreshCurrentTab();
}

async function refreshCurrentTab(manualTrigger = false) {
  if (state.serverless) {
    if (manualTrigger) {
      sendServerlessCommand({ action: "refresh_state", tab: state.activeTab });
      return;
    }
    renderActiveTab();
    return;
  }

  const refreshBtn = $("refresh-btn");
  refreshBtn.classList.add("spinning");
  try {
    if (state.activeTab === "home") {
      const res = await apiCall("/api/home");
      state.wifi = res.wifi;
      state.adguard = res.adguard;
      if (res.ats !== undefined) state.ats = res.ats;
      if (res.ecoflow !== undefined) state.ecoflow = res.ecoflow;
      if (res.unifi !== undefined) {
        if (state.unifi && state.unifi.devices && res.unifi && res.unifi.devices === undefined) {
          state.unifi = Object.assign({}, state.unifi, res.unifi, {
            devices: state.unifi.devices,
          });
        } else {
          state.unifi = res.unifi;
        }
      }
      renderHome();
      lastHomeRefreshMs = Date.now();
    } else if (state.activeTab === "network") {
      const res = await apiCall("/api/network");
      state.routers = res.routers || [];
      state.wolHosts = res.wol_hosts || [];
      if (res.unifi !== undefined) state.unifi = res.unifi;
      renderNetwork();
    } else if (state.activeTab === "dtek") {
      const res = await apiCall("/api/dtek");
      if (res.dtek !== undefined) state.dtek = res.dtek;
      renderDtek();
    } else if (state.activeTab === "admin") {
      const res = await apiCall("/api/admin/users");
      state.adminUsers = res.users || [];
      renderAdmin();
    }
  } catch (err) {
    showToast(err.message || "Ошибка обновления данных");
  } finally {
    refreshBtn.classList.remove("spinning");
  }
}

async function silentHomeRefresh() {
  if (
    autoRefreshInFlight ||
    !state.user ||
    !state.user.is_authorized ||
    state.activeTab !== "home" ||
    document.visibilityState !== "visible"
  ) {
    return;
  }
  autoRefreshInFlight = true;
  try {
    if (state.serverless) {
      if (state.rpc && state.rpc.topic && state.rpc.key) {
        await executeRpcCommand(
          { action: "refresh_state", tab: "home" },
          { silent: true, noSpinner: true }
        );
      }
    } else {
      const res = await apiCall("/api/home");
      state.wifi = res.wifi;
      state.adguard = res.adguard;
      if (res.ats !== undefined) state.ats = res.ats;
      if (res.ecoflow !== undefined) state.ecoflow = res.ecoflow;
      if (res.unifi !== undefined) {
        if (state.unifi && state.unifi.devices && res.unifi && res.unifi.devices === undefined) {
          state.unifi = Object.assign({}, state.unifi, res.unifi, {
            devices: state.unifi.devices,
          });
        } else {
          state.unifi = res.unifi;
        }
      }
      lastHomeRefreshMs = Date.now();
      if (state.activeTab === "home") renderHome();
    }
  } catch (_) {
    // Silent background poll: ignore transient failures
  } finally {
    autoRefreshInFlight = false;
  }
}

function startHomeAutoRefresh() {
  if (autoRefreshTimer) return;
  autoRefreshTimer = setInterval(silentHomeRefresh, 15000);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && Date.now() - lastHomeRefreshMs > 5000) {
      silentHomeRefresh();
    }
  });
}

function bindStaticEvents() {
  $("refresh-btn").onclick = () => {
    haptic("light");
    refreshCurrentTab(true);
  };

  const atsCheckBtn = $("btn-ats-check");
  if (atsCheckBtn) {
    atsCheckBtn.onclick = () => handleAtsCheck();
  }

  const efCheckBtn = $("btn-ecoflow-check");
  if (efCheckBtn) {
    efCheckBtn.onclick = () => handleEcoflowCheck();
  }

  const wifiToggleBtn = $("btn-wifi-toggle");
  if (wifiToggleBtn) {
    wifiToggleBtn.onclick = () => {
      const mode = wifiToggleBtn.dataset.action || "on";
      handleWifiToggle(mode, "all", wifiToggleBtn);
    };
  }

  $("btn-ag-on").onclick = () => handleAdguardToggle(true);
  $("btn-adguard-resume-banner").onclick = () => handleAdguardToggle(true);
  document.querySelectorAll("[data-ag-off]").forEach((btn) => {
    btn.onclick = () =>
      handleAdguardToggle(false, Number(btn.dataset.agOff || 10));
  });

  $("add-user-form").onsubmit = async (e) => {
    e.preventDefault();
    const input = $("new-user-id-input");
    const uid = input.value.trim();
    if (!uid) return;
    if (state.serverless) {
      input.value = "";
      sendServerlessCommand({
        action: "user_add",
        target_user_id: Number(uid),
        user_id: Number(uid),
      });
      return;
    }
    haptic("medium");
    try {
      const res = await apiCall("/api/admin/users", {
        method: "POST",
        body: { action: "add", user_id: uid },
      });
      input.value = "";
      state.adminUsers = res.users || [];
      renderAdmin();
      haptic("success");
      showToast(res.message || `Пользователь ${uid} добавлен ✅`);
    } catch (err) {
      haptic("error");
      showToast(err.message);
    }
  };

  const copyId = async (idVal) => {
    try {
      await navigator.clipboard.writeText(String(idVal));
      haptic("success");
      showToast(`ID ${idVal} скопирован в буфер обмена 📋`);
    } catch (_) {
      showToast(`Ваш ID: ${idVal}`);
    }
  };

  $("copy-unauth-id-btn").onclick = () => {
    const idText = ($("unauth-user-id").textContent || "").trim();
    if (idText && idText !== "—") {
      copyId(idText);
    } else if (state.user && state.user.user_id) {
      copyId(state.user.user_id);
    }
  };
  $("copy-my-id-btn").onclick = () => {
    if (state.user) copyId(state.user.user_id);
  };

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.onclick = () => {
      haptic("light");
      switchTab(btn.dataset.tab);
    };
  });
}

function denyAccess(title, description, tgUserId = null) {
  $("screen-home").hidden = true;
  $("screen-network").hidden = true;
  $("screen-dtek").hidden = true;
  $("screen-admin").hidden = true;
  $("bottom-nav").hidden = true;
  $("refresh-btn").hidden = true;
  $("user-role-pill").hidden = true;

  $("app-icon").textContent = "⛔";
  $("app-title").textContent = "Доступ закрыт";
  $("app-subtitle").textContent = "Требуется авторизация в боте";

  $("unauth-icon").textContent = "🔒";
  $("unauth-title").textContent = title || "Доступ запрещён";
  $("unauth-desc").textContent =
    description ||
    "Это приложение доступно только авторизованным пользователям бота.";

  if (tgUserId) {
    $("unauth-user-id").textContent = tgUserId;
    $("unauth-id-box").hidden = false;
    $("copy-unauth-id-btn").hidden = false;
  } else {
    $("unauth-id-box").hidden = true;
    $("copy-unauth-id-btn").hidden = true;
  }

  $("screen-unauthorized").hidden = false;
}

function applyUserRoleAndBoot(initialTab) {
  if (!state.user || !state.user.is_authorized) {
    denyAccess(
      "Вы не добавлены в бот",
      "Ваш аккаунт не находится в белом списке бота. Отправьте ваш Telegram ID администратору для получения доступа:",
      state.user ? state.user.user_id : null
    );
    return;
  }

  $("refresh-btn").hidden = false;
  const rolePill = $("user-role-pill");
  rolePill.hidden = false;
  rolePill.textContent = state.user.role === "admin" ? "Admin" : "User";
  rolePill.classList.toggle("role-admin", state.user.role === "admin");

  if (state.user.is_admin) {
    $("nav-tab-network").hidden = false;
    const dtekEnabled = Boolean(
      (state.dtek && state.dtek.configured) ||
      state.atsNotify ||
      (!state.serverless && state.availableApps.includes("dtek"))
    );
    $("nav-tab-dtek").hidden = !dtekEnabled;
    $("nav-tab-admin").hidden = false;
    $("bottom-nav").hidden = false;
  } else {
    $("bottom-nav").hidden = true;
  }

  switchTab(initialTab);
  startHomeAutoRefresh();
}

async function bootstrap() {
  bindStaticEvents();
  $("refresh-btn").hidden = true;
  const initialTab = detectInitialApp();
  const { user: tgUser, isInsideTelegram } = resolveTelegramContext();

  // 1. Check if launched in Serverless Snapshot Mode (?state=... or #state=...)
  const hashToken = extractHashStateToken();
  if (hashToken) {
    try {
      const snapshot = await decodeStateToken(hashToken);
      const snapUser = snapshot && snapshot.user ? snapshot.user : null;
      const resolvedUid = (tgUser && tgUser.id) || (snapUser && snapUser.user_id) || null;

      if (!snapUser || !snapUser.is_authorized) {
        denyAccess(
          "Вы не добавлены в бот",
          "Ваш аккаунт не находится в белом списке бота. Отправьте ваш ID администратору для получения доступа:",
          resolvedUid
        );
        return;
      }

      if (
        !isInsideTelegram ||
        (tgUser && tgUser.id && Number(tgUser.id) !== Number(snapUser.user_id))
      ) {
        denyAccess(
          "Доступ запрещён",
          "Апка может быть открыта только авторизованным пользователем внутри Telegram.",
          tgUser ? tgUser.id : null
        );
        return;
      }

      state.serverless = true;
      state.scopedApp = snapshot.scope || null;
      state.rpc = snapshot.rpc || null;
      state.snapshotTs = snapshot.ts || 0;
      state.botUsername = snapshot.bot_username || "";
      state.user = snapUser;
      state.wifi = snapshot.wifi || null;
      state.adguard = snapshot.adguard || null;
      state.ats = snapshot.ats || null;
      state.ecoflow = snapshot.ecoflow || null;
      state.routers = snapshot.routers || [];
      state.wolHosts = snapshot.wol_hosts || [];
      state.unifi = snapshot.unifi || null;
      state.dtek = snapshot.dtek || null;
      state.atsNotify = snapshot.ats_notify || null;
      state.adminUsers = snapshot.admin_users !== undefined ? snapshot.admin_users : null;
      state.adminUsersSyncFailed = false;
      applyUserRoleAndBoot(initialTab);

      // Automatically sync full live state in background via RPC
      if (state.rpc && state.rpc.topic && state.rpc.key) {
        executeRpcCommand({ action: "get_state" }, { silent: true }).then((ok) => {
          if (!ok) {
            let changed = false;
            if (state.adminUsers === null) {
              state.adminUsersSyncFailed = true;
              changed = true;
            }
            if (state.unifi && state.unifi.configured && state.unifi.devices === undefined) {
              state.unifi = Object.assign({}, state.unifi, { devices: [] });
              changed = true;
            }
            if (changed) {
              renderActiveTab();
            }
          }
        });
      } else if (state.adminUsers === null) {
        state.adminUsersSyncFailed = true;
        renderActiveTab();
      }
      return;
    } catch (err) {
      denyAccess(
        "Ошибка доступа",
        "Некорректный или устаревший токен состояния. Отправьте /start боту в чате.",
        tgUser ? tgUser.id : null
      );
      return;
    }
  }

  // 2. Fallback: Local API Mode (only when running local server, not on static GitHub Pages)
  const isStaticHost =
    window.location.hostname.endsWith(".github.io") ||
    window.location.hostname.endsWith(".pages.dev");
  if (!isStaticHost) {
    try {
      const me = await apiCall("/api/me");
      state.user = me.user;
      state.availableApps = Array.isArray(me.apps) ? me.apps.map((a) => a.id) : [];
      applyUserRoleAndBoot(initialTab);
      return;
    } catch (_) {}
  }

  // 3. No valid #state token -> Strictly block access
  denyAccess(
    "Доступ закрыт",
    tgUser && tgUser.id
      ? "Вы не авторизованы или открыли апку без токена состояния. Если у вас уже есть доступ — отправьте боту /start и откройте пульт через кнопку в чате. Иначе передайте ваш ID администратору:"
      : "Апка открывается только для авторизованных пользователей через кнопки после команды /start в чате бота. Чтобы узнать свой ID, отправьте боту /get_user_id.",
    tgUser ? tgUser.id : null
  );
}

bootstrap();
