import { $, haptic, showToast, state, tg } from "./state.js";
import {
  bytesToHex,
  decodeRpcReplyPacket,
  encryptLegacyRpcPacket,
  encryptRpcPacket,
  encryptRpcPacketAead,
} from "./crypto.js";

let rpcSeqCounter = 0;
let latestMutationSeq = 0;
let snapshotHandler = null;

export function setSnapshotHandler(fn) {
  snapshotHandler = fn;
}

export function getLatestMutationSeq() {
  return latestMutationSeq;
}

export async function apiCall(path, options = {}) {
  const headers = Object.assign(
    { "Content-Type": "application/json" },
    options.headers || {}
  );
  if (tg && tg.initData) {
    headers["X-Telegram-Init-Data"] = tg.initData;
  }

  const resp = await fetch(path, {
    method: options.method || "GET",
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
  if (!resp.ok || data.ok === false) {
    const err = new Error(data.error || `Ошибка запроса (${resp.status})`);
    err.status = resp.status;
    err.payload = data;
    throw err;
  }
  return data;
}

export function waitForRpcReply(relayBase, resTopic, keyStr, timeoutMs = 18000, abortRef = null) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let es = null;
    const pollTimers = [];

    const finish = (err, res) => {
      if (settled) return;
      settled = true;
      clearTimeout(mainTimer);
      pollTimers.forEach((t) => clearTimeout(t));
      if (es) {
        try {
          es.close();
        } catch (_) {}
      }
      if (err) reject(err);
      else resolve(res);
    };

    const acceptCandidate = async (msg) => {
      if (settled || !msg) return false;
      if (!msg.startsWith("e3.") && !msg.startsWith("e2.") && !msg.startsWith("e1.")) {
        return false;
      }
      const decoded = await decodeRpcReplyPacket(msg, keyStr);
      if (decoded) {
        finish(null, decoded);
        return true;
      }
      return false;
    };

    if (abortRef) {
      abortRef.cancel = () => finish(new Error("Запрос отменён"));
    }

    const mainTimer = setTimeout(() => {
      finish(new Error("Превышено время ожидания ответа от роутера"));
    }, timeoutMs);

    // 1. Real-time SSE stream (authenticates candidate before settling to resist relay spoofing)
    if (typeof EventSource !== "undefined") {
      try {
        es = new EventSource(`${relayBase}/${resTopic}/sse?since=all`);
        es.onmessage = async (ev) => {
          try {
            const data = JSON.parse(ev.data);
            const msg = data && data.message ? String(data.message) : "";
            await acceptCandidate(msg);
          } catch (_) {}
        };
      } catch (_) {}
    }

    // 2. Parallel HTTP poll fallback (starts at 2.5s so fast SSE replies trigger zero extra HTTP calls)
    const pollOnce = async () => {
      if (settled) return;
      try {
        const resp = await fetch(`${relayBase}/${resTopic}/json?poll=1&since=all`);
        if (!resp.ok) return;
        const text = await resp.text();
        const lines = text.split("\n").filter(Boolean);
        for (const line of lines) {
          if (settled) return;
          try {
            const obj = JSON.parse(line);
            const msg = obj && obj.message ? String(obj.message) : "";
            if (await acceptCandidate(msg)) return;
          } catch (_) {}
        }
      } catch (_) {}
    };
    pollTimers.push(setTimeout(pollOnce, 2500));
    pollTimers.push(setTimeout(pollOnce, 5500));
    pollTimers.push(setTimeout(pollOnce, 9500));
    pollTimers.push(setTimeout(pollOnce, 14000));
    pollTimers.push(setTimeout(pollOnce, 16500));
  });
}

export async function executeRpcCommand(cmdPayload, options = {}) {
  if (!state.rpc || !state.rpc.topic || !state.rpc.key) {
    return false;
  }
  const silent = Boolean(options.silent);
  const noSpinner = Boolean(options.noSpinner);
  const rpcUid = Number((state.rpc && state.rpc.uid) || 0);
  const isV2Auth = Boolean(rpcUid > 0 && String(state.rpc.key || "").length >= 64);
  const isAeadAuth = Boolean(isV2Auth && state.rpc.alg === "a256gcm");

  const mySeq = ++rpcSeqCounter;
  const isReadAction = cmdPayload && (cmdPayload.action === "get_state" || cmdPayload.action === "refresh_state");
  if (!silent || !isReadAction) {
    latestMutationSeq = mySeq;
  }

  const refreshBtn = !noSpinner ? $("refresh-btn") : null;
  if (refreshBtn) refreshBtn.classList.add("spinning");
  if (!silent) {
    haptic("light");
    showToast("⏳ Выполняется...");
  }

  const abortRef = {};
  try {
    const randBytes = new Uint8Array(16);
    crypto.getRandomValues(randBytes);
    const reqId = bytesToHex(randBytes);
    const configuredRelay =
      (window.__TMA_CONFIG__ && window.__TMA_CONFIG__.rpcRelayUrl) || "";
    const relayBase = (state.rpc.relay || configuredRelay || "https://ntfy.sh").replace(/\/+$/, "");
    const resTopic = `owrt_r_${reqId}`;

    const fullReq = isV2Auth
      ? Object.assign({}, cmdPayload, {
          v: isAeadAuth ? 3 : 2,
          req_id: reqId,
          ts: Math.floor(Date.now() / 1000),
          first_name: state.user ? state.user.first_name || "" : "",
          username: state.user ? state.user.username || "" : "",
          init_data: tg && tg.initData ? String(tg.initData) : "",
        })
      : Object.assign({}, cmdPayload, {
          v: 2,
          req_id: reqId,
          ts: Math.floor(Date.now() / 1000),
          user_id: state.user ? state.user.user_id : 0,
          first_name: state.user ? state.user.first_name || "" : "",
          username: state.user ? state.user.username || "" : "",
        });

    const encryptedReq = isAeadAuth
      ? await encryptRpcPacketAead(JSON.stringify(fullReq), state.rpc.key, rpcUid)
      : isV2Auth
      ? await encryptRpcPacket(JSON.stringify(fullReq), state.rpc.key, rpcUid)
      : await encryptLegacyRpcPacket(JSON.stringify(fullReq), state.rpc.key);

    const replyTimeoutMs = isV2Auth ? 18000 : 7000;
    const replyPromise = waitForRpcReply(relayBase, resTopic, state.rpc.key, replyTimeoutMs, abortRef);
    replyPromise.catch(() => {});

    const postUrl = `${relayBase}/${state.rpc.topic}`;
    let postOk = false;
    let postStatus = "network";
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const postResp = await fetch(postUrl, {
          method: "POST",
          body: encryptedReq,
        });
        if (postResp.ok) {
          postOk = true;
          break;
        }
        postStatus = `HTTP ${postResp.status}`;
      } catch (_) {
        postStatus = "network error";
      }
      if (attempt === 0) {
        await new Promise((r) => setTimeout(r, 900));
      }
    }

    if (!postOk) {
      if (abortRef.cancel) abortRef.cancel();
      throw new Error(`Ошибка отправки команды (${postStatus})`);
    }

    // Re-publish the exact same encrypted packet (same req_id) once after 7.5s
    // if no reply arrived yet: router deduplicates by req_id, so this safely
    // recovers from transient ntfy.sh / SSE-stream reconnect drops.
    let resendTimer = null;
    if (replyTimeoutMs >= 10000) {
      resendTimer = setTimeout(() => {
        fetch(postUrl, { method: "POST", body: encryptedReq }).catch(() => {});
      }, 7500);
    }

    let res;
    try {
      res = await replyPromise;
    } finally {
      if (resendTimer) clearTimeout(resendTimer);
    }
    if (res.ok === false) {
      throw new Error(res.error || "Ошибка выполнения команды");
    }

    if (res.snapshot && snapshotHandler) {
      snapshotHandler(res.snapshot, {
        skipHomeFields: silent && mySeq < latestMutationSeq,
      });
    }
    if (!silent) {
      haptic("success");
      showToast(res.message || "✅ Обновлено");
    }
    return true;
  } catch (err) {
    if (!silent) {
      haptic("error");
      const isTimeout = err && String(err.message || "").includes("Превышено время ожидания");
      showToast(
        !isV2Auth && isTimeout
          ? "🔑 Ключ пульта обновлён — нажмите «🔄 Обновить пульт» в чате бота"
          : err.message || "Ошибка связи с роутером"
      );
    }
    return false;
  } finally {
    if (refreshBtn) refreshBtn.classList.remove("spinning");
  }
}

export function sendServerlessCommand(cmdPayload) {
  if (state.rpc && state.rpc.topic && state.rpc.key) {
    const action =
      cmdPayload && cmdPayload.action === "refresh_state"
        ? Object.assign({}, cmdPayload, { action: "get_state" })
        : cmdPayload;
    executeRpcCommand(action);
    return true;
  }

  const jsonStr = JSON.stringify(cmdPayload);
  const isInlineMode = Boolean(tg && tg.initDataUnsafe && tg.initDataUnsafe.query_id);
  if (tg && typeof tg.sendData === "function" && !isInlineMode) {
    haptic("success");
    tg.sendData(jsonStr);
    return true;
  }

  showToast("⚠️ Команды недоступны в этом режиме — откройте пульт кнопкой на нижней клавиатуре");
  return false;
}

/**
 * Unified action dispatcher: routes through serverless RPC bridge when state.serverless is true,
 * or POST /api/rpc in Local Server Mode so every section works seamlessly in both modes.
 */
export async function dispatchAction(cmdPayload) {
  if (state.serverless) {
    return sendServerlessCommand(cmdPayload);
  }
  const refreshBtn = $("refresh-btn");
  if (refreshBtn) refreshBtn.classList.add("spinning");
  haptic("medium");
  try {
    const res = await apiCall("/api/rpc", {
      method: "POST",
      body: cmdPayload,
    });
    if (res.snapshot && snapshotHandler) {
      snapshotHandler(res.snapshot, { localMode: true });
    }
    haptic("success");
    if (res.message) showToast(res.message);
    return true;
  } catch (err) {
    haptic("error");
    showToast(err.message || "Ошибка выполнения команды");
    return false;
  } finally {
    if (refreshBtn) refreshBtn.classList.remove("spinning");
  }
}
