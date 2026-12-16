importScripts("i18n.js");
const ui = (key, params = {}, language) => MiniGuardI18n.ui(key, params, language);
const NATIVE_HOST_NAME = "com.miniguard.native_host";
const SUPPORTED_ORIGINS = new Set([
  "https://chatgpt.com",
  "https://chat.openai.com",
  "https://claude.ai",
]);

if (chrome.sidePanel && chrome.sidePanel.setPanelBehavior) {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
}

function extractOriginAndConversation(rawUrl) {
  try {
    const url = new URL(rawUrl);
    return {
      origin: url.origin,
      conversationId: url.pathname || "/",
    };
  } catch {
    return { origin: "", conversationId: "" };
  }
}

async function getActiveTabContext(windowId) {
  const scope = Number.isInteger(windowId) ? { windowId } : { currentWindow: true };
  const tabs = await chrome.tabs.query({ active: true, ...scope });
  const tab = tabs[0];
  if (!tab || !tab.id || !tab.url) {
    return null;
  }
  const { origin, conversationId } = extractOriginAndConversation(tab.url);
  if (!SUPPORTED_ORIGINS.has(origin)) return { tabId: tab.id, origin, conversationId };
  // Chat sites use history.replaceState/pushState after the first send. Ask
  // the live top-level document instead of relying on cached tab metadata.
  try {
    const page = await chrome.tabs.sendMessage(tab.id, { type: "MINIGUARD_PAGE_CONTEXT" }, { frameId: 0 });
    if (!page || !SUPPORTED_ORIGINS.has(page.origin) || typeof page.conversationId !== "string") {
      throw new Error("Invalid page context");
    }
    return { tabId: tab.id, origin: page.origin, conversationId: page.conversationId, connected: true };
  } catch {
    // A missing content script is not an unsupported website. Keep the URL for
    // diagnostics only; it must never authorize delivery without a live page.
    return { tabId: tab.id, origin, conversationId, connected: false };
  }
}

// One worker-owned port, independent of pages, UA and the management HTTP UI.
const PRESENCE_ALARM = "miniguard-presence-reconnect";
let presencePort = null;
let presenceTimer = null;
let reconnectDelay = 1000;

function schedulePresenceReconnect() {
  chrome.alarms.create(PRESENCE_ALARM, { when: Date.now() + reconnectDelay });
  reconnectDelay = Math.min(reconnectDelay * 2, 60000);
}

function connectPresence() {
  if (presencePort) return;
  let port;
  try {
    port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    presencePort = port;
    const disconnected = () => {
      // Read lastError to acknowledge native-host connection failures.
      void chrome.runtime.lastError;
      if (presencePort !== port) return;
      presencePort = null;
      clearInterval(presenceTimer);
      presenceTimer = null;
      schedulePresenceReconnect();
    };
    const disconnect = () => {
      // Calling disconnect() does not fire onDisconnect on the calling end.
      try { port.disconnect(); } finally { disconnected(); }
    };
    port.onDisconnect.addListener(disconnected);
    port.onMessage.addListener(message => {
      if (presencePort !== port) return;
      if (!message || message.status !== "ok") {
        disconnect();
        return;
      }
      reconnectDelay = 1000;
    });
    port.postMessage({ op: "presence_open", version: chrome.runtime.getManifest().version });
    presenceTimer = setInterval(() => {
      if (presencePort !== port) return;
      try { port.postMessage({ op: "ping" }); }
      catch { disconnect(); }
    }, 5000);
  } catch {
    if (port) {
      presencePort = null;
      try { port.disconnect(); } catch {}
    }
    schedulePresenceReconnect();
  }
}

chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === PRESENCE_ALARM) connectPresence();
});
connectPresence();

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== "object") {
    return false;
  }

  const language = MiniGuardI18n.locale(message.uiLanguage);

  if (message.type === "MINIGUARD_GET_CONTEXT") {
    getActiveTabContext(message.windowId)
      .then((ctx) => {
        if (!ctx) {
          sendResponse({ supported: false, origin: "", conversationId: "" });
          return;
        }
        sendResponse({
          supported: SUPPORTED_ORIGINS.has(ctx.origin),
          connected: ctx.connected === true,
          origin: ctx.origin,
          conversationId: ctx.conversationId,
        });
      })
      .catch(() => sendResponse({ status: "error", ...ui("contextError", {}, language) }));
    return true;
  }

  if (message.type === "MINIGUARD_INSPECT_AND_SEND") {
    (async () => {
      const ctx = await getActiveTabContext(message.windowId);
      if (!ctx || !SUPPORTED_ORIGINS.has(ctx.origin)) {
        sendResponse({
          status: "blocked",
          ...ui("unsupported", {}, language),
        });
        return;
      }

      if (!ctx.connected) {
        sendResponse({ status: "error", ...ui("disconnected", {}, language) });
        return;
      }

      const nativePayload = {
        tab_id: ctx.tabId,
        origin: ctx.origin,
        // A click starts a NEW inspection for the current active page, never
        // for the panel's possibly stale badge or previous preview target.
        expected_origin: ctx.origin,
        conversation_id: ctx.conversationId,
        expected_conversation_id: ctx.conversationId,
        session_id: message.sessionId || `web_${ctx.tabId}`,
        text: String(message.text || ""),
      };

      let nativeResp;
      try {
        nativeResp = await chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, nativePayload);
      } catch (err) {
        sendResponse({
          status: "error",
          ...ui("nativeMissing", {}, language),
        });
        return;
      }

      if (!nativeResp || nativeResp.status !== "ready_to_inject") {
        sendResponse(
          (nativeResp && { ...nativeResp, message: MiniGuardI18n.response(nativeResp, language) }) || { status: "error", ...ui("nativeMissing", {}, language) }
        );
        return;
      }

      if (message.previewOnly) {
        sendResponse({ ...nativeResp, message: MiniGuardI18n.response(nativeResp, language) });
        return;
      }

      // Re-verify active tab context right before DOM injection.
      const freshCtx = await getActiveTabContext(message.windowId);
      if (
        !freshCtx ||
        !freshCtx.connected ||
        freshCtx.tabId !== ctx.tabId ||
        freshCtx.origin !== ctx.origin ||
        freshCtx.conversationId !== ctx.conversationId
      ) {
        sendResponse({
          status: "stale_context",
          ...ui("stale_context", {}, language),
        });
        return;
      }

      try {
        const authorization = await chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, {
          ...nativePayload,
          op: "consume_web_release",
          ticket_id: nativeResp.ticket_id,
          redacted_text: nativeResp.redacted_text,
        });
        if (!authorization || authorization.status !== "authorized") {
          sendResponse((authorization && { ...authorization, message: MiniGuardI18n.response(authorization, language) }) || { status: "blocked", ...ui("releaseFailed", {}, language) });
          return;
        }
        const deliverResp = await chrome.tabs.sendMessage(freshCtx.tabId, {
          type: "MINIGUARD_INJECT_REDACTED",
          text: nativeResp.redacted_text,
          ticketId: nativeResp.ticket_id,
          uiLanguage: language,
          expectedOrigin: freshCtx.origin,
          expectedConversationId: freshCtx.conversationId,
        }, { frameId: 0 });
        if (deliverResp && deliverResp.sendTriggered) {
          sendResponse({
            ...nativeResp,
            status: "handed_to_page",
            ...ui("triggered", { origin: freshCtx.origin, conversationId: freshCtx.conversationId }, language),
          });
        } else {
          sendResponse({
            ...nativeResp,
            status: "handed_to_page",
            ...ui(deliverResp?.messageKey || "filled", deliverResp?.messageParams || {}, language),
          });
        }
      } catch (err) {
        sendResponse({
          status: "error",
          ...ui("writeFailed", {}, language),
        });
      }
    })().catch(() => {
      sendResponse({ status: "error", ...ui("pageError", {}, language) });
    });
    return true;
  }

  return false;
});
