const i18n = MiniGuardI18n;
const contextBadge = document.getElementById("contextBadge");
const draftInput = document.getElementById("draftInput");
const sendBtn = document.getElementById("sendBtn");
const previewBtn = document.getElementById("previewBtn");
const statusBox = document.getElementById("statusBox");
const previewBox = document.getElementById("previewBox");

let lastResponse = null;
const languageSelect = document.getElementById("languageSelect");

let boundContext = { supported: false, origin: "", conversationId: "" };
const tabSessionId = `web_sidebar_${crypto.randomUUID().slice(0, 12)}`;

function sendToCurrentWindow(message, callback) {
  // Scope the service worker's tab lookup to the window hosting THIS panel.
  chrome.windows.getCurrent((window) => {
    if (chrome.runtime.lastError || !window || !Number.isInteger(window.id)) {
      callback(null);
      return;
    }
    chrome.runtime.sendMessage({ ...message, uiLanguage: i18n.locale(), windowId: window.id }, callback);
  });
}

function renderContext(ctx) {
  boundContext = ctx || { supported: false, origin: "", conversationId: "" };
  if (!ctx || ctx.status === "error") {
    contextBadge.className = "badge warn";
    contextBadge.textContent = ctx ? i18n.response(ctx) : i18n.t("backgroundMissing");
  } else if (boundContext.supported && boundContext.connected === false) {
    contextBadge.className = "badge warn";
    contextBadge.textContent = i18n.t("disconnected");
  } else if (boundContext.supported) {
    contextBadge.className = "badge ok";
    contextBadge.textContent = i18n.t("bound", boundContext);
  } else {
    contextBadge.className = "badge warn";
    contextBadge.textContent = i18n.t("unsupported");
  }
}

function refreshContext() {
  sendToCurrentWindow({ type: "MINIGUARD_GET_CONTEXT" }, renderContext);
}

function submitDraft(previewOnly) {
  const text = draftInput.value;
  if (!text.trim()) {
    showStatus({ messageKey: "empty" });
    return;
  }
  showStatus({ messageKey: "inspecting" });
  // Refresh the badge on submission too: SPA navigation need not activate a tab.
  // The background independently resolves the live target for this inspection.
  refreshContext();
  sendToCurrentWindow(
    {
      type: "MINIGUARD_INSPECT_AND_SEND",
      text,
      previewOnly,
      sessionId: tabSessionId,
    },
    (resp) => {
      if (!resp) {
        showStatus({ messageKey: "noReceipt" });
        return;
      }
      showStatus(resp);
      if (resp.redacted_text) {
        previewBox.style.display = "block";
        previewBox.textContent = resp.redacted_text;
      } else {
        previewBox.style.display = "none";
      }
      if (resp.status === "delivered") {
        draftInput.value = "";
      }
    }
  );
}

sendBtn.addEventListener("click", () => submitDraft(false));
previewBtn.addEventListener("click", () => submitDraft(true));
draftInput.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey) {
    ev.preventDefault();
    submitDraft(false);
  }
});

function showStatus(response) {
  // Cache UI metadata only, never drafts, redacted text, or release tickets.
  lastResponse = {
    status: response.status,
    messageKey: response.messageKey,
    messageParams: response.messageParams,
    request_id: response.request_id,
  };
  statusBox.textContent = i18n.response(lastResponse);
}

function renderLanguage() {
  document.documentElement.lang = i18n.locale();
  document.title = i18n.t("title");
  for (const [id, key] of [["languageLabel", "language"], ["autoLanguage", "auto"],
    ["previewBtn", "preview"], ["sendBtn", "send"], ["boundaryNote", "boundary"]]) {
    document.getElementById(id).textContent = i18n.t(key);
  }
  draftInput.placeholder = i18n.t("placeholder");
  draftInput.setAttribute("aria-label", i18n.t("placeholder"));
  languageSelect.value = i18n.preference;
  renderContext(boundContext);
  if (lastResponse) statusBox.textContent = i18n.response(lastResponse);
}

languageSelect.addEventListener("change", () => {
  document.getElementById("languageStatus").textContent = "";
  i18n.setPreference(languageSelect.value).catch(() => {
    document.getElementById("languageStatus").textContent = i18n.t("storageError");
  });
});
i18n.onChange(renderLanguage);
i18n.ready.then(() => { renderLanguage(); refreshContext(); });
if (chrome.tabs && chrome.tabs.onActivated) {
  chrome.tabs.onActivated.addListener(refreshContext);
}
if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((_tabId, info) => {
    if (info.url || info.status === "complete") {
      refreshContext();
    }
  });
}
