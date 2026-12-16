(() => {
  function isUsable(el) {
    return el.isConnected && el.getClientRects().length > 0 &&
      !el.closest('[hidden], [inert], [aria-hidden="true"]') &&
      getComputedStyle(el).visibility !== "hidden";
  }

  function findComposer() {
    // ChatGPT / Codex web & Claude web editable prompt targets
    const selectors = [
      "#prompt-textarea",
      'div[contenteditable="true"][data-testid]',
      'div.ProseMirror[contenteditable="true"]',
      'textarea[placeholder]',
      'div[contenteditable="true"]',
    ];
    for (const sel of selectors) {
      const el = [...document.querySelectorAll(sel)].find(isUsable);
      if (el) {
        return el;
      }
    }
    return null;
  }

  function findSendButton(composer) {
    // Never click a send button belonging to another (possibly stale) form.
    const scope = composer.closest("form") || document;
    const selectors = [
      'button[data-testid="send-button"]',
      'button[aria-label*="Send"]',
      'button[aria-label*="发送"]',
      'button[type="submit"]',
    ];
    for (const sel of selectors) {
      const btn = [...scope.querySelectorAll(sel)].find(btn => isUsable(btn) && !btn.disabled);
      if (btn) {
        return btn;
      }
    }
    return null;
  }

  function insertRedactedText(el, redactedText) {
    el.focus();
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
      const proto = Object.getPrototypeOf(el);
      const desc = Object.getOwnPropertyDescriptor(proto, "value");
      if (desc && desc.set) {
        desc.set.call(el, redactedText);
      } else {
        el.value = redactedText;
      }
      el.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    }
    if (el.isContentEditable) {
      // Use the editing transaction so ProseMirror/React observes the change,
      // rather than replacing DOM behind the editor's internal state.
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(el);
      selection.removeAllRanges();
      selection.addRange(range);
      return document.execCommand("insertText", false, redactedText);
    }
    return false;
  }

  let stopHomeDraftCleanup = () => {};

  function trackHomeDraft(redactedText) {
    if (location.origin !== "https://chatgpt.com" && location.origin !== "https://chat.openai.com") return;
    if (location.pathname !== "/") return;
    stopHomeDraftCleanup();
    let enteredConversation = false;
    const origin = location.origin;
    const observer = new MutationObserver(check);
    function stop() {
      observer.disconnect();
      window.removeEventListener("popstate", check);
      window.navigation?.removeEventListener("currententrychange", check);
    }
    function check() {
      if (location.origin !== origin) {
        stop();
        return;
      }
      if (/^\/c\/[^/]+\/?$/.test(location.pathname)) {
        enteredConversation = true;
        return;
      }
      if (!enteredConversation || location.pathname !== "/") return;
      const composer = findComposer();
      if (!composer) return;
      const text = composer.isContentEditable ? composer.textContent : composer.value;
      // Only remove our own restored home draft, never a new user draft.
      // Keep watching an empty editor: the site may restore its draft later.
      if (!text) return;
      stop();
      if (text === redactedText) insertRedactedText(composer, "");
    }
    stopHomeDraftCleanup = stop;
    observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
    window.addEventListener("popstate", check);
    window.navigation?.addEventListener("currententrychange", check);
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message && message.type === "MINIGUARD_PAGE_CONTEXT") {
      sendResponse({ origin: location.origin, conversationId: location.pathname || "/" });
      return false;
    }
    if (!message || message.type !== "MINIGUARD_INJECT_REDACTED") {
      return false;
    }
    const notice = key => MiniGuardI18n.ui(key, {}, message.uiLanguage);
    const contextMatches = () =>
      location.origin === message.expectedOrigin &&
      (location.pathname || "/") === message.expectedConversationId;
    if (!contextMatches()) {
      sendResponse({ delivered: false, ...notice("pageChanged") });
      return false;
    }
    const composer = findComposer();
    if (!composer) {
      sendResponse({ delivered: false, ...notice("noComposer") });
      return false;
    }
    const ok = insertRedactedText(composer, String(message.text || ""));
    if (!ok) {
      sendResponse({ delivered: false, ...notice("incompatible") });
      return false;
    }
    // Wait a tick for React/ProseMirror state to enable send button.
    setTimeout(() => {
      if (!contextMatches()) {
        sendResponse({ delivered: false, ...notice("conversationChanged") });
        return;
      }
      if (!isUsable(composer) || findComposer() !== composer) {
        sendResponse({ delivered: false, ...notice("editorChanged") });
        return;
      }
      const btn = findSendButton(composer);
      if (btn) {
        trackHomeDraft(String(message.text || ""));
        btn.click();
        sendResponse({ delivered: false, sendTriggered: true });
      } else {
        sendResponse({ delivered: false, ...notice("manual") });
      }
    }, 80);
    return true;
  });
})();
