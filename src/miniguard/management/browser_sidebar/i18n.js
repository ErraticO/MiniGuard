// Offline UI only. Never pass drafts, redacted text, or replacement tokens here.
(() => {
  const catalogs = {
    'zh-CN': {
      title: 'MiniGuard 防误发侧栏', language: '界面语言', auto: '自动（浏览器语言）',
      detecting: '正在检测当前标签页...', placeholder: '在此粘贴或输入内容（按 Enter 或点击下方按钮，在本机脱敏后再送入网页）',
      preview: '仅脱敏预览', send: '脱敏并发送',
      boundary: '覆盖边界：仅保护经此侧栏提交的本次文本（含网页内 ChatGPT / Codex 任务提示词）；原文在本机引擎处理，不会先写入网页 DOM。云端 GitHub 仓库拉取、已有历史与直接在原框键入不在此路径保护内。',
      backgroundMissing: '无法连接扩展后台，请重新打开侧栏；草稿已保留。',
      disconnected: '已识别 ChatGPT / Claude 网页，但页面脚本未连接。请刷新该网页，再重新打开侧栏；草稿已保留。',
      bound: '受保护入口已绑定：{origin} ({conversationId})', unsupported: '当前页面不是 ChatGPT / Claude 网页，已锁定禁止发送；草稿已保留。',
      empty: '请输入或粘贴需要脱敏发送的内容。', inspecting: '正在本机执行脱敏检查...', noReceipt: '未收到扩展后台回执，本地草稿已保留。',
      contextError: '无法读取当前标签页，请重新打开侧栏后重试；草稿已保留。', nativeMissing: '本机 MiniGuard 引擎未连接，已停止发送；草稿已保留。',
      error: '本机检查或页面操作失败，已停止发送；草稿已保留。', blocked: 'MiniGuard 已阻止发送；草稿已保留，请检查本机策略与保护状态。',
      review_required: '此内容需要人工复核，未发送；草稿已保留。', stale_context: '标签页或对话已切换，已取消注入并保留本地草稿。',
      ready_to_inject: '本机脱敏预览已就绪，尚未发送。', authorized: '本机放行已确认，尚未确认站点接收。',
      releaseFailed: '放行确认失败，未发送；草稿已保留。',
      triggered: '已向 {origin}{conversationId} 触发网页发送，尚未确认站点接收；请在网页核对，勿自动重试。',
      handed_to_page: '已交接网页，但未确认站点接收；请在网页核对，勿自动重试。',
      filled: '已填入脱敏文本但未确认发送按钮回执，请在网页核对，勿自动重试。',
      writeFailed: '无法写入网页输入框，本地草稿已保留。', pageError: '当前网页未连接或页面状态读取失败，请刷新当前标签页后重试；草稿已保留。',
      pageChanged: '页面或对话已切换，已停止写入。', noComposer: '未找到当前页面的输入框，请确认页面已加载完成。', incompatible: '页面输入框类型不兼容，未能写入。',
      conversationChanged: '对话已切换，未触发发送，请核对页面。', editorChanged: '页面编辑器已更新，未触发发送，请核对页面。', manual: '已写入脱敏稿，请手动点击页面发送按钮；尚未确认站点接收。',
      delivered: '已确认送达。', unknown: '状态未知；请核对网页，勿自动重试。', request: '请求标识：{requestId}', storageError: '语言偏好无法保存；仅本次界面生效。'
    },
    en: {
      title: 'MiniGuard Send-Guard Sidebar', language: 'Interface language', auto: 'Automatic (browser language)',
      detecting: 'Checking the current tab...', placeholder: 'Paste or enter text here (Enter or the button checks and redacts locally before handing it to the page)',
      preview: 'Redacted preview only', send: 'Redact and send',
      boundary: 'Protection boundary: only the current text submitted through this sidebar is protected (including ChatGPT / Codex web task prompts). Original text is processed locally, not first written to the page DOM. Cloud GitHub repository fetches, existing history, and typing directly in the original composer are outside this protection path.',
      backgroundMissing: 'Cannot connect to the extension background. Reopen the sidebar; your draft is retained.',
      disconnected: 'ChatGPT / Claude page recognized, but the page script is disconnected. Refresh the page and reopen the sidebar; your draft is retained.',
      bound: 'Protected entry bound: {origin} ({conversationId})', unsupported: 'This is not a supported ChatGPT / Claude page. Sending is locked; your draft is retained.',
      empty: 'Enter or paste the text to redact and send.', inspecting: 'Checking and redacting locally...', noReceipt: 'No extension background receipt received; your local draft is retained.',
      contextError: 'Cannot read the current tab. Reopen the sidebar and try again; your draft is retained.', nativeMissing: 'The local MiniGuard engine is disconnected. Sending stopped; your draft is retained.',
      error: 'Local inspection or page operation failed. Sending stopped; your draft is retained.', blocked: 'MiniGuard blocked sending. Your draft is retained; check local policy and protection status.',
      review_required: 'Manual review is required. Nothing was sent; your draft is retained.', stale_context: 'The tab or conversation changed. Injection cancelled; your local draft is retained.',
      ready_to_inject: 'Local redacted preview is ready. Not sent.', authorized: 'Local release authorized. Site receipt is not confirmed.',
      releaseFailed: 'Release confirmation failed. Not sent; your draft is retained.',
      triggered: 'Triggered page sending to {origin}{conversationId}; site receipt is NOT confirmed. Check the page; do not retry automatically.',
      handed_to_page: 'Handed to the page, but site receipt is NOT confirmed. Check the page; do not retry automatically.',
      filled: 'Redacted text was filled, but no send-button receipt was confirmed. Check the page; do not retry automatically.',
      writeFailed: 'Cannot write to the page composer; your local draft is retained.', pageError: 'The page is disconnected or its state could not be read. Refresh the tab and try again; your draft is retained.',
      pageChanged: 'The page or conversation changed. Writing stopped.', noComposer: 'No composer found. Make sure the page has finished loading.', incompatible: 'The page composer type is incompatible. Text was not inserted.',
      conversationChanged: 'The conversation changed. Sending was not triggered; check the page.', editorChanged: 'The page editor changed. Sending was not triggered; check the page.', manual: 'Redacted text inserted. Click the page send button manually; site receipt is not confirmed.',
      delivered: 'Delivery confirmed.', unknown: 'Unknown status. Check the page; do not retry automatically.', request: 'Request ID: {requestId}', storageError: 'Cannot save the language preference; it applies only to this view.'
    },
    ja: {
      title: 'MiniGuard 誤送信防止サイドバー', language: '表示言語', auto: '自動（ブラウザーの言語）',
      detecting: '現在のタブを確認中...', placeholder: 'テキストを貼り付けまたは入力（Enter またはボタンでローカル検査・マスキング後にページへ渡します）',
      preview: 'マスキングのプレビューのみ', send: 'マスキングして送信',
      boundary: '保護範囲：このサイドバーから送信する今回のテキストのみ（ChatGPT / Codex の Web タスクプロンプトを含む）。原文はローカルで処理され、先にページの DOM に書き込まれることはありません。クラウド上の GitHub リポジトリ取得、既存の履歴、元の入力欄への直接入力は保護対象外です。',
      backgroundMissing: '拡張機能のバックグラウンドに接続できません。サイドバーを開き直してください。下書きは保持されています。',
      disconnected: 'ChatGPT / Claude のページですが、ページスクリプトが未接続です。ページを更新し、サイドバーを開き直してください。下書きは保持されています。',
      bound: '保護対象を接続済み：{origin} ({conversationId})', unsupported: '対応する ChatGPT / Claude のページではありません。送信をロックしました。下書きは保持されています。',
      empty: 'マスキングして送信するテキストを入力または貼り付けてください。', inspecting: 'ローカルで検査・マスキング中...', noReceipt: '拡張機能からの応答がありません。ローカルの下書きは保持されています。',
      contextError: '現在のタブを読み取れません。サイドバーを開き直してください。下書きは保持されています。', nativeMissing: 'ローカルの MiniGuard エンジンが未接続です。送信を停止しました。下書きは保持されています。',
      error: 'ローカル検査またはページ操作に失敗しました。送信を停止しました。下書きは保持されています。', blocked: 'MiniGuard が送信をブロックしました。下書きは保持されています。ローカルのポリシーと保護状態を確認してください。',
      review_required: '手動確認が必要です。送信していません。下書きは保持されています。', stale_context: 'タブまたは会話が変わりました。挿入を中止しました。下書きは保持されています。',
      ready_to_inject: 'ローカルのマスキングプレビューができました。未送信です。', authorized: 'ローカルで送信許可を確認しました。サイトの受信は未確認です。',
      releaseFailed: '送信許可を確認できません。未送信です。下書きは保持されています。',
      triggered: '{origin}{conversationId} のページで送信操作を実行しましたが、サイトの受信は未確認です。ページで確認し、自動再試行しないでください。',
      handed_to_page: 'ページに渡しましたが、サイトの受信は未確認です。ページで確認し、自動再試行しないでください。',
      filled: 'マスキング済みテキストを入力しましたが、送信ボタンの応答は未確認です。ページで確認し、自動再試行しないでください。',
      writeFailed: 'ページの入力欄に書き込めません。下書きは保持されています。', pageError: 'ページが未接続か、状態を読み取れません。タブを更新してください。下書きは保持されています。',
      pageChanged: 'ページまたは会話が変わりました。書き込みを停止しました。', noComposer: '入力欄が見つかりません。ページの読み込み完了を確認してください。', incompatible: '入力欄の形式に対応していません。書き込めませんでした。',
      conversationChanged: '会話が変わりました。送信操作は実行していません。ページを確認してください。', editorChanged: 'ページのエディターが変わりました。送信操作は実行していません。ページを確認してください。', manual: 'マスキング済みテキストを入力しました。ページの送信ボタンを手動で押してください。サイトの受信は未確認です。',
      delivered: '配信を確認しました。', unknown: '状態不明です。ページで確認し、自動再試行しないでください。', request: 'リクエスト ID：{requestId}', storageError: '言語設定を保存できません。この画面でのみ有効です。'
    }
  };
  const choices = ['auto', 'zh-CN', 'en', 'ja'];
  let preference = 'auto';
  const listeners = [];
  function normalize(value) { return choices.includes(value) ? value : 'auto'; }
  function locale(value = preference) {
    if (normalize(value) !== 'auto') return value;
    const language = globalThis.chrome?.i18n?.getUILanguage?.() || globalThis.navigator?.language || 'en';
    if (/^zh(?:-|$)/i.test(language)) return 'zh-CN';
    if (/^ja(?:-|$)/i.test(language)) return 'ja';
    return 'en';
  }
  function t(key, params = {}, language = preference) {
    const template = catalogs[locale(language)][key] || catalogs.en[key] || catalogs.en.unknown;
    return template.replace(/\{(\w+)\}/g, (match, name) => Object.hasOwn(params, name) ? String(params[name]) : match);
  }
  function ui(key, params = {}, language = preference) {
    return { messageKey: key, messageParams: params, message: t(key, params, language) };
  }
  function response(value, language = preference) {
    if (!value) return t('noReceipt', {}, language);
    // Native messages may contain policy/user text: do not translate or interpolate them.
    const key = Object.hasOwn(catalogs.en, value.messageKey) ? value.messageKey :
      (Object.hasOwn(catalogs.en, value.status) ? value.status : 'unknown');
    const text = t(key, value.messageParams || {}, language);
    return value.request_id ? `${text}\n${t('request', { requestId: value.request_id }, language)}` : text;
  }
  function update(value) {
    preference = normalize(value);
    for (const listener of listeners) listener();
  }
  const storage = globalThis.chrome?.storage;
  const ready = storage?.local ? storage.local.get('miniguardLanguage').then(values => update(values.miniguardLanguage)).catch(() => {}) : Promise.resolve();
  storage?.onChanged?.addListener((changes, area) => {
    if (area === 'local' && changes.miniguardLanguage) update(changes.miniguardLanguage.newValue);
  });
  globalThis.MiniGuardI18n = {
    catalogs, choices, locale, t, ui, response, ready,
    get preference() { return preference; },
    onChange(listener) { listeners.push(listener); },
    async setPreference(value) {
      update(value);
      if (storage?.local) await storage.local.set({ miniguardLanguage: preference });
    }
  };
})();
