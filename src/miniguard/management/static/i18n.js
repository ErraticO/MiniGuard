'use strict';
// Chinese source keys also serve as the fallback catalog. Keep backend prose here,
// not in API transport or user-content fields. Unknown prose is preserved verbatim.
(function(root) {
  const rows = [
    ['GitLab 令牌','GitLab token','GitLab トークン'],
    ['Stripe 私密令牌','Stripe secret token','Stripe 秘密トークン'],
    ['npm 令牌','npm token','npm トークン'],
    ['Hugging Face 令牌','Hugging Face token','Hugging Face トークン'],
    ['Google OAuth 令牌','Google OAuth token','Google OAuth トークン'],
    ['数据库连接串密码','Database URI password','データベース接続 URI のパスワード'],
    ['解析降级或不支持的结构：{count}；请展开覆盖情况查看原因。','Parser fallback or unsupported structures: {count}; expand coverage for reasons.','解析フォールバックまたは未対応の構造：{count}。詳細は検査範囲を開いて確認してください。'],
    ['显式访问凭据字段','Explicit credential fields','明示的な認証情報フィールド'],
    ['证据等级','Evidence level','検出根拠のレベル'],
    ['内容类型','Content type','コンテンツの種類'],
    ['原因代码','Reason codes','理由コード'],
    ['强格式匹配','Strong format match','強い形式一致'],
    ['显式字面量','Explicit literal','明示的なリテラル'],
    ['启发式疑似（非确认凭据）','Heuristic suspicion (not a confirmed credential)','ヒューリスティックによる疑い（確認済みの認証情報ではありません）'],
    ['仅启发式疑似','Heuristic suspicion only','ヒューリスティックによる疑いのみ'],
    ['全部证据','All evidence','すべての検出根拠'],
    ['环境变量文件','Environment file','環境変数ファイル'],
    ['文本','Text','テキスト'],
    ['本地搜索（文件 / 规则 / 类别 / ID / 证据 / 原因 / 内容类型）','Local search (file / rule / category / ID / evidence / reason / content type)','ローカル検索（ファイル / ルール / 分類 / ID / 検出根拠 / 理由 / コンテンツの種類）'],
    ['证据不代表凭据有效。启发式仅表示疑似；混合证据逐项保留，按等级筛选包含该等级的所有发现。','Evidence does not prove credential validity. Heuristics indicate suspicion only. Mixed evidence is retained in full; level filters include every finding containing that level.','検出根拠は認証情報の有効性を証明しません。ヒューリスティックは疑いのみを示します。複数の根拠はすべて保持し、レベルの絞り込みにはそのレベルを含むすべての検出を表示します。'],
    ['发现 ID','Finding ID','検出 ID'],
    ['来源文件 / 行号','Source file / line','ソースファイル / 行番号'],
    ['风险','Risk','リスク'],
    ['出现数','Occurrences','出現数'],
    ['规则命中数','Rule hits','ルール一致数'],
    ['允许','Allow','許可'],
    ['高危 / 阻断','High risk / block','高リスク / ブロック'],
    ['不可授权','Cannot be approved','承認不可'],
    ['需人工确认','Manual confirmation required','手動確認が必要'],
    ['此命中只对应原文的局部片段，系统无法确认它是否为完整敏感值。加入白名单只会放行完全相同的片段；请先查看详情确认。','This finding maps to only part of the source text; the system cannot confirm it is a complete sensitive value. Approving exempts exactly this fragment. Review the details first.','この検出は原文の一部のみに対応しており、完全な機密値かどうか確認できません。許可されるのはこの断片と完全に同じ文字列のみです。先に詳細を確認してください。'],
    ['我已查看原文，确认允许该片段外发','I reviewed the source and permit this fragment','原文を確認し、この断片の送信を許可します'],
    ['详情已过期，需复扫','Details expired; rescan required','詳細の期限切れ・再検査が必要'],
    ['全部状态','All statuses','すべての状態'],
    ['全部风险','All risks','すべてのリスク'],
    ['本地搜索（文件 / 规则 / 类别 / ID）','Local search (file / rule / category / ID)','ローカル検索（ファイル / ルール / 分類 / ID）'],
    ['仅搜索本地元数据，不读取敏感原文。原文仅在点击详情后获取，关闭详情即清除。','Searches local metadata only, without reading sensitive text. Source text is fetched only when details are clicked and cleared when closed.','ローカルのメタデータのみを検索し、機密の原文は読み取りません。原文は詳細をクリックした時のみ取得し、閉じると消去します。'],
    ['唯一值数：{unique}；出现数：{count}；规则命中数：{hits}','Unique values: {unique}; occurrences: {count}; rule hits: {hits}','一意の値：{unique}、出現数：{count}、ルール一致数：{hits}'],
    ['已扫描','Scanned','検査済み'],
    ['已忽略','Ignored','除外済み'],
    ['不支持','Unsupported','未対応'],
    ['受限','Limited','制限あり'],
    ['错误','Errors','エラー'],
    ['链接','Links','リンク'],
    ['扫描提前停止：{reason}。覆盖不完整，请检查限制并复扫。','Scan stopped early: {reason}. Coverage is incomplete; check limits and rescan.','検査が途中で停止：{reason}。検査範囲が不完全です。制限を確認して再検査してください。'],
    ['详情不可用，已禁用详情与授权。请重新扫描项目。','Details are unavailable; viewing and approval are disabled. Rescan the project.','詳細が利用できないため、詳細表示と承認は無効です。プロジェクトを再検査してください。'],
    ['详情不可用，请复扫','Details unavailable; rescan','詳細は利用できません。再検査してください'],
    ['当前扫描中已授权的匹配信息（不关联到具体白名单条目）','Approved matches in the current scan (not linked to individual allowlist entries)','現在の検査で承認済みの一致情報（個別の許可リスト項目には関連付けません）'],
    ['以下仅为当前扫描的已授权发现，不能通过预览或发现 ID 推测其对应的白名单条目。','These are approved findings from the current scan only. Preview text and finding IDs cannot identify their corresponding allowlist entries.','以下は現在の検査で承認済みの検出のみです。プレビューや検出 ID から対応する許可リスト項目を推測することはできません。'],
    ['项目历史','Project history','プロジェクト履歴'],
    ['选择历史项目','Select a recent project','履歴からプロジェクトを選択'],
    ['删除所选历史','Remove selected history','選択した履歴を削除'],
    ['仅删除历史记录，不删除项目文件、白名单或终止会话。','Only removes history; project files, approvals and running sessions are unchanged.','履歴のみを削除します。プロジェクトファイル・許可リスト・実行中のセッションは変更しません。'],
    ['切换项目','Switch project','プロジェクトを切り替え'],
    ['切换后扫描和白名单使用新项目；已有会话保持原项目，旧会话的拦截详情不再上报到此页。','Scanning and approvals will use the selected project. Existing sessions retain their project; their block details will no longer be reported here.','検査と許可リストは選択したプロジェクトを使用します。既存セッションは元のプロジェクトを保持し、ブロック詳細はこのページに届かなくなります。'],
    ['双轮工具输出阻断','Two-round tool output blocking','2ラウンドのツール出力ブロック'],
    ['规则动作与普通内容例外仅适用于其他入口；网关只放行或阻断，精确值授权请使用项目页。','Rule actions and ordinary content exceptions apply only to other entry points. Gateways only allow or block; use the project page for exact-value approvals.','ルールの処理方法と通常の内容例外は他の入口のみに適用されます。ゲートウェイは許可・ブロックのみを行います。完全一致の承認はプロジェクトページで設定してください。'],
    ['项目预检与授权','Project preflight & approvals','プロジェクト事前検査・承認'],
    ['预检不保证项目安全。未处理命中仍会阻断，文件变化后由网关重新检查。','Preflight does not prove safety. Unapproved findings remain blocked; the gateway checks changes at runtime.','事前検査は安全を保証しません。未承認の検出はブロックされ、変更は実行時に再検査されます。'],
    ['最近扫描：{status}；规则版本：{version}','Latest scan: {status}; rule version: {version}','最新検査：{status}、ルール版：{version}'],
    ['未处理：{count}','Unresolved: {count}','未処理：{count}'],
    ['本次预检','Preflight for this launch','今回の事前検査'],['使用最近扫描','Use latest scan','最新の検査を使用'],['明确跳过本次预检','Explicitly skip preflight','事前検査を明示的にスキップ'],
    ['确认未处理、高危或扫描不完整风险；跳过时本次未预检','Acknowledge unresolved, high-risk or incomplete scanning; skipping means this launch is not preflighted','未処理・高リスク・不完全な検査を確認。スキップすると今回は未検査です'],
    ['扫描项目','Scan project','プロジェクトを検査'],['确认启动','Confirm launch','起動を確認'],['完成','Complete','完了'],['部分完成','Partial','一部完了'],['失败','Failed','失敗'],['已取消','Cancelled','キャンセル済み'],
    ['扫描忽略仅影响预检；项目精确值授权跨内容规则生效，网关不改写内容。','Scan ignores affect preflight only. Project exact-value approvals apply across content rules; the gateway does not rewrite content.','除外設定は事前検査のみに適用。完全一致の承認はコンテンツルール全体に適用され、ゲートウェイは内容を書き換えません。'],
    ['禁用规则：{count}','Disabled rules: {count}','無効なルール：{count}'],['扫描忽略模式（每行一个）','Scan ignore patterns (one per line)','検査除外パターン（1行に1件）'],['保存扫描忽略','Save scan ignores','検査除外設定を保存'],['扫描结果','Scan results','検査結果'],['白名单版本：{version}','Allowlist version: {version}','許可リスト版：{version}'],
    ['运行时拦截','Runtime blocks','実行時のブロック'],['详情仅在内存保留 15 分钟；过期请重试或复扫。授权不会重放请求，请回原客户端重新发送。','Details remain in memory for 15 minutes. Retry or rescan after expiry. Approval never replays a request; resend from the original client.','詳細はメモリに15分間のみ保持されます。期限後は再試行・再検査してください。承認で自動再送されません。元のクライアントから再送してください。'],
    ['项目白名单','Project allowlist','プロジェクト許可リスト'],['确认原因','Approval reason','承認理由'],['示例或测试数据','Example or test data','サンプル・テストデータ'],['已知内容，允许发送','Known content, permitted to send','既知の内容・送信を許可'],['删除将恢复后续检测，不能撤回已发送内容。','Removing restores future detection; already sent content cannot be recalled.','削除すると今後の検査が復元されます。送信済みの内容は取り消せません。'],
    ['精确值','Exact value','完全一致の値'],['查看详情','View details','詳細を表示'],['加入项目白名单','Add to project allowlist','プロジェクト許可リストに追加'],['授权精确值允许当前项目发送，不代表内容安全。','Approving an exact value permits this project to send it; this does not assert safety.','完全一致の値の承認は、このプロジェクトからの送信を許可します。安全性を保証しません。'],['我明确允许此高危密钥或凭据外发','I explicitly permit sending this high-risk key or credential','この高リスクのキー・認証情報の送信を明示的に許可します'],['确认授权','Confirm approval','承認を確認'],['授权不会重放请求，请回原客户端重新发送。','Approval does not replay requests. Resend from the original client.','承認で自動再送されません。元のクライアントから再送してください。'],['已隐藏','Hidden','非表示'],['已授权','Approved','承認済み'],['未确认','Unconfirmed','未確認'],

    ['本地管理','Local management','ローカル管理'],
    ['• {text}','• {text}','• {text}'],['{label}: {value}','{label}: {value}','{label}：{value}'],['{hits} / {actual}','{hits} / {actual}','{hits} / {actual}'],['{entries}','{entries}','{entries}'],['{diagnostic}','{diagnostic}','{diagnostic}'],['{issues}','{issues}','{issues}'],
    ['账号','Account','アカウント'],['客户名称','Customer name','顧客名'],['密码','Password','パスワード'],['访问密钥','Access key','アクセスキー'],['私钥','Private key','秘密鍵'],['自定义正则','Custom regex','カスタム正規表現'],
    ['不完整日志行','Incomplete log line','不完全なログ行'],['无效日志记录','Invalid log record','無効なログ記録'],
    ['语言','Language','言語'],['自动','Automatic','自動'],
    ['检查项目','Check','検査項目'],['通过','Passed','成功'],['未通过','Failed','失敗'],['电话检测后端','Phone detection backend','電話番号検出バックエンド'],
    ['双轮工具输出脱敏','Two-round tool output redaction','2ラウンドのツール出力マスキング'],['密钥零字节阻断','Zero-byte secret blocking','機密キーのゼロバイトブロック'],['网关停止后拒绝请求','Fail closed when gateway stops','ゲートウェイ停止時の安全な拒否'],['无原文残留','No plaintext residue','平文の残留なし'],
    ['第二轮工具输出一致脱敏，同时保留 call_id 和错误码。','Round 2 tool_output redacted consistently while preserving call_id and error code','第2ラウンドのツール出力を一貫してマスキングし、call_idとエラーコードを保持しました。'],
    ['工具输出中的密钥被 HTTP 403 阻断，向上游发送 0 字节。','Secret in tool output blocked with HTTP 403 and 0 bytes sent upstream','ツール出力内の機密キーをHTTP 403でブロックし、上流への送信は0バイトでした。'],
    ['网关停止时拒绝请求，不会绕过网关访问上游。','Stopped gateway rejects requests instead of bypassing to upstream','停止したゲートウェイは上流への迂回を行わず、リクエストを拒否します。'],
    ['会话映射已清空，审计日志无原文或密钥。','Session vault cleared and audit logs contain zero plaintext/secrets','セッションの保管領域を消去し、監査ログに平文や機密キーがないことを確認しました。'],
    ['连接你的本地保护服务','Connect to your local protection service','ローカル保護サービスに接続'],
    ['终端中的一次性配对码','One-time pairing code from the terminal','ターミナルに表示されたワンタイムペアリングコード'],
    ['输入配对码','Enter pairing code','ペアリングコードを入力'],['进入管理台','Open management console','管理画面を開く'],
    ['仅本机运行 · 配对码 10 分钟内有效','Local only · Pairing code expires in 10 minutes','ローカル実行のみ · コードの有効期限は10分'],
    ['不会更改浏览器安全设置','Browser security settings are not changed','ブラウザーのセキュリティ設定は変更しません'],
    ['工作空间','Workspace','ワークスペース'],['主导航','Main navigation','メインナビゲーション'],
    ['接入管理','Integrations','連携管理'],['规则与白名单','Rules & allowlists','ルールと許可リスト'],['脱敏日志','Redaction logs','マスキングログ'],
    ['本地运行','Running locally','ローカル実行中'],['敏感原文不写入审计日志','Sensitive source text is not stored in audit logs','機密性のある原文は監査ログに保存されません'],
    ['● 本地服务运行中','● Local service running','● ローカルサービス稼働中'],['设置','Settings','設定'],['关闭详情','Close details','詳細を閉じる'],
    ['○ 请先准备本地组件','○ Prepare the local component first','○ 先にローカルコンポーネントを準備してください'],
    ['! 引擎未就绪','! Engine not ready','! エンジン未準備'],['✓ 扩展已就绪，可开启保护','✓ Extension ready; protection can be enabled','✓ 拡張機能準備完了・保護を有効にできます'],
    ['○ 未检测到扩展连接','○ No extension connection detected','○ 拡張機能の接続未検出'],['✓ 本地链路已连接','✓ Local connection established','✓ ローカル接続済み'],
    ['○ 未接入','○ Not configured','○ 未連携'],['◈ 可受保护启动','◈ Protected launch available','◈ 保護付き起動が可能'],
    ['! 已配置，待宿主验证','! Configured; awaiting host verification','! 設定済み・ホスト検証待ち'],['! 等待安装扩展','! Awaiting extension installation','! 拡張機能のインストール待ち'],
    ['! 配置冲突','! Configuration conflict','! 設定の競合'],['已请求启动','Launch requested','起動を要求しました'],
    ['代号替换','Token replacement','トークン置換'],['固定遮盖','Fixed masking','固定マスキング'],['要求复核','Require review','確認を要求'],['阻断发送','Block sending','送信をブロック'],
    ['已完成检查与处理','Checked and processed','検査・処理済み'],['已生成脱敏稿','Redacted draft prepared','マスキング済み下書きを作成'],['未执行改写','Not rewritten','書き換え未実行'],
    ['已脱敏','Redacted','マスキング済み'],['已阻断','Blocked','ブロック済み'],['无需处理','No changes needed','処理不要'],['仅检测','Detection only','検出のみ'],
    ['上游已响应','Upstream responded','上流から応答あり'],['交付未知','Delivery unknown','配信状況不明'],['未发送','Not sent','未送信'],['等待用户重发','Awaiting resubmission','再送信待ち'],['已放行，交付未确认','Released; delivery unconfirmed','許可済み・配信未確認'],
    ['受保护启动','Protected launch','保護付き起動'],['持久引擎','Persistent engine','常駐エンジン'],['浏览器侧栏','Browser sidebar','ブラウザーサイドバー'],['剪贴板','Clipboard','クリップボード'],['工具出站','Tool egress','ツール送信'],
    ['服务响应无效，请检查本地服务。','Invalid service response. Check the local service.','サービスの応答が無効です。ローカルサービスを確認してください。'],['操作失败','Operation failed','操作に失敗しました'],
    ['暂无记录','No records','記録なし'],['未记录','Not recorded','未記録'],['未知','Unknown','不明'],
    ['连接你的工具，在内容离开本机前进行检查。','Connect your tools to check content before it leaves this device.','ツールを連携し、コンテンツが端末を離れる前に検査します。'],
    ['重新检测本机环境','Detect local environment again','ローカル環境を再検出'],
    ['工作目录：{workspace}。命令行开关只启用受保护启动，不改变其他启动方式；浏览器仅保护扩展侧栏。','Workspace: {workspace}. CLI switches enable protected launch only; other launch methods are unchanged. Browser protection covers only the extension sidebar.','作業ディレクトリ：{workspace}。CLIスイッチは保護付き起動のみを有効にし、他の起動方法は変更しません。ブラウザーでは拡張機能のサイドバーのみを保護します。'],
    ['运行本地合成自检','Run local synthetic self-test','ローカル合成セルフテストを実行'],['合成自检结果','Synthetic self-test results','合成セルフテスト結果'],
    ['自检使用本地模拟链路，不证明客户端已加载配置或扩展。','The self-test uses a local simulated connection; it does not prove the client loaded the configuration or extension.','セルフテストはローカルの模擬接続を使用します。クライアントによる設定や拡張機能の読み込みを証明するものではありません。'],
    ['命令行工具','Command-line tools','コマンドラインツール'],['编辑器','Editors','エディター'],['浏览器','Browsers','ブラウザー'],['支持的入口','Supported entry points','対応する入力経路'],
    ['{name}保护','Protect {name}','{name}を保護'],['请先查看并处理配置诊断','Review and resolve configuration diagnostics first','先に設定診断を確認して解決してください'],['请先安装或连接扩展','Install or connect the extension first','先に拡張機能をインストールまたは接続してください'],
    ['保护范围：{scope}','Coverage: {scope}','保護範囲：{scope}'],['见说明','See details','説明を参照'],['接入详情','Integration details','連携の詳細'],['检测并迁移旧配置','Detect and migrate legacy configuration','旧設定を検出して移行'],['查看配置诊断','View configuration diagnostics','設定診断を表示'],
    ['安装扩展 / 连接指引','Install extension / Connection guide','拡張機能のインストール・接続ガイド'],['检查连接','Check connection','接続を確認'],['重试自动配置','Retry automatic setup','自動設定を再試行'],
    ['将在已授权工作目录中打开受保护终端。不采集终端正文。继续？','Open a protected terminal in the authorized workspace? Terminal content is not collected.','許可済み作業ディレクトリで保護付きターミナルを開きます。ターミナル本文は収集しません。続行しますか？'],
    ['启动请求已提交，请检查新终端。','Launch requested. Check the new terminal.','起動を要求しました。新しいターミナルを確認してください。'],
    ['安装浏览器扩展','Install browser extension','ブラウザー拡張機能をインストール'],
    ['程序启动时已自动检查并准备本地连接。只需在目标浏览器加载扩展，随后将自动识别。','The local connection was checked and prepared at startup. Load the extension in the target browser; it will be detected automatically.','起動時にローカル接続を確認・準備しました。対象ブラウザーで拡張機能を読み込むと、自動認識されます。'],
    ['扩展管理页地址','Extension management URL','拡張機能管理ページのURL'],['加载此扩展目录','Load this extension directory','この拡張機能ディレクトリを読み込む'],
    ['扩展会主动连接本地服务，无需在目标浏览器打开管理页面；首次加载仍需用户确认。','The extension connects to the local service automatically. No management page is needed in the target browser; initial loading still requires your confirmation.','拡張機能はローカルサービスに自動接続します。対象ブラウザーで管理画面を開く必要はありません。初回読み込みには確認が必要です。'],
    ['准备本地连接组件','Prepare local connection component','ローカル接続コンポーネントを準備'],['卸载本地连接组件','Uninstall local connection component','ローカル接続コンポーネントを削除'],
    ['只注册状态连接组件，不开启保护。扩展连接后可开启。','Only registers the status connection component; protection stays off until the extension connects and you enable it.','状態接続コンポーネントのみを登録し、保護は有効にしません。拡張機能の接続後に有効化できます。'],
    ['卸载将断开状态连接，必要时恢复迁移前注册。普通关闭保护无需卸载。','Uninstalling disconnects status reporting and restores pre-migration registration when needed. Disabling protection does not require uninstalling.','削除すると状態接続が切断され、必要に応じて移行前の登録を復元します。通常の保護無効化では削除は不要です。'],
    ['确认准备','Confirm preparation','準備を確認'],['确认卸载','Confirm uninstall','削除を確認'],['组件操作完成。','Component operation completed.','コンポーネントの操作が完了しました。'],
    ['{name} · 配置诊断','{name} · Configuration diagnostics','{name} · 設定診断'],['发现现有本地组件配置。','Existing local component configuration found.','既存のローカルコンポーネント設定が見つかりました。'],['当前本地组件注册','Current local component registration','現在のローカルコンポーネント登録'],
    ['迁移将执行','Migration changes','移行内容'],['注意事项','Warnings','注意事項'],
    ['迁移只准备连接组件，不会直接开启保护。完成后仍需检测到扩展才能开启。','Migration only prepares the connection component; it does not enable protection. The extension must be detected before protection can be enabled.','移行では接続コンポーネントのみを準備します。保護を有効化するには、その後に拡張機能の検出が必要です。'],
    ['备份并迁移','Back up and migrate','バックアップして移行'],['旧配置已迁移。扩展就绪后可开启保护，也可撤销迁移。','Legacy configuration migrated. Enable protection when the extension is ready, or undo the migration.','旧設定を移行しました。拡張機能の準備後に保護を有効化できます。移行の取り消しも可能です。'],
    ['不会自动覆盖或删除未知配置。请核对已有安装来源；无需手动删除整个浏览器注册表项。','Unknown configuration will not be overwritten or deleted automatically. Check the existing installation source; do not delete the entire browser registry key.','不明な設定は自動で上書き・削除しません。既存のインストール元を確認してください。ブラウザーのレジストリキー全体を削除する必要はありません。'],
    ['{name} · 接入详情','{name} · Integration details','{name} · 連携の詳細'],['移除本地集成 / 撤销迁移','Remove local integration / Undo migration','ローカル連携を削除・移行を取り消す'],
    ['状态','Status','状態'],['保护范围','Coverage','保護範囲'],['说明','Details','説明'],['覆盖情况','Coverage verification','保護範囲の検証'],['认证方式','Authentication','認証方式'],['版本','Version','バージョン'],
    ['配置存在、合成自检通过和真实客户端已接入是不同状态。未取得可靠验证时不会标记为已保护。','Configuration present, synthetic self-test passed, and real client connected are different states. Protection is not claimed without reliable verification.','設定の存在、合成セルフテストの成功、実際のクライアント接続は異なる状態です。信頼できる検証なしに保護済みとは表示しません。'],
    ['开启{name}','Enable {name}','{name}を有効化'],['关闭{name}','Disable {name}','{name}を無効化'],['请确认以下配置变更。','Confirm the following configuration changes.','以下の設定変更を確認してください。'],
    ['关闭后服务端拒绝此浏览器的检查与放行；保留本地组件以继续检测状态。','When disabled, the server rejects checks and releases for this browser. The local component remains for status detection.','無効化すると、このブラウザーの検査と送信許可をサーバーが拒否します。状態検出のためローカルコンポーネントは保持します。'],
    ['将执行','Changes','変更内容'],['需要你完成','Required manual steps','手動で必要な操作'],['确认开启','Confirm enable','有効化を確認'],['确认关闭','Confirm disable','無効化を確認'],
    ['保护配置已更新；关闭后本地组件保留以维持状态检测。','Protection configuration updated. When disabled, the local component remains for status detection.','保護設定を更新しました。無効化後も状態検出のためローカルコンポーネントを保持します。'],
    ['配置检查策略，使用本地测试验证最终效果。','Configure inspection policies and verify the outcome with local tests.','検査ポリシーを設定し、ローカルテストで結果を検証します。'],['脱敏规则','Redaction rules','マスキングルール'],['白名单','Allowlists','許可リスト'],['测试台','Test bench','テスト画面'],
    ['已保存。后续检查将使用新配置；已有预览需要重新检查。','Saved. Future checks use the new configuration; existing previews must be checked again.','保存しました。今後の検査に新しい設定を使用します。既存のプレビューは再検査が必要です。'],
    ['搜索规则名称','Search rule names','ルール名を検索'],['全部规则','All rules','すべてのルール'],['内置规则','Built-in rule','組み込みルール'],['正则规则','Regex rules','正規表現ルール'],['+ 新建正则规则','+ New regex rule','+ 正規表現ルールを作成'],
    ['规则 {name} 的启用状态','Enabled state of rule {name}','ルール「{name}」の有効状態'],
    ['关闭高危规则“{name}”后，相关密钥或凭据可能未经保护发送。确定关闭？','Disabling high-risk rule “{name}” may allow related keys or credentials to be sent without protection. Disable it?','高リスクルール「{name}」を無効にすると、関連するキーや認証情報が保護されずに送信される可能性があります。無効にしますか？'],
    ['Anthropic 访问密钥','Anthropic access key','Anthropicアクセスキー'],['OpenAI 访问密钥','OpenAI access key','OpenAIアクセスキー'],
    ['GitHub 令牌','GitHub token','GitHubトークン'],['AWS 访问密钥','AWS access key','AWSアクセスキー'],['Google API 密钥','Google API key','Google APIキー'],
    ['Slack 令牌','Slack token','Slackトークン'],['Bearer 令牌','Bearer token','Bearerトークン'],
    ['密码 JSON 字段','Password JSON field','パスワードJSONフィールド'],['密码键值赋值','Password key-value assignment','パスワードのキーと値の代入'],
    ['账号 JSON 字段','Account JSON field','アカウントJSONフィールド'],['账号键值赋值','Account key-value assignment','アカウントのキーと値の代入'],
    ['私钥 / 访问密钥','Private keys / Access keys','秘密鍵・アクセスキー'],['密码字段','Password fields','パスワードフィールド'],['邮箱地址','Email addresses','メールアドレス'],['手机号','Phone numbers','電話番号'],
    ['全部入口','All entry points','すべての入力経路'],['强制保护','Mandatory protection','強制保護'],['内置保护','Built-in protection','組み込み保護'],
    ['此规则由检测引擎维护。强制阻断不可被普通白名单豁免。','This rule is maintained by the detection engine. Mandatory blocking cannot be bypassed by ordinary allowlists.','このルールは検出エンジンが管理します。通常の許可リストで強制ブロックを除外できません。'],['默认处理：{action}','Default action: {action}','既定の処理：{action}'],
    ['正则匹配','Regex match','正規表現一致'],['已启用','Enabled','有効'],['已停用','Disabled','無効'],['编辑','Edit','編集'],['名称','Name','名前'],['类型','Type','種類'],['处理方式','Action','処理方法'],['范围','Scope','範囲'],['操作','Actions','操作'],
    ['账号精确词典','Exact account dictionary','アカウント完全一致辞書'],['大小写敏感，按 ASCII 字母、数字、下划线词边界匹配。','Case-sensitive matching at ASCII letter, digit, and underscore word boundaries.','大文字と小文字を区別し、ASCIIの英数字・アンダースコアの単語境界で一致します。'],
    ['客户精确词典','Exact customer dictionary','顧客完全一致辞書'],['ASCII 标识符按词边界匹配，其他词条按字面子串匹配。','ASCII identifiers match at word boundaries; other entries match literal substrings.','ASCII識別子は単語境界で、それ以外の項目はリテラルな部分文字列で一致します。'],
    ['移除此精确词条？','Remove this exact entry?','この完全一致項目を削除しますか？'],['添加 / 批量导入','Add / Bulk import','追加・一括インポート'],['尚无词条','No entries yet','項目なし'],['添加精确词 / 导入预览','Add exact entries / Import preview','完全一致項目の追加・インポートプレビュー'],
    ['每行一个词条，仅合并新增内容，不覆盖已有词典。','One entry per line. Only new entries are merged; the existing dictionary is not overwritten.','1行に1項目。新規項目のみを追加し、既存の辞書は上書きしません。'],['词条','Entries','項目'],['或选择 UTF-8 文本文件','Or choose a UTF-8 text file','またはUTF-8テキストファイルを選択'],['文件过大','File too large','ファイルが大きすぎます'],
    ['预览导入','Preview import','インポートをプレビュー'],['新增 {added} 条，重复 {duplicates} 条','{added} new entries, {duplicates} duplicates','新規 {added} 件、重複 {duplicates} 件'],['确认合并','Confirm merge','追加を確認'],['词典已更新','Dictionary updated','辞書を更新しました'],
    ['编辑正则规则','Edit regex rule','正規表現ルールを編集'],['新建正则规则','New regex rule','正規表現ルールを作成'],['正则表达式','Regular expression','正規表現'],['作用入口','Entry point scope','適用する入力経路'],['启用','Enable','有効'],
    ['使用与实际运行相同的正则引擎和预算限制。测试不访问模型上游。','Uses the same regex engine and budget limits as runtime. Tests do not contact the upstream model.','実運用と同じ正規表現エンジンと実行制限を使用します。テストは上流モデルにアクセスしません。'],['测试文本','Test text','テストテキスト'],['测试已保存规则','Test saved rule','保存済みルールをテスト'],['请先保存规则，再在测试台验证。','Save the rule first, then verify it in the test bench.','先にルールを保存し、テスト画面で検証してください。'],
    ['本次检查被阻断或需要复核。','This check was blocked or requires review.','この検査はブロックされたか、確認が必要です。'],['实际处理：{count}','Actual actions: {count}','実際の処理数：{count}'],['保存并生效','Save and apply','保存して適用'],['删除规则','Delete rule','ルールを削除'],['确认删除？与该规则关联的例外也需检查。','Delete this rule? Related exceptions must also be reviewed.','このルールを削除しますか？関連する例外も確認してください。'],
    ['内容例外仅豁免明确指定的普通规则；目的地允许列表仅限制出站地址，不代表免于脱敏。','Content exceptions exempt only explicitly selected ordinary rules. Destination allowlists only restrict outbound addresses; they do not exempt redaction.','コンテンツ例外は明示的に指定した通常ルールのみを除外します。宛先許可リストは送信先を制限するもので、マスキングを免除しません。'],
    ['内容例外','Content exceptions','コンテンツ例外'],['+ 添加内容例外','+ Add content exception','+ コンテンツ例外を追加'],['精确例外值','Exact exception value','完全一致の例外値'],['适用规则','Applicable rule','適用ルール'],['失效时间','Expires','有効期限'],['不过期','Never expires','無期限'],['移除','Remove','削除'],['移除此内容例外？','Remove this content exception?','このコンテンツ例外を削除しますか？'],['目的地允许列表','Destination allowlist','宛先許可リスト'],
    ['空列表表示不限制目的地。普通策略按精确目的地匹配，工具出站按 host 或 host:port 匹配。请依据实际入口填写，不含 URL 路径或凭据。','An empty list does not restrict destinations. Ordinary policies match exact destinations; tool egress matches host or host:port. Enter values for the actual entry point, without URL paths or credentials.','空のリストは宛先を制限しません。通常のポリシーは宛先の完全一致、ツール送信はhostまたはhost:portで一致します。実際の入力経路に合わせて、URLパスや認証情報を含めずに入力してください。'],
    ['每行一个目的地','One destination per line','1行に1つの宛先'],['保存允许列表','Save allowlist','許可リストを保存'],['添加内容例外','Add content exception','コンテンツ例外を追加'],['只能豁免所选普通规则的精确值。不能豁免强制密钥阻断或不可改写的协议字段。','Only exact values for selected ordinary rules can be exempted. Mandatory key blocking and non-rewritable protocol fields cannot be exempted.','選択した通常ルールの完全一致値のみを除外できます。キーの強制ブロックや書き換え不可能なプロトコルフィールドは除外できません。'],
    ['邮箱','Email','メールアドレス'],['账号词典','Account dictionary','アカウント辞書'],['客户词典','Customer dictionary','顧客辞書'],['失效时间（可选）','Expiry time (optional)','有効期限（任意）'],['保存例外','Save exception','例外を保存'],
    ['本地检查，不发送至模型上游。输入与替换映射仅当次使用，不保存到历史日志。','Local inspection only; nothing is sent to the upstream model. Input and replacement mappings are used for this check only and are not stored in history.','ローカル検査のみで、上流モデルには送信しません。入力と置換マッピングは今回のみ使用し、履歴ログには保存しません。'],
    ['模拟入口','Simulated entry point','シミュレーションする入力経路'],['待检查文本','Text to inspect','検査するテキスト'],['处理结果','Processing result','処理結果'],['输入文本后运行完整规则集检查。','Enter text and run the full rule set.','テキストを入力し、すべてのルールで検査します。'],['运行完整规则集','Run full rule set','すべてのルールを実行'],['已检查','Checked','検査済み'],['需要复核','Review required','確認が必要'],['最终处理 {count} 处','{count} final actions','最終処理 {count} 件'],['未生成可放行内容。','No releasable content was generated.','送信を許可できるコンテンツは生成されませんでした。'],
    ['规则','Rule','ルール'],['类别','Category','カテゴリー'],['检测次数','Detection count','検出回数'],['配置版本：{version}','Configuration version: {version}','設定バージョン：{version}'],
    ['查询检查和处理记录，不保存或回放敏感原文。','Browse inspection and processing records. Sensitive source text is not stored or replayed.','検査・処理の記録を確認します。機密性のある原文は保存・再表示しません。'],['刷新','Refresh','更新'],['时间范围','Time range','期間'],['全部时间','All time','全期間'],['今天','Today','今日'],['最近 7 天','Last 7 days','過去7日間'],['入口','Entry point','入力経路'],['全部结果','All results','すべての結果'],['规则 ID','Rule ID','ルールID'],['查询','Search','検索'],['安全导出','Safe export','安全にエクスポート'],['部分日志读取提示：{issues}','Some log entries could not be read: {issues}','一部のログの読み取りに関する通知：{issues}'],
    ['时间','Time','日時'],['检测 / 实际处理','Detected / Processed','検出 / 実際の処理'],['交付状态','Delivery status','配信状況'],['上一页','Previous','前へ'],['下一页','Next','次へ'],['共 {total} 条','{total} records','全 {total} 件'],['请求详情','Request details','リクエストの詳細'],['请求 ID','Request ID','リクエストID'],['配置版本','Configuration version','設定バージョン'],['命中次数','Hit count','一致回数'],['实际处理','Actual actions','実際の処理'],['旧记录未保存实际处理摘要。','Legacy records do not contain an actual-action summary.','古い記録には実際の処理の概要が保存されていません。'],['动作','Action','処理'],['次数','Count','回数'],['原文、替换值和映射未保存，无法从历史日志恢复。','Source text, replacements, and mappings are not stored and cannot be recovered from history.','原文、置換値、マッピングは保存されず、履歴から復元できません。'],
    ['本地服务运行中 · 工作目录：{workspace}','Local service running · Workspace: {workspace}','ローカルサービス稼働中 · 作業ディレクトリ：{workspace}'],['日志保留天数','Log retention (days)','ログ保持日数'],['单文件容量上限（字节）','Maximum file size (bytes)','ファイルサイズ上限（バイト）'],['备份文件数量','Backup file count','バックアップファイル数'],['保存日志设置','Save log settings','ログ設定を保存'],['日志设置已保存','Log settings saved','ログ設定を保存しました'],['清空历史日志','Clear log history','ログ履歴を消去'],['此操作不可撤销。输入 CLEAR 确认清空所有审计日志。','This cannot be undone. Type CLEAR to delete all audit logs.','この操作は取り消せません。すべての監査ログを消去するには CLEAR と入力してください。'],['日志已清空','Logs cleared','ログを消去しました'],['退出管理会话','Sign out','管理セッションを終了'],['已退出。新配对码已显示在服务终端。','Signed out. A new pairing code is shown in the service terminal.','ログアウトしました。新しいペアリングコードはサービスのターミナルに表示されています。'],
    // Existing backend presentation prose. Do not apply this catalog recursively to payloads.
    ['打开浏览器扩展管理页，开启开发者模式。','Open the browser extension management page and enable developer mode.','ブラウザーの拡張機能管理ページで開発者モードを有効にしてください。'],['点击加载已解压的扩展程序，选择下方目录。','Click Load unpacked and select the directory below.','「パッケージ化されていない拡張機能を読み込む」をクリックし、下のディレクトリを選択してください。'],['返回本管理页，将自动检测扩展，无需填写 ID。','Return to this management page. The extension is detected automatically; no ID is needed.','この管理画面に戻ると拡張機能を自動検出します。IDの入力は不要です。'],
    ['启动时自动配置连接失败，请检查文件或注册权限后重试。','Automatic connection setup failed at startup. Check file or registration permissions and retry.','起動時の自動接続設定に失敗しました。ファイルや登録の権限を確認し、再試行してください。'],['未检测到扩展主动连接。请确认对应浏览器运行、扩展已更新并启用。','No extension connection detected. Check that the browser is running and the extension is updated and enabled.','拡張機能の接続を検出していません。対象ブラウザーの起動と拡張機能の更新・有効化を確認してください。'],
    ['其他浏览器依赖此管理组件，必须先解除共享依赖。','Other browsers depend on this managed component. Resolve shared dependencies first.','他のブラウザーがこの管理コンポーネントに依存しています。先に共有依存を解消してください。'],['管理组件已被外部修改，请手动核对，不会自动覆盖。','The managed component was modified externally. Review it manually; it will not be overwritten automatically.','管理コンポーネントが外部で変更されています。手動で確認してください。自動で上書きしません。'],['检测到已知旧版本本地组件，可预览并确认安全迁移。','A recognized legacy local component was detected. Preview and confirm a safe migration.','既知の旧ローカルコンポーネントを検出しました。移行内容をプレビューして確認できます。'],['现有本地组件无法确认归属，不会自动覆盖或迁移。','Ownership of the existing local component is unknown. It will not be overwritten or migrated automatically.','既存のローカルコンポーネントの所有元が不明です。自動で上書き・移行しません。'],
    ['此接入没有可迁移的旧版本组件。','This integration has no legacy component to migrate.','この連携に移行可能な旧コンポーネントはありません。'],['本地组件迁移仅支持 Windows。','Local component migration is supported only on Windows.','ローカルコンポーネントの移行はWindowsのみ対応しています。'],['备份旧组件和注册值，仅将当前浏览器改为独立组件；保留旧文件。','Back up the legacy component and registration. Switch only this browser to an independent component; keep legacy files.','旧コンポーネントと登録値をバックアップし、現在のブラウザーのみを独立コンポーネントに変更します。旧ファイルは保持します。'],['仅准备本地组件，不启用防护；仍需检测扩展并确认启用。','Prepare the local component only; do not enable protection. The extension must still be detected and enabling confirmed.','ローカルコンポーネントのみを準備し、保護は有効にしません。拡張機能の検出と有効化の確認が必要です。'],['其他浏览器的注册和旧组件文件保持不变。','Other browsers’ registrations and legacy component files remain unchanged.','他のブラウザーの登録と旧コンポーネントファイルは変更しません。'],
    ['管理配置已被外部修改，请手动核对。','Managed configuration was modified externally. Review it manually.','管理設定が外部で変更されています。手動で確認してください。'],['管理配置存在冲突，请检查外部修改后重试。','Managed configuration has a conflict. Check external changes and retry.','管理設定が競合しています。外部の変更を確認し、再試行してください。'],['仅表示配置状态，尚未验证客户端实际保护。','This indicates configuration status only; actual client protection has not been verified.','設定状態のみを示します。クライアントの実際の保護は未検証です。'],['未检测','Not detected','未検出'],
    ['仅覆盖通过受保护启动创建的会话；不覆盖已有会话或正常方式启动的会话。','Covers only sessions created by protected launch; existing or normally launched sessions are not covered.','保護付き起動で作成されたセッションのみが対象です。既存または通常起動のセッションは対象外です。'],['仅覆盖当前项目的 beforeSubmitPrompt Hook；不覆盖 Tab 补全、索引等入口。','Covers only the current project’s beforeSubmitPrompt Hook; Tab completion, indexing, and other entry points are not covered.','現在のプロジェクトのbeforeSubmitPrompt Hookのみが対象です。Tab補完やインデックスなどは対象外です。'],['仅覆盖支持的 ChatGPT/Claude 页面扩展侧栏；本地组件注册不代表已获得保护。','Covers only the extension sidebar on supported ChatGPT/Claude pages; local component registration does not mean protection is active.','対応するChatGPT/Claudeページの拡張機能サイドバーのみが対象です。ローカルコンポーネントの登録だけでは保護済みを意味しません。'],
    ['在 {browser} 扩展开发者模式中手动加载 MiniGuard browser-sidebar 扩展。','Manually load the MiniGuard browser-sidebar extension in {browser} developer mode.','{browser}の開発者モードでMiniGuard browser-sidebar拡張機能を手動で読み込んでください。'],['确认扩展 ID 一致并启动本地引擎，再通过侧栏使用合成样本验证接入。','Verify the extension ID and start the local engine, then use a synthetic sample in the sidebar to verify integration.','拡張機能IDの一致を確認してローカルエンジンを起動し、サイドバーの合成サンプルで連携を検証してください。'],['请在 {browser} 中手动停用或移除 MiniGuard 扩展。','Manually disable or remove the MiniGuard extension in {browser}.','{browser}でMiniGuard拡張機能を手動で無効化または削除してください。'],
    ['仅启用受保护启动操作，不修改客户端全局配置。','Enable protected launch only; do not change global client configuration.','保護付き起動のみを有効にし、クライアントのグローバル設定は変更しません。'],['禁用后续受保护启动，不影响正在运行的会话。','Disable future protected launches without affecting running sessions.','今後の保護付き起動を無効化します。実行中のセッションには影響しません。'],['向已确认工作区的 .cursor/hooks.json 合并 MiniGuard Hook，保留原有项。','Merge the MiniGuard Hook into .cursor/hooks.json in the confirmed workspace, preserving existing entries.','確認済みワークスペースの.cursor/hooks.jsonにMiniGuard Hookを追加し、既存の項目は保持します。'],['仅移除已确认工作区 .cursor/hooks.json 中由 MiniGuard 管理的 Hook。','Remove only the MiniGuard-managed Hook from .cursor/hooks.json in the confirmed workspace.','確認済みワークスペースの.cursor/hooks.jsonからMiniGuardが管理するHookのみを削除します。'],['启用浏览器防护 gate；保留本地组件。','Enable the browser protection gate; keep the local component.','ブラウザー保護ゲートを有効化し、ローカルコンポーネントは保持します。'],['关闭浏览器防护 gate；不移除本地组件或注册。','Disable the browser protection gate; keep the local component and registration.','ブラウザー保護ゲートを無効化し、ローカルコンポーネントと登録は保持します。'],['配置成功和引擎合成自检通过均不等于客户端实际受到保护。','Successful configuration and an engine synthetic self-test do not prove actual client protection.','設定の成功やエンジンの合成セルフテストの成功は、クライアントが実際に保護されている証明ではありません。'],['准备浏览器专用本地组件，关闭防护 gate。','Prepare a browser-specific local component with the protection gate off.','ブラウザー専用ローカルコンポーネントを準備し、保護ゲートは無効にします。'],['卸载独立本地组件；迁移组件恢复原注册。','Uninstall the independent local component; restore original registration for migrated components.','独立したローカルコンポーネントを削除し、移行したコンポーネントは元の登録を復元します。'],['仅进行本地回环引擎合成自检，不验证客户端实际保护。','Only a local loopback engine synthetic self-test; actual client protection is not verified.','ローカルループバックエンジンの合成セルフテストのみで、クライアントの実際の保護は検証しません。'],
    ['输入无效或配置已变化，请刷新后重试。','Invalid input or configuration changed. Refresh and retry.','入力が無効か、設定が変更されています。更新して再試行してください。'],['操作失败。请检查本地配置、服务或文件权限后重试。','Operation failed. Check local configuration, service, or file permissions and retry.','操作に失敗しました。ローカル設定、サービス、ファイル権限を確認して再試行してください。'],
    ['请求无效。','Invalid request.','リクエストが無効です。'],['配对码无效或会话已过期，请重新配对。','Invalid pairing code or expired session. Pair again.','ペアリングコードが無効か、セッションが期限切れです。再度ペアリングしてください。'],['请求被拒绝，请刷新管理页面后重试。','Request denied. Refresh the management page and retry.','リクエストが拒否されました。管理画面を更新して再試行してください。'],['未找到请求的资源。','Requested resource not found.','指定されたリソースが見つかりません。'],['不支持此操作。','This operation is not supported.','この操作には対応していません。'],['配置冲突，请重新检查后重试。','Configuration conflict. Check again and retry.','設定が競合しています。再確認して再試行してください。'],['请求内容过大。','Request too large.','リクエストが大きすぎます。'],['请求过于频繁，请稍后重试。','Too many requests. Try again later.','リクエストが多すぎます。しばらくしてから再試行してください。'],['本地服务暂不可用，请检查后重试。','Local service unavailable. Check it and retry.','ローカルサービスを利用できません。確認して再試行してください。'],['网络连接失败，请检查本地服务。','Connection failed. Check the local service.','接続に失敗しました。ローカルサービスを確認してください。']
  ];
  const catalogs = {'zh-CN': {}, en: {}, ja: {}};
  for (const [zh,en,ja] of rows) { catalogs['zh-CN'][zh]=zh; catalogs.en[zh]=en; catalogs.ja[zh]=ja; }
  const errorKeys = {invalid_input:'输入无效或配置已变化，请刷新后重试。',configuration_conflict:'配置冲突，请重新检查后重试。',operation_failed:'操作失败。请检查本地配置、服务或文件权限后重试。',http_400:'请求无效。',http_401:'配对码无效或会话已过期，请重新配对。',http_403:'请求被拒绝，请刷新管理页面后重试。',http_404:'未找到请求的资源。',http_405:'不支持此操作。',http_409:'配置冲突，请重新检查后重试。',http_413:'请求内容过大。',http_429:'请求过于频繁，请稍后重试。',http_503:'本地服务暂不可用，请检查后重试。'};
  const legacyErrors = {'Invalid host':'请求被拒绝，请刷新管理页面后重试。','Invalid origin':'请求被拒绝，请刷新管理页面后重试。','Origin required':'请求被拒绝，请刷新管理页面后重试。','Management login required':'配对码无效或会话已过期，请重新配对。','CSRF validation failed':'请求被拒绝，请刷新管理页面后重试。','Unauthorized':'配对码无效或会话已过期，请重新配对。','Too Many Requests':'请求过于频繁，请稍后重试。','Forbidden':'请求被拒绝，请刷新管理页面后重试。','Not Found':'未找到请求的资源。','Conflict':'配置冲突，请重新检查后重试。','Extension is not connected; install or reconnect first':'请先安装或连接扩展','Local browser engine is unavailable':'! 引擎未就绪'};
  const backendEnglish={
    'Round 2 tool_output redacted consistently while preserving call_id and error code':'第二轮工具输出一致脱敏，同时保留 call_id 和错误码。',
    'Secret in tool output blocked with HTTP 403 and 0 bytes sent upstream':'工具输出中的密钥被 HTTP 403 阻断，向上游发送 0 字节。',
    'Stopped gateway rejects requests instead of bypassing to upstream':'网关停止时拒绝请求，不会绕过网关访问上游。',
    'Session vault cleared and audit logs contain zero plaintext/secrets':'会话映射已清空，审计日志无原文或密钥。'
  };
  const storageKey='miniguard.management.language';
  let selection='auto';
  try { const stored=root.localStorage?.getItem(storageKey); if(['auto','zh-CN','en','ja'].includes(stored))selection=stored; } catch {}
  function resolve(value, languages=root.navigator?.languages || [root.navigator?.language]) {
    if(value!=='auto' && catalogs[value])return value;
    for(const language of languages || []) { const base=String(language || '').toLowerCase().split('-')[0]; if(base==='zh')return 'zh-CN'; if(base==='en'||base==='ja')return base; }
    return 'zh-CN';
  }
  let locale=resolve(selection);
  function message(key,params={}) { return {i18nKey:key,params}; }
  function text(value) {
    if(typeof value==='function')return text(value());
    if(value && typeof value==='object' && value.i18nKey) {
      const template=catalogs[locale][value.i18nKey] || value.i18nKey;
      return template.replace(/\{(\w+)\}/g,(match,key)=>Object.hasOwn(value.params,key)?text(value.params[key]):match);
    }
    return String(value ?? '');
  }
  function prose(value) {
    if(typeof value!=='string')return value;
    const key=legacyErrors[value] || backendEnglish[value] || value;
    if(Object.hasOwn(catalogs['zh-CN'],key))return message(key);
    let match=value.match(/^在 (chrome|edge) 扩展开发者模式中手动加载 MiniGuard browser-sidebar 扩展。$/);
    if(match)return message('在 {browser} 扩展开发者模式中手动加载 MiniGuard browser-sidebar 扩展。',{browser:match[1]});
    match=value.match(/^请在 (chrome|edge) 中手动停用或移除 MiniGuard 扩展。$/);
    if(match)return message('请在 {browser} 中手动停用或移除 MiniGuard 扩展。',{browser:match[1]});
    return value;
  }
  function error(data,status) { return message(errorKeys[data.error_code] || (Object.hasOwn(legacyErrors,data.error)?legacyErrors[data.error]:null) || (Object.hasOwn(catalogs['zh-CN'],data.error)?data.error:null) || errorKeys['http_'+status] || '操作失败。请检查本地配置、服务或文件权限后重试。',data.params || {}); }
  // Bind only dedicated text elements. Never replace a label containing an input.
  function bind(node,value,attribute) {
    if(value && typeof value==='object' && value.i18nKey) {
      node._i18n=node._i18n || {};
      node._i18n[attribute || 'textContent']=value;
      node.setAttribute('data-i18n-bound','');
    } else if(node._i18n) {
      delete node._i18n[attribute || 'textContent'];
    }
    if(attribute)node.setAttribute(attribute,text(value)); else node.textContent=text(value);
    return node;
  }
  function refresh(doc=root.document) {
    if(!doc)return;
    doc.documentElement.lang=locale;
    doc.title='MiniGuard · '+text(message('本地管理'));
    doc.querySelectorAll('[data-i18n]').forEach(node=>bind(node,message(node.dataset.i18n)));
    doc.querySelectorAll('[data-i18n-placeholder]').forEach(node=>bind(node,message(node.dataset.i18nPlaceholder),'placeholder'));
    doc.querySelectorAll('[data-i18n-aria]').forEach(node=>bind(node,message(node.dataset.i18nAria),'aria-label'));
    doc.querySelectorAll('[data-i18n-bound]').forEach(node=>{for(const [attribute,value]of Object.entries(node._i18n || {})) { if(attribute==='textContent')node.textContent=text(value); else node.setAttribute(attribute,text(value)); }});
    doc.querySelectorAll('[data-language-select]').forEach(node=>node.value=selection);
  }
  function setLanguage(value) {
    selection=['auto','zh-CN','en','ja'].includes(value)?value:'auto';locale=resolve(selection);
    try { root.localStorage?.setItem(storageKey,selection); } catch {}
    refresh();root.document?.dispatchEvent(new Event('miniguard-language-change'));
  }
  const api={catalogs,message,text,prose,error,bind,refresh,resolve,setLanguage,get locale(){return locale;},get selection(){return selection;}};
  root.MiniGuardI18n=api;
  if(typeof module!=='undefined')module.exports=api;
  if(root.document) {
    refresh();
    root.document.querySelectorAll('[data-language-select]').forEach(node=>node.addEventListener('change',()=>setLanguage(node.value)));
    root.addEventListener('languagechange',()=>{if(selection==='auto')setLanguage('auto');});
  }
})(typeof window!=='undefined'?window:globalThis);
