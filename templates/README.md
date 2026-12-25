# 零知識證明版型

這裡是隨 GitHub Release 發布的版型資料。新增或修改版型只要改這個資料夾，不需要更新 App。

- `zktls/`：zkTLS 查驗頁描述檔，一個檔案一個查驗頁（格式見 `core/src/commonMain/kotlin/diw/wallet/core/zktls/ZkTlsProfile.kt` 與 `docs/design/p4-circuits.md` 第 4.2 節）。
  目前有：`cn.chsi.xjbg.json`（學信網學籍在線驗證報告，新版中文報告）與 `cn.chsi.xjbg-en.json`（同一報告的英文版，
  需先在學信網申請英文版；另揭露線上驗證到期日），都只輸入在線驗證碼；`tw.gov.immigration.entryexit.json`（移民署入出國日期證明書驗證，
  輸入證號、序號與圖形驗證碼；揭露發證日期、姓名、國籍、性別、出生日期與最近一次出入境日期，不揭露證號與序號）。
- `zkpdf/`：zkPDF 文件版型，一個檔案一個版型（格式見下方「zkPDF 文件版型」與 `docs/design/p4-circuits.md` 第 3.11 節）。目前有：`cn.fzu.student-status.json`（福州大學學籍（在學）證明）與 `cn.nia.permit-link.json`（國家移民管理局通行證與居住證關聯查詢結果），都在 2026-11-05 以真實文件實際證明並查驗；`cn.nia.entry-exit.json`（國家移民管理局出入境記錄查詢結果，2 頁，欄位在第 1 頁，2026-11-27 以真實文件實際證明並查驗）；`cn.nia.entry-exit.v2.json`（同一文件的第 2 版：查詢所用證件可為台胞證或港澳居民來往內地通行證，以 `claimSets` 選擇；第 1 版的錨點都保留，另依港澳通行證樣張的換行加了替代錨點，港澳通行證尚未以真實文件核對。使用者實測港澳臺居住證不能線上申請、外國護照似乎也不行，所以沒有列入；標題為「国家移民管理局」、印「公民身份号码」的另一種版面推測是居民身份證用戶的版面，要有真實 PDF 核對後另做版型）。持有端一律使用同一版型家族的最新版本，查驗端仍接受舊版本。發佈與 Release 一覽見 `docs/release-assets.md`。

## zkPDF 文件版型

一個 JSON 物件描述一種 PDF 文件的版面，欄位可以在任何一頁：

```json
{
  "id": "cn.fzu.student-status/1",
  "title": "在學證明",
  "opaqueImages": ["Im1"],
  "fields": [
    { "claim": "name", "label": "姓名", "before": ["姓名："], "after": ["學號："], "normalize": "text" },
    { "claim": "birthDate", "label": "出生日期", "before": ["出生日期："], "after": ["科系："], "normalize": "date" },
    { "claim": "issueDate", "label": "列印日期", "before": ["列印日期："], "after": ["備註："], "normalize": "date", "page": 2 }
  ]
}
```

- `id`：小寫英數、`.`、`-` 與 `/版本`（例如 `/1`）；版面改變時加新版本，舊版本保留到已發出的憑證不再需要。
- `opaqueImages`：要保持私密的圖片（例如含個資的 QR Code），最多 4 個。字串是第 1 頁的資源名稱，其他頁寫成 `{ "page": 2, "name": "Im1" }`；圖片必須在有欄位的頁面上。
- `fields`：欄位。`page` 是欄位所在頁（從 1 起算，省略為第 1 頁），最多 4 頁有欄位，每頁 1 到 12 個欄位。`before`、`after` 是欄位前後的公開標籤文字（解碼後整段比對，可列多個寫法），
  每頁的欄位合計最多 16 個不同標籤；標籤在那一頁必須只出現一次，欄位依頁面順序排列且不可重疊。每頁另做一串證明，頁數越多產生越久。
- `normalize`：`text`（去頭尾空白並合併連續空白）、`compact`（去掉所有空白）、`clause`（同 `text`，再去掉兩端的逗號、冒號、分號、頓號與句號，
  用於段落中被標點夾住的值）、`month`（轉成 `年-月`）、`date`（轉成 `年-月-日`，可在產生時加「不晚於／不早於」條件）。
- 多頁文件：沒有欄位的頁面整頁不公開（內容串流、縮圖、圖片、表單、圖樣與註解外觀都清空，簽章欄位的外觀除外），查驗方只看得到頁數與物件大小。有欄位的頁面上，`opaqueImages` 以外的圖片與表單（Form XObject）會公開。私密資料太多（一頁的陳述最多 16 個視窗）、兩個私密串流太接近、其他頁有註解文字或表單值（字典裡的文字無法清空），或證明頁的資源列出其他頁的圖片卻沒有畫它時無法產生。
- `claim` 是衍生憑證中的欄位名稱，`label` 是畫面上的名稱。
- `claimSets`（可選）：同一版面的變體，寫法參考 OpenID4VP DCQL 的 `claim_sets`。每組是一串欄位名稱，持有端選第一組全部可證明的組合；
  都不完整時選可證明欄位最多的一組，並只把那一組缺少的欄位列為無法證明。不在選中組合的欄位不算錯誤（例如查詢證件為護照時，台胞證號碼欄位不存在）。
  最多 16 組，每組不可空白、不可重複，名稱必須是 `fields` 的欄位。省略時所有欄位都要可證明。
  因為查驗端只核對錨點是否在描述檔的可接受標籤中，新增欄位或組合不影響已產生的證明；改欄位名稱則要加新版本。
- `test` 只用於測試版型，打包工具會拒絕；正式版型不可設定。

查驗方只接受已安裝版型包中的版型（測試環境另可匯入測試版型，雙方都要匯入同一份），電路仍以 App 內釘選的版本為準。
新版型須以真實文件在本機核對，真實文件與欄位值不進 repo。核對工具只印出文字的形狀（漢字印成「中」、數字印成 9），不印內容：

```bash
# 列出一頁（-Ppage，預設 1）的文字運算子與公開的圖片、表單；--reveal 的候選標籤相符時才印出原文（命令列無法傳中文時改用 @檔案，一行一個）
./gradlew :test-servers:checkZkPdf -Pfile=文件.pdf [-Ppage=2] -Preveal=姓名：,學號：
# 核對版型：列出證明的頁、可證明與無法證明的欄位、其他頁的私密視窗與遮蔽後仍可讀的文字；-Pprove 以原生電路實際證明並查驗（需 -Pdiw.zkNative=require 與電路檔）
./gradlew :test-servers:checkZkPdf -Pfile=文件.pdf -Ptemplate=templates/zkpdf/版型.json [-Pprove=電路檔目錄] [-Proot=根憑證.cer]
```

所有含個資的圖片（例如 QR Code）都要列在 `opaqueImages`；表單裡有個資的文件不可發布版型。App 的衍生憑證畫面也會列出可證明與無法證明的欄位。

## 發布方式

每次推送到 main，CI 的 test 工作會執行 `./gradlew :test-servers:templatePack`，release 工作再把 `zk-templates.jwt`
附加到 nightly Release（App 從 `releases/download/nightly/zk-templates.jwt` 下載）。
這個檔案是以本專案發布金鑰（GitHub Secret `ZK_TEMPLATES_KEY`，P-256 私鑰 PEM）簽章的 JWS，版本為建置時間；沒有設定 Secret 時略過。
App 只接受 `ZkTemplatePack.TRUSTED_KEYS` 中公鑰簽的版型包，也不會安裝比已安裝版本舊的版型包。

## 版型專用 Release（`zk-templates`）

App 每次更新都會讀 nightly 與 `zk-templates` 兩個 Release，安裝其中簽章有效且版本最新的一份（設定頁會顯示來源）。

`.github/workflows/zk-templates.yml` 只發布版型包：main 上 `templates/` 有變更時自動執行，也可在 Actions 頁手動執行
（可選分支，例如先發布尚未合併的版型）。它會檢查所有描述檔、以 `ZK_TEMPLATES_KEY` 簽章，把 `zk-templates.jwt` 與其 SHA-256
附加到 `zk-templates` Release（不存在時建立為 pre-release，存在時覆蓋檔案並更新說明）。不需要等整個 App 建置完成。

## 手動發布（替代來源）

也可在本機以同一把金鑰簽章，自行上傳到 `zk-templates` Release。

1. 在 repo 根目錄產生並簽章（版本為當下時間，所以會比先前任何一份新）：
   - Linux／macOS：`ZK_TEMPLATES_KEY="$(cat zk-templates.key)" ./gradlew :test-servers:templatePack`
   - Windows PowerShell：`$env:ZK_TEMPLATES_KEY = Get-Content -Raw .\zk-templates.key; .\gradlew.bat :test-servers:templatePack; Remove-Item Env:ZK_TEMPLATES_KEY`
2. 輸出在 `test-servers/build/zk-templates.jwt`。
3. 在 GitHub 建立（或編輯）tag 為 `zk-templates` 的 Release（可標為 pre-release），上傳這個檔案，檔名維持 `zk-templates.jwt`；更新時刪除舊檔再上傳。
   App 下載位址為 `releases/download/zk-templates/zk-templates.jwt`。

## 從檔案匯入

App 設定「零知識證明」頁的「從檔案匯入」可匯入 `zk-templates.jwt` 或含有它的 ZIP（例如 CI 產物），簽章與版本檢查和線上更新相同。

測試環境另可匯入未簽章的查驗頁描述檔（單一查驗頁 JSON、測試伺服器 `/zktls/profiles` 的回應，或未簽章的版型包內容），
只在測試環境提供，查驗時附在請求中；持有端也須開啟測試環境才會接受，並標示為測試查驗頁。與已簽章查驗頁同名的不會匯入。
未簽章的 zkPDF 文件版型（單一版型 JSON，或版型包內容的 `zkpdf` 陣列）同樣只在測試環境匯入與使用，一律標示為測試版型；
它不會附在出示內容中，查驗方也要匯入同一份。

產生金鑰（私鑰只放進 Secret，公鑰加入 `TRUSTED_KEYS`）：

```
openssl ecparam -name prime256v1 -genkey -noout -out zk-templates.key
openssl ec -in zk-templates.key -pubout -out zk-templates.pub
```

## 在本機核對查驗頁

`drafts/zktls/` 放尚未核對的描述檔草稿，不會打包。用自己的資料在本機核對：

```
./gradlew -q :test-servers:checkProfile -Pprofile=templates/zktls/cn.chsi.xjbg.json
```

工具會照描述檔送出與錢包完全相同的請求（只用 TLSNotary 支援的 TLS 1.2 ECDHE AES-128-GCM），再以持有端的揭露規劃與查驗方的判定檢查回應，
列出 TLS 版本與加密套件、網站憑證、回應大小、狀態規則與每個欄位是否對到。輸入從主控台讀取，不會寫入任何地方（經 Gradle 執行時輸入會顯示在畫面上）。
欄位值預設不顯示，加 `-Pshow` 才顯示；加 `-Psave=build/page.html` 會把完整回應存在本機以便調整規則，檔案含查詢結果，不可放進 repo。
調整規則時加 `-Pfrom=build/page.html` 可用存下的回應離線核對，不再連網站（需要驗證碼的查驗頁只要實際查詢一次）。
結果為「通過」後再把描述檔移到 `zktls/`。

需要圖形驗證碼的查驗頁（`prepare.type` 為 `captcha`）：工具會先開網頁取得工作階段，把驗證碼圖片存成暫存檔並嘗試開啟，再請你輸入。
查一次後加 `-Psave` 存下結果頁，之後以 `-Pfrom` 離線調整規則，不必每次重填驗證碼。

## 規則

- 查驗頁的揭露規則要以真實回應在本機核對後才能加入；真實回應與查詢結果不進 repo。
- 揭露規則必須在值之後以分隔字元結束（例如結束標籤或換行），第一個群組是查驗方讀回的值。
- 網站依 User-Agent 回傳不同版面時，描述檔要在 `headers` 固定 User-Agent，規則對應那個版面（學信網固定 `Mozilla/5.0`，回傳桌面版）。
- 以分塊傳輸（chunked）回應時，規則對的是去掉分塊標頭後的內容；欄位被分塊切開時，揭露範圍會包含中間的分塊標頭，查驗方讀取前會去掉。
- 查詢輸入（驗證碼、序號等）所在的列不可作為欄位；結果頁常把輸入值帶回表單欄位或結果列表（移民署結果頁的列表與明細都有證號與序號），規則不可對到那裡。
- `prepare.type` 為 `captcha` 時，`page` 是先開的表單頁，`image` 是驗證碼圖片，`input` 是填驗證碼的輸入，`cookies` 是工作階段 Cookie 名稱。
  圖片由持有端直接向網站取得，Cookie 放在不揭露的請求標頭，查驗方都看不到。
- 表單頁帶有每次不同的隱藏欄位（CSRF token、驗證碼金鑰）時，用 `prepare.values` 列出名稱與規則（第一個群組是值，只能是英數與 `._~-`），
  開頁時讀出，可在 `image` 與請求的 `query`、`body` 以 `{名稱}` 使用，和輸入一樣不揭露。
- 表單以 multipart/form-data 送出時，`request.encoding` 設為 `multipart`；`body` 仍寫成 `名稱=值&...`，`files` 列出要送空檔的檔案欄位。
- 查驗頁的 `document` 是認出適用文件的規則，對照文件印出的標題（例如「入出國日期證明書」）；文件內容頁只在文字符合時提供這個查驗頁。沒有這個規則時，改以輸入的 `document` 是否找得到值判斷。不論有沒有文件，都能從「使用」或「從清單選擇」直接查詢。
- 輸入的 `document` 是在已保存文件文字中找這個值的規則（例如謄本上的檢查號）；從文件發起時自動帶入，其他文件的值列在輸入下方供選用。
- 版型只描述版面與揭露範圍，不會改變電路；電路仍以 App 內釘選的版本為準。
