# Google Play 上架

上架 Google Play 的目的是讓開發者帳號維持活動，不會因為不活躍而在 2026 年 12 月被關閉；同時讓 Android 使用者可以從 Play 安裝與更新。GitHub 的 nightly 仍是主要的測試發佈管道。

本文件記錄：上架前檢查的結果、Play Console 一次性設定、自動提交 workflow、商店資訊文字，以及 Play Console「應用程式內容」各表單建議的答案。答案依撰寫時（2026-11-05，P4 整合分支）的程式碼判斷；功能改變（特別是新增網路傳輸、分析或廣告 SDK、權限）時要同步更新本文件與 Play Console。

隱私權政策、用戶協議與 TWDIW、Microsoft Verified ID 等專門聲明由法律聲明的工作負責；本文件只列出 Play 對它們的要求。i18n 規劃見 [design/i18n.md](design/i18n.md)。

## 1. 帳號為什麼會被關閉、要做什麼

依 Play Console 說明（[answer 11605267](https://support.google.com/googleplay/android-developer/answer/11605267)），建立超過一年的帳號在下列情況會被視為不活躍：

- 沒有應用程式：從未提交應用程式送審。
- 有應用程式：所有應用程式累計安裝少於 1,000 次、未驗證聯絡電話與電子郵件，而且 180 天內沒有使用 Play Console。

Google 建議兩件事都要做：

1. Play Console 的「帳戶詳細資料 > 聯絡資訊」完成電子郵件與電話驗證並儲存。
2. 建立應用程式並上傳新的 App Bundle（送審）。

說明頁沒有寫明內部測試是否算「送審」。為了確定算數，建議第一次就把版本送到**封閉測試**（closed testing，API 名稱 `alpha`）並送審，不必上正式版。

2023 年 11 月 13 日以後建立的個人帳號，要上**正式版**之前需要先有 12 位測試人員連續加入封閉測試 14 天（[answer 14151465](https://support.google.com/googleplay/android-developer/answer/14151465)）。這個帳號已經存在很久，應不受影響，但以 Play Console 首頁顯示的為準；這只影響正式版，不影響保住帳號。

## 2. 上架前檢查結果

以 CI 第 464 次執行（P4 整合分支 `dd41cd3`）的 `DIW-MY-WALLET-0.4.21-pr12-debug.aab` 與 APK 檢查：

| 項目 | Play 的要求 | 結果 |
|---|---|---|
| 目標 API | 2026-08-31 起新應用程式與更新需 API 36 | `targetSdk = 37`（2026-11-26 起），`minSdk = 29` |
| 64 位元 | 有原生程式庫時需提供 64 位元版本 | arm64-v8a 與 x86_64 齊全 |
| 16 KB 分頁 | 目標 Android 15 以上需支援 16 KB 分頁 | 64 位元的 `.so` 全部以 16 KB 對齊（`libdiw_zk`、Multipaz 的 `libzkp`、JNA、CameraX、AndroidX） |
| 格式 | 新應用程式需 AAB | CI 已建置 `:app:bundleRelease`（R8 縮減與最佳化），nightly 附 `DIW-MY-WALLET-<版本>.aab` |
| 隨選模組 | 可執行程式碼只能經由 Play 下載（裝置與網路濫用政策） | 2026-11-11 起 AAB 含隨選動態功能模組 `bb5`（只有 `libdiw_bb5.so`，驗證 zkPassport 0.22.0 以前的證明），由 Play Feature Delivery 安裝，不從其他來源下載程式碼；2026-11-26 起另有 `facenet`（只有人臉比對的選用模型檔，沒有程式碼），同樣由 Play 安裝；不傳送任何資料，資料安全答案不變 |
| 大小 | 單一裝置下載壓縮後不超過 200 MB | debug AAB 61 MB（含兩個 ABI 的零知識程式庫），依 ABI 分割後遠低於上限 |
| 套件名稱 | 上傳後不能更改 | `diw.wallet.app`；Play 商店上目前沒有同名的公開應用程式 |
| 權限 | 受限權限需另外申報 | 沒有受限權限（見下表） |

合併後的 manifest 權限：

| 權限 | 用途 | Play 申報 |
|---|---|---|
| `INTERNET`、`ACCESS_NETWORK_STATE` | 領卡、出示、時戳、撤銷資訊、使用者要求時下載 C2PA 外部資料 | 不需要 |
| `CAMERA` | 掃描 QR Code；以 Tesseract 在本機辨識護照機讀區並填入讀取晶片所需欄位，不保存影像；回應要求人臉比對的 zkPassport 請求時，把持有者的臉與護照晶片照片在本機比對（Multipaz FaceNet 與 LiteRT），影像、特徵與分數不保存也不傳送 | 不需要（只在裝置上處理） |
| `NFC` | 自然人憑證卡、mdoc 感應出示與查驗（HCE） | 不需要 |
| `BLUETOOTH_SCAN`（`neverForLocation`）、`BLUETOOTH_CONNECT`、`BLUETOOTH_ADVERTISE`；舊版的 `BLUETOOTH`、`BLUETOOTH_ADMIN`、`ACCESS_FINE_LOCATION`（只到 API 30） | ISO 18013-5 與 Bonds 近距離傳輸 | 不需要；不取得位置 |
| `ACCESS_LOCAL_NETWORK`（Android 17 起，「附近的裝置」權限群組） | 兩支手機在同一個 Wi-Fi 或熱點上交換：年齡證明、zkTLS、zkPassport、線上查驗的區網直連；開始區網交換時才要求 | 不需要 |
| `USE_BIOMETRIC`、`USE_FINGERPRINT` | 解鎖金鑰 | 不需要 |
| `VIBRATE`、`DUMP`（AndroidX ProfileInstaller） | 震動回饋、啟動最佳化 | 不需要 |

沒有 `REQUEST_INSTALL_PACKAGES`、`QUERY_ALL_PACKAGES`、`MANAGE_EXTERNAL_STORAGE`、`READ_MEDIA_*`、背景位置、前景服務或廣告 ID，也沒有分析、當機回報或廣告 SDK。

需要留意的地方：

- **32 位元裝置**：armeabi-v7a 與 x86 只有 AndroidX、CameraX、JNA 與 LiteRT（人臉比對）的程式庫，沒有零知識程式庫。Play 會照樣提供給 32 位元裝置；零知識功能在這些裝置上無法使用，要確認 App 能正常降級（P4 的 D3：低運算不阻擋）。若不想支援，可在 `android.defaultConfig` 加 `ndk { abiFilters += setOf("arm64-v8a", "x86_64") }`。
- **執行時下載的資產**：zkPDF 電路與 OpenAC 的資料檔從 GitHub Release 下載並核對雜湊；zkPassport 人臉比對的金鑰證明電路（Noir 編譯後的電路描述，每台裝置只用到一個，50 KB 到 12 MB）也從 GitHub Release 下載，使用前由電路算出驗證金鑰並核對內建的雜湊。Play 禁止從 Play 以外下載可執行程式碼（dex、jar、.so）；電路與 CRS 是資料，不是可執行程式碼，應不違反，但商店說明與審查備註要寫清楚是「核對雜湊的密碼學參數」。不可改成下載 `.so`。
- **C2PA 外部資料**（2026-12-03 起）：使用者在某個檔案的內容憑證區按「下載並比對外部資料」後，該檔案之後每次檢查都會向 manifest 指定的主機下載雲端資料宣告、外部參照、連結資源、其他 hashed_ext_uri 與直播的 `manifestUri`，比對大小、媒體類型與雜湊後只用於判定，不保存也不執行。下載只走 https（`C2paSecureFetch`：不接受私有與保留位址、不帶憑證或 cookie、最多 5 次轉址、大小與 30 秒期限、每個檔案最多 32 次），送出的只有 GET 請求與裝置 IP，不含文件內容；下載的是資料（JUMBF、圖片等），不是可執行程式碼。預設關閉，可隨時在同一處停止。
- **加密傳輸**：Bonds 相容的 BLE 與區網連線依 Bonds 協定沒有工作階段加密（真實性靠簽章出示與查驗方挑戰，見 `BondsTransport.kt`），OCSP、CRL 與 RFC 3161 時戳依 PKI 慣例使用 HTTP。因此資料安全表單的「傳輸時加密」要回答「否」（第 6.6 節）。

## 3. Play Console 一次性設定

依序：

1. **聯絡資訊驗證**（第 1 節）。
2. **建立應用程式**：名稱 `DIW MY WALLET`、預設語言「中文（台灣）– zh-TW」、類型「應用程式」、免費。
3. **Play 應用程式簽署**：建立第一個版本時選擇。這個決定日後只能用金鑰輪替改變，見第 3.1 節。
4. **第一個 App Bundle 手動上傳**：API 只能上傳到已經有套件名稱的應用程式，所以第一次要在 Play Console 上傳。從 nightly 下載 `DIW-MY-WALLET-<版本>.aab`（不是 `-debug.aab`），到「測試 > 封閉測試」建立測試群組（可以只有自己的帳號）、建立版本、上傳，「版本資訊」貼上 `python3 -I tools/release-notes.py --channel stable --version <版本> --tag v<版本> --play-out whatsnew` 產生的各語言檔（第 5.4 節）。
5. **應用程式內容**與**商店資訊**：照第 5、6 節填寫；商店資訊的文字可以由 workflow 上傳（第 4 節）。全部完成後「發布總覽」才能送審。
6. 送審通過後，之後的版本可以用自動提交 workflow（第 4 節）。

### 3.1 簽署金鑰的選擇

Play 一律以「應用程式簽署金鑰」重新簽署給使用者的 APK；CI 用來簽 AAB 的金鑰只是「上傳金鑰」。

| 選項 | 結果 |
|---|---|
| A. 匯出現有的 release 金鑰作為應用程式簽署金鑰（Play Console 的「使用其他應用程式的金鑰」或「匯出並上傳 Java KeyStore 的金鑰」，用 Google 提供的 PEPK 工具加密上傳），上傳金鑰也用同一把 | GitHub nightly 的 APK 與 Play 安裝的 App 簽章相同，可以互相覆蓋更新；CI 不必改。缺點是這把金鑰同時存在 GitHub secrets 與 Google，外洩時只能靠金鑰輪替（Android 13 以上才完全有效） |
| B. 由 Google 產生應用程式簽署金鑰，現有 release 金鑰當上傳金鑰 | 最安全，上傳金鑰外洩可以重設。但 Play 版與 GitHub 版簽章不同，使用者切換來源要先解除安裝（錢包資料會一起刪除）；依 APK 簽章的設定（例如 TWDIW 應用身分、Digital Asset Links）要登記兩個指紋 |

已決定採用 A（2026-11-05）：這個專案以 GitHub 發佈為主，使用者會在兩個來源之間切換，而錢包資料不能因為換來源而遺失。CI 不用新增 secret。建立第一個版本時，在「Play 應用程式簽署」選擇上傳自己的金鑰，依畫面下載 PEPK 工具，以 `diw-release.jks` 與別名 `diw` 產生加密後的金鑰檔上傳；上傳金鑰也使用同一把。PEPK 先問 keystore 密碼、再問金鑰密碼：`diw-release.jks` 是 PKCS12，兩次都輸入 keystore 密碼（`ANDROID_KEYSTORE_PASSWORD`）。金鑰密碼打錯時 PEPK 只會回 `Given final block not properly padded`。PEPK 要用 OpenJDK 執行（例如 Android Studio 內附的 `jbr\bin\java.exe` 或 Temurin）：它在執行時加入未簽章的 Bouncy Castle 提供 `RSA/NONE/OAEPWithSHA1AndMGF1Padding`，Oracle JDK 不接受未簽章的 JCE 提供者，會回 `Cannot find any provider supporting`。

### 3.2 Play Integrity（zkPassport 人臉比對的平台完整性）

zkPassport 的官方 Android 人臉比對電路要驗證 Google 對 Play Integrity 權杖的簽章，所以要使用「自行管理回應加密金鑰」的傳統要求（classic request）。一次性設定：

1. Play Console「受 Play 保護 > Play Integrity API」：連結一個 Google Cloud 專案（記下專案編號），並在該專案啟用 Play Integrity API。
2. 同一頁「回應加密」的「傳統要求」選「管理及下載我的回應加密金鑰」，上傳自己的公開金鑰後下載加密的金鑰檔，解出**解密金鑰**（AES，base64）與**驗證金鑰**（EC P-256 公開金鑰，base64）。
3. 三個值只放服務端的 secret：`DIW_PLAY_INTEGRITY_CLOUD_PROJECT`、`DIW_PLAY_INTEGRITY_DECRYPTION_KEY`、`DIW_PLAY_INTEGRITY_VERIFICATION_KEY`，並在 `DIW_FEATURES` 加上 `play-integrity`（服務端 repo 的 `docs/configuration.md`；相容版原生程式庫也能用）。不貼到對話、不進 repo、不寫進 APK。
4. 服務端 `/info` 會公布 `playIntegrity.appId` 與金鑰雜湊；本錢包的查驗端只接受這把金鑰下的證明。

限制：傳統要求每個 App 執行個體每分鐘 5 次、每天 1 萬次（標準方案）；只有從 Google Play 安裝、裝置達到裝置完整性的版本會得到正式等級。

## 4. 自動提交 workflow

檔案：`.github/workflows/google-play.yml`（代理無法推送 workflow，修改時由使用者手動貼上）；`github-actions-ci.yml` 的 release 建置把 R8 mapping 一起發佈到 nightly（`DIW-MY-WALLET-<版本>-mapping.txt`）。

做法：從 GitHub Release（預設 `nightly`，也可以填穩定版標籤如 `v0.5.25`）下載 release AAB 與 mapping，以 `tools/release-notes.py --play-out --ref <Release 的 commit>` 產生各語言的版本資訊（第 5.4 節），再由 `tools/play-store.py publish` 經 Google Play Developer API 在同一個 edit 內上傳並提交。不重新建置，所以上傳的檔案與 GitHub Release 完全相同。`tools/play-store.py` 只用 Python 標準函式庫與 `openssl` 命令簽署服務帳戶的權杖，不依賴第三方 Action。

觸發方式：

- **手動**（Actions > Google Play > Run workflow）：選擇 track（`internal`、`alpha` 封閉測試、`beta` 開放測試、`production`）、狀態（`draft`、`completed`、`inProgress` 加分階段比例）與來源 release。兩個勾選項：
  - `bundle`（預設勾選）：上傳 AAB 並把版本資訊寫進該 track 的版本。
  - `listing`（預設不勾）：把 `distribution/play/listing` 各語言的標題、簡短說明與完整說明寫進 Play 的商店資訊（Play 沒有的語言會新增）。只勾 `listing` 可以只更新商店資訊。
- **自動**（可選）：設定 repository variable `PLAY_AUTO_TRACK`（例如 `internal`）後，每次 push 到 main 的 CI 成功，就把該次 nightly 上傳到這個 track；`PLAY_AUTO_STATUS` 預設 `draft`，可改 `completed`。如果 nightly 已被更新的 push 取代，該次不上傳。自動上傳不寫商店資訊。沒有設定 `PLAY_AUTO_TRACK` 時不會自動上傳。

**同一個版本重跑**：Play 已經有相同 SHA-256 的 App Bundle 時，AAB 與 mapping 都不再上傳（Play 不接受重複的 versionCode）。所選 track 已經有這個 versionCode 的版本時（例如 nightly 已自動上傳到 beta 並送審），就地更新該版本：只重寫名稱與版本資訊，保留它的狀態、分階段比例與 track 上的其他版本，已是 `completed` 的版本不會被改回 `draft` 或分階段，所以手動執行時 `status` 保持預設也不會出錯；track 上還沒有這個版本時才照所選的 `status` 建立（例如從 beta 推到 production）。因此可以對同一個 Release 再跑一次，例如勾選 `listing` 補上商店資訊，同時補上新增語言的版本資訊。同一個 versionCode 但內容不同的 AAB 仍會被 Play 拒絕。

上傳在 `google-play` environment 執行，可以在 repo 的 Settings > Environments 設定「Required reviewers」，讓每次上傳都要手動核准。

### 4.1 Service account

1. Google Cloud Console 建立（或選擇）專案，啟用「Google Play Android Developer API」。
2. 「IAM 與管理 > 服務帳戶」建立服務帳戶，不指派任何 Cloud 角色；在「金鑰」新增 JSON 金鑰並下載。
3. Play Console「使用者和權限」邀請服務帳戶的電子郵件，應用程式權限給「DIW MY WALLET」：「發布到測試群組」，要從 workflow 上正式版時再加「發布到正式版、排除裝置及使用 Play 應用程式簽署」，要由 workflow 寫商店資訊時再加「管理商店資訊」。
4. GitHub repo 的 Settings > Secrets and variables > Actions（或 `google-play` environment 的 secrets）新增 `PLAY_SERVICE_ACCOUNT_JSON`，內容是整個 JSON 檔。

| 設定 | 種類 | 內容 |
|---|---|---|
| `PLAY_SERVICE_ACCOUNT_JSON` | secret | 服務帳戶 JSON 金鑰全文 |
| `PLAY_AUTO_TRACK` | variable，可選 | 自動上傳的 track；不設定就只能手動 |
| `PLAY_AUTO_STATUS` | variable，可選 | 自動上傳的狀態，`draft`（預設）或 `completed` |

### 4.2 限制

- 從未發布過的應用程式只接受 `draft`：第一次通過審查之前，workflow 只能建立草稿，再到 Play Console 按「送審」。
- 上正式版之前，必須先有版本經過測試 track。
- 同一個 versionCode 只能上傳一次。versionCode 由 `version.properties` 與 commit 數算出（[release.md](release.md#版本號)），只要從 main 依序建置就一定變大。重跑同一個 Release 時 AAB 不再上傳，只更新版本資訊（第 4 節）。
- 零知識原生程式庫沒有附除錯符號，Play Console 會顯示「未上傳原生偵錯符號」的警告，不影響上架。

## 5. 商店資訊

### 5.1 基本資料

| 欄位 | 內容 |
|---|---|
| 應用程式名稱、簡短說明、完整說明 | 各語言的檔案，見第 5.2 節 |
| 預設語言 | 中文（台灣）– zh-TW；另有 en-US、zh-CN |
| 類別 | 工具（Tools） |
| 標記 | 選與「工具」「生產力」相關、描述憑證與文件的標記；不要選「政府」相關 |
| 聯絡電子郵件 | 開發者帳號的公開聯絡信箱（必填，會公開顯示） |
| 網站 | `https://github.com/mctea01/my-Bonds-fork-android` |
| 隱私權政策 | https://github.com/mctea01/my-Bonds-fork-android/blob/main/docs/legal/privacy-policy.md（第 6.1 節） |

名稱不要使用「數位憑證皮夾」：這是數位發展部官方 App 的名稱，Play 會以冒用政策（Impersonation）審查。

### 5.2 各語言的文字

商店文字與介面翻譯一樣放在 repo 管理，每個語言一個資料夾 `distribution/play/listing/<Play 語言代碼>/`，格式與 fastlane supply 相同（Weblate 的「App store metadata files」格式可直接讀取，見 [translation.md](guides/translation.md) 第 5 節）：

| 檔案 | 內容 | 上限 |
|---|---|---|
| `title.txt` | 應用程式名稱 | 30 字 |
| `short_description.txt` | 簡短說明 | 80 字 |
| `full_description.txt` | 完整說明 | 4,000 字 |
| `release_notes_header.txt` | 版本資訊的第一行，`{version}` 換成版本號 | 與下面兩行和變更清單合計 500 字 |
| `release_notes_more.txt` | 清單放不下時的一行，`{count}` 換成未列出的項數 | |
| `release_notes_footer.txt` | 最後一行，`{url}` 換成 GitHub Release 頁 | |

- `zh-TW` 是原文，`en-US` 與它同時維護；`ja-JP` 與 `ko-KR` 由 AI 從繁體中文翻譯（與介面的日文、韓文相同，未經母語者校閱）；`zh-CN` 由 `python3 tools/i18n/i18n.py play-hans` 以 OpenCC 從繁體中文轉換（只補缺的檔案；改了繁體中文後用 `play-hans full_description.txt` 等檔名重新轉換），之後可以直接修改。
- 新增語言：建立該語言的資料夾與上面的檔案（Play 的語言代碼，例如 `ja-JP`、`ko-KR`），沒有版本資訊三個檔案時該語言不產生版本資訊。介面的每個語言（`values*/strings.xml`）都要有對應的資料夾，`LocalizationTest.playListingFitsPlayLimits` 會檢查；新增後重新產生截圖（第 5.5 節），再手動執行 workflow 勾選 `listing` 寫入 Play。
- `python3 -I tools/play-store.py check` 檢查字數與佔位符；`LocalizationTest.playListingFitsPlayLimits` 在 CI 做同樣的檢查，也檢查介面的每個語言都有商店資訊，並確認 `zh-CN` 沒有常見的繁體專用字。
- 寫入 Play：workflow 手動執行勾選 `listing`（第 4 節），或在 Play Console 貼上。
- 功能說明要與當時的版本相符：尚未提供的功能不要寫成已提供；Play 會以「誤導性聲明」處理不實描述。改變功能、新增語言或平台時一併更新這些檔案。完整說明保留「重要說明」一段（第 7 節）。

### 5.3 測試人員與意見回饋

封閉測試的測試人員以 Google 群組管理（Play Console「測試 > 封閉測試 > 測試人員」）：`test-soyokaze@googlegroups.com` 與 `my-diw-walllet@googlegroups.com`；意見回饋網址填 `https://github.com/mctea01/my-Bonds-fork-android/issues`。測試人員以 `https://play.google.com/apps/testing/diw.wallet.app` 加入，步驟寫在 [README](../README.md#google-play-測試)；正式上架後刪除 README 中以註解標出的那一段，只保留商店頁連結。

### 5.4 版本資訊

版本資訊與 GitHub Release 內文的變更清單相同，由 `tools/release-notes.py --play-out <資料夾>` 產生 `whatsnew-<語言>`：第一行是 `release_notes_header.txt`，接著是上一個穩定版以來的變更（commit 標題，去掉 PR 編號，相依套件更新不列），依序放到 500 字為止，放不下的以 `release_notes_more.txt` 註明項數，最後是 GitHub Release 頁的連結。commit 標題以撰寫時的語言列出（多數為繁體中文），`zh-CN` 經 OpenCC 轉換。workflow 每次上傳時以 `--ref` 指定該 Release 的 commit 產生，所以與 Release 頁一致；工具與商店資訊用執行 workflow 的分支上的版本，因此比工具更早的 Release（例如 `v0.5.25`）也能上傳。

Play 不接受商店資訊沒有的語言的版本資訊，`tools/play-store.py` 會略過這些語言並列出；先以 `listing` 建立該語言即可。

### 5.5 圖像

素材在各語言資料夾的 `images/`（fastlane supply 的排法），workflow 勾選 `listing` 時一併上傳（手機截圖整組取代），也可以手動上傳到 Play Console：

| 素材 | 規格 | 檔案 |
|---|---|---|
| 應用程式圖示 | 512 × 512 PNG，32 位元含 alpha，1 MB 內 | `zh-TW/images/icon.png`：由啟動圖示的向量（`res/drawable/ic_launcher_*.xml`）以 108 × 108 全畫布輸出，與 Android Studio 的 Play 商店圖示相同，圓角由 Play 套用 |
| 主題圖片 | 1,024 × 500 JPG 或 24 位元 PNG，不含 alpha | `zh-TW/images/featureGraphic.png`：品牌靛藍底、圖示與「數位憑證、簽章文件與零知識證明，整合在一個開源錢包」；其他語言沒有自己的主題圖片時沿用預設語言的 |
| 手機螢幕截圖 | 2 到 8 張，每邊 320 到 3,840 像素，長邊不超過短邊的 2 倍 | `<語言>/images/phoneScreenshots/01` 到 `07`，1,080 × 1,920（9:16），以該語言的介面繪製：證件、出示同意、文件、簽署、年齡證明、查驗、信任錨點 |

截圖由 `WalletModelE2eTest.playScreenshots` 以虛構的測試資料離屏繪製，每個有 `title.txt` 的語言資料夾各產生一組（語言依資料夾名稱選擇介面翻譯）；介面改變或新增語言後重新產生：

```bash
DIW_PLAY_SCREENSHOTS=$PWD/distribution/play/listing ./gradlew :app:desktopTest --tests '*playScreenshots'
```

截圖是電腦版測試環境的畫面，所以有紅色的測試橫幅與「TEST 測試」浮水印，簽署畫面會顯示「此平台不支援 NFC 讀取」；這些都是實際行為，沒有加工。測試資料（姓名、文件內容）是中文，其他語言的截圖也一樣。不要出現 TWDIW 卡面上的政府標誌、真實姓名或證號，避免冒用與個資問題。

## 6. 應用程式內容（App content）

### 6.1 隱私權政策

必填，需要公開、不需登入、不能是 PDF 的網址，內容要與資料安全表單一致，並寫明開發者名稱與聯絡方式。政策名稱為「DIW MY WALLET 隱私權政策」，原文在 repo 的 `docs/legal/privacy-policy.md`（法律聲明的工作），填寫時用 GitHub 上該檔案的公開網址 https://github.com/mctea01/my-Bonds-fork-android/blob/main/docs/legal/privacy-policy.md，之後改用 GitHub Pages 時再更新。它已涵蓋第 6.6 節列出的資料類型、各傳輸對象（發證端、查驗方、簽章與時戳服務、使用者自行設定的正式服務端）、持有者 DID 的可關聯性，以及 Bonds 相容連線不加密這件事；第 6.6 節修改時要一併核對政策內容。

### 6.2 廣告

否。

### 6.3 應用程式存取權

選「所有功能都不需要特殊存取權即可使用」：App 沒有帳號與登入。審查備註可以補充：

```
No account is needed. To try receiving a credential, open Use > Add credential and choose the Multipaz test issuer (test environment). Zero-knowledge circuit parameters are data files downloaded from the project's GitHub releases and verified by SHA-256; no executable code is downloaded.
```

### 6.4 內容分級（IARC 問卷）

- 類別：「所有其他應用程式類型」（工具、參考資料等）。
- 暴力、性、髒話、管制物品、賭博、恐怖內容：全部「否」。
- 使用者互動或交換內容（聊天、使用者產生內容）：否。App 之間的出示是結構化的憑證資料，不是使用者之間的通訊。
- 分享使用者的個人資訊給第三方：是（使用者同意後出示證件）。
- 分享使用者目前的實際位置：否。
- 購買數位商品：否。

預期分級為「普遍級」或「3 歲以上」，並標示「會分享資訊」之類的互動元素。

### 6.5 目標對象與內容

- 目標年齡層：只選「18 歲以上」。App 處理身分證件與簽章，不以兒童為對象，選 18 歲以上也避免適用「家庭」政策。
- 是否會吸引兒童：否。

### 6.6 資料安全

Play 的「收集」是指資料由 App 傳出裝置，不論對象是開發者還是第三方（[answer 10787469](https://support.google.com/googleplay/android-developer/answer/10787469)）。出示憑證與文件時，證件欄位會傳給查驗方，所以要申報收集。使用者主動出示、且出示前有同意畫面，屬於「使用者發起的動作」，不算「分享」。

1. **App 是否收集或分享任何必要資料類型**：是。
2. **所有使用者資料在傳輸時都經過加密**：否。Bonds 相容的 BLE 與區網連線沒有工作階段加密，OCSP、CRL 與時戳使用 HTTP（第 2 節）。
3. **提供使用者要求刪除資料的方式**：否。開發者不保存任何使用者資料（沒有帳號，正式服務端由使用者自行架設，中繼只轉送端對端加密的資料），App 內可以刪除全部本機資料；已出示給查驗方的資料由查驗方保存，要向查驗方要求刪除。隱私權政策要寫明這一點。

資料類型（每一項的回答都是：收集＝是、分享＝否、暫時處理＝否、必要或選用＝使用者可選擇、用途＝應用程式功能）：

| 類別 | 資料類型 | 原因 |
|---|---|---|
| 個人資訊 | 姓名 | 證件欄位，出示時傳給查驗方 |
| 個人資訊 | 電子郵件地址 | 部分證件（例如 Microsoft Verified ID）含電子郵件 |
| 個人資訊 | 使用者 ID | 身分證號、證件號碼 |
| 個人資訊 | 地址 | 戶籍地址等證件欄位 |
| 個人資訊 | 其他資訊 | 出生日期、國籍、性別等證件欄位 |
| 相片和影片 | 相片 | mdoc 等證件的照片欄位 |
| 財務資訊 | 其他財務資訊 | MyData 所得衍生憑證（mydata-income）出示所得年度、扣繳單位數與「所得在門檻內」；所得文件也可能作為 zkPDF 證據或衍生憑證附件送出 |
| 檔案和文件 | 檔案和文件 | 文件衍生憑證與 zkPDF 證據可能附上文件的簽署版本；OpenCerts 證書選擇「以發證機構樣式顯示」時，整份證書送到證書指定的發證機構顯示程式（`OpenCertRenderer`） |
| 個人資訊 | 姓名、使用者 ID、其他資訊（zkPassport） | 回應 zkPassport 請求時，請求方收到同意畫面列出的揭露欄位與條件結果；使用者選擇自己的證明器（自架服務端或內網的臨時證明器）時，護照的 SOD 與 DG1（姓名、護照號碼、出生日期、國籍、效期等機讀區資料，不含照片）送到該證明器，送出前有強提示確認 |
| 裝置或其他 ID | 裝置或其他 ID | 領卡時送出持有者公鑰、DID 與 Android 金鑰證明；TWDIW 與 Verified ID 卡片共用持有者金鑰，持有者 DID 是跨查驗方固定的識別碼。zkPassport 人臉比對的金鑰證明版證明讓請求方知道 App 的套件名稱、簽署憑證雜湊與裝置系統是否通過驗證（三種等級），不含裝置序號或金鑰證明憑證鏈；使用者選擇自己的證明器時，該次新產生金鑰的證明憑證鏈會送到該證明器。請求方接受「平台完整性」時，App 向 Google Play Integrity API 要求綁定該次聲明的權杖（Google 收到 App 與裝置的完整性資訊，見 Play Integrity 的資料處理說明），權杖送到使用者設定的服務端解密與驗證簽章；證明讓請求方知道套件名稱與 Play 是否認得這個 App 與裝置，不含裝置識別碼 |

不申報的類別與原因：

- 位置：不取得位置；`BLUETOOTH_SCAN` 宣告 `neverForLocation`，`ACCESS_FINE_LOCATION` 只用於 Android 11 以下的藍牙掃描。
- 健康：目前只出示「當天是否有勞保」，不是健康資料；以後加入健保或就醫文件的衍生憑證時要改成申報。
- 財務資訊的其他類型（付款資訊、信用評分等）、訊息、通訊錄、日曆、App 活動、網頁瀏覽記錄、App 資訊與效能：沒有傳出裝置。
- 背景的狀態與信任查詢：只送出清單請求與 IP，不含上表的資料類型。
- zkPassport 的傳送服務、電路與憑證包下載、以太坊節點：只送出加密的請求與證明、下載清單與查詢，不含上表以外的資料類型；護照資料只在上表兩種情況送出。
- Play Integrity：只在回應要求「平台完整性」人臉比對的 zkPassport 請求時呼叫，請求內容是 App 算出的 nonce（聲明雜湊與簽章的 SHA-256），不含證件或人臉資料；Play Integrity 的條款禁止以它追蹤使用者或裝置，本專案也不保存權杖。
- 相機畫面、生物辨識、自然人憑證卡讀出的資料：只在裝置上處理；zkPassport 人臉比對的相機影像與臉部特徵只在記憶體，不保存、不傳出裝置，請求方只收到「比對通過」的證明，所以不申報相片或生物特徵的收集；開啟「朗讀人臉比對的指示」時交給手機文字轉語音引擎的只有 App 固定的提示文字，不含個人資料；簽章傳給使用者選擇的服務時，傳的是簽章值與文件雜湊，不是檔案。
- 時戳、OCSP、CRL：傳的是文件雜湊與憑證序號，不屬於上表的使用者資料類型。
- C2PA 外部資料（使用者對單一檔案開啟後）：向 manifest 指定的 https 主機送出 GET 請求下載宣告資料，只含網址與 IP，不含文件內容或上表的資料類型；下載的資料只用於比對雜湊，不保存。
- OpenCerts 線上查驗：以 DNS over HTTPS 查發證機構網域、向公開區塊鏈節點查文件庫的 Merkle root，不含證書欄位。
- 取件入口（MyData（數位發展部）、移民署等網站）：在 App 內 WebView 瀏覽政府網站，屬於 Play 豁免的「在網頁檢視中瀏覽開放網路」；下載的檔案只存在裝置上。

以後若加入當機回報、分析、正式服務端的預設網址，或把其他文件傳到伺服器產生證明（例如 zkPDF 證明器），要更新這一節。

### 6.7 其他聲明

| 聲明 | 回答 |
|---|---|
| 政府應用程式（是否由政府開發或代表政府發布） | 否 |
| 金融功能 | App 不提供任何金融功能 |
| 健康應用程式 | 否 |
| 新聞應用程式 | 否 |
| 廣告 ID | 不使用 |
| 前景服務、精確鬧鐘、全螢幕通知等權限聲明 | 不適用（沒有這些權限） |

## 7. 政策風險

- **冒用與政府關聯**：名稱、圖示、截圖與說明都不能讓人以為是政府或 Microsoft 的官方 App。完整說明保留「重要說明」一段（第 5.2 節）；圖示不要使用政府標誌。
- **TWDIW 私有協定**：App 對 TWDIW 的支援依官方 App 的實際行為實作，不是官方授權的整合。審查若詢問，回覆它是使用者自己的憑證、由使用者主動領取與出示。專門聲明與確認頁由法律聲明的工作提供。
- **個人與敏感資料**：同意畫面就是 Play 要求的「明確揭露與同意」，出示前必須顯示，不能預設同意。
- **動態載入**：只能下載資料，不可以下載或載入程式碼（第 2 節）。

## 8. 相依的工作

| 項目 | 負責 | 狀態 |
|---|---|---|
| 隱私權政策公開網址、用戶協議 | 法律聲明（`docs/legal/`，PR #80） | 完成（已合併進 main） |
| 首次啟動頁與 TWDIW、Microsoft Verified ID 專門聲明 | 法律聲明（PR #80） | 完成（已合併進 main） |
| 介面多語系 | i18n（[design/i18n.md](design/i18n.md)，PR #89、#173） | 完成；商店資訊有 zh-TW、en-US、zh-CN（第 5.2 節）；截圖只有繁體中文介面 |
| 圖示 PNG、主題圖片、截圖 | 上架 | 完成（`distribution/play/listing/`，截圖有 zh-TW、en-US、zh-CN） |
| `google-play.yml` 與 CI mapping 發佈 | 使用者手動放入 `.github/workflows/` | 完成（已在 main） |
