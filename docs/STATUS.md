# 專案現況

最後更新：2026-12-31（P6 iOS 第一階段：core 與 App 可在 iOS 執行（iDroid 已跑起 .ipa）；只有 JVM 才有的元件改為共用程式與原生程式庫，原生優先、依序退回 Kotlin 與 JVM，電子公文的 XML 也在共用解析器上讀；iOS 取件入口改在 App 內開啟並自動填入 MyData，關於頁有第三方元件清單；電腦版加入藍牙中心端與相機掃描）。

性質：現行。這一頁是專案狀態的唯一來源：做到哪裡、還缺什麼、哪些等實機驗證。支援的格式與功能說明見 [features.md](features.md)，變更經過看 git 紀錄與各設計文件。

**維護規則：** 會改變狀態的提交或 PR（完成或新增功能、留下未完成項目、平台支援改變、決定改變）要在同一個 PR 更新本頁：直接改寫舊內容，不累加日期與經過，並把「最後更新」換成這次的日期與一句話；規則見 [AGENTS.md](../AGENTS.md#文件分支pr-與-ci)。

## 1. 一眼看完

- 版本線 `0.5`（[version.properties](../version.properties)，對應 P5）。main 每次更新由 CI 發佈 nightly；穩定版為 `v<版本>` 標籤，已發佈的版本見 [Releases](https://github.com/mctea01/my-Bonds-fork-android/releases)，流程見 [release.md](release.md#穩定版發佈)。
- P1 到 P5 與其後的延伸功能都已合併進 main；P6（iOS）第一階段已合併，以 iDroid 與側載測試，尚未上架。
- 平台：Android（API 29 以上）與 Windows、Linux 桌面版為正式發佈；macOS 只提供 jar；iOS（16.4 以上）由 CI 產生 ad-hoc 簽章的 .ipa，未上架。Google Play 已進入正式版，nightly 上傳到公開測試。
- 正式服務端在另一個 repo [diw-wallet-server](https://github.com/mctea01/diw-wallet-server)，狀態見該 repo 的 `docs/STATUS.md`。
- 多數功能以自動測試與測試伺服器驗收，實機驗證只做了一部分，見第 5 節。

## 2. 階段

| 階段 | 內容 | 狀態 | 設計與紀錄 |
|---|---|---|---|
| P0 | 骨架與風險實測 | 完成 | [validation-2026-10-10.md](research/validation-2026-10-10.md) |
| P1 | 標準核心：OpenID4VCI 1.0、OpenID4VP 1.0、SD-JWT VC、mdoc、DC API | 完成 | [p1-acceptance.md](acceptance/p1-acceptance.md) |
| P2 | OpenID4VC 全組合與相容 Profile（TWDIW、Bonds、Verified ID、草案 11／13、EUDI）、ISO 18013-5 近距離 | 完成 | [p2-acceptance.md](acceptance/p2-acceptance.md)、[p2-followup.md](acceptance/p2-followup.md) |
| P3 | 文件、簽章、時戳、衍生憑證、電子公文、取件入口 | 完成 | [p3-acceptance.md](acceptance/p3-acceptance.md)、[p1-p3-followup-2026-10-16.md](acceptance/p1-p3-followup-2026-10-16.md) |
| P4 | 零知識證明：zkPDF、zkTLS、年齡證明、mdoc ZK | 完成 | [p4-zkp.md](design/p4-zkp.md)、[p4-work-packages.md](design/p4-work-packages.md) |
| P5 | 驗證者透明與主動驗證（查驗方身分、代表關係、線上與近距離查驗） | 完成 | [p5-verifier.md](design/p5-verifier.md) |
| P6 | iOS | 第一階段：標準核心、文件與簽章、藍牙、相機、信任清單與零知識查驗可用，只在 iDroid 執行過；NFC 與 DC API 需要付費開發者帳號 | [p6-ios.md](design/p6-ios.md) |

## 3. 功能狀態

狀態用語：**可用**（已在 main、有自動測試）、**部分**（列出缺的部分）、**實驗**（可用但不是預設）、**停用列**（畫面上顯示為停用並寫明原因）。「限制」只列與預期不同之處，待實機驗證的項目集中在第 5 節。

### 3.1 數位憑證

| 功能 | 狀態 | 限制 |
|---|---|---|
| OpenID4VCI 1.0 與草案 11 至 13 領卡 | 可用 | 錢包沒有金鑰的演算法（例如草案階段的複合簽章）只列出、不能選 |
| 後量子簽章 ML-DSA-44、65、87 | 可用 | 以自己的測試伺服器與 RFC 9964 的範例驗證，未與其他實作互通。加密仍是 ECDH-ES（ML-KEM 的 JOSE 登錄還是草案）；零知識證明、Bonds、TWDIW 與 ISO 18013-7 附錄 C 受格式限制，仍是 P-256 |
| 格式：mdoc、SD-JWT VC、W3C VC（JWT、JSON-LD、Data Integrity、bbs-2023） | 可用 | bbs-2023 可選功能的發證是 DIW 擴充 |
| OpenID4VP 1.0 與舊版草案 | 可用 | 加密的 request object 只在 `request_uri_method=post` 時接受，因為其他方式沒有登錄金鑰的管道；未與外部查驗方互通 |
| Digital Credentials API 出示與收卡 | 可用 | 只有 W3C 格式的卡片（如 TWDIW）不會出現在系統選擇器 |
| ISO 18013-5 近距離出示與查驗（NFC、QR、BLE；PC/SC 只讀） | 可用 | |
| OpenID Federation 1.0（查驗方、發證端與自架服務端，含 Trust Mark、resolve 端點與錨點金鑰更換） | 可用 | 規格的 OpenID Connect 用戶端登錄（第 12 節）不適用 |
| 狀態清單（Token Status List、Bitstring、StatusList2021、RevocationList2020、IdentifierList） | 可用 | |
| 查驗：離線挑戰、感應、線上（服務端轉送與區網直連）、近距離 QR + 藍牙、年齡、網站、zkPassport | 可用 | 服務端轉送需要服務端開啟 `oid4vp`；X.509 身分只用於線上查驗；以 NFC 傳輸時持有端無法核對近距離聲明，標示「未核對」 |
| 查驗端 core（服務端 `/verify` 也用它） | 可用 | W3C JWT 憑證不讀狀態清單（有清單時標示未檢查） |
| X.509 完整解析、金鑰用途與擴充限制 | 可用 | 未以真實憑證樣本逐一核對；規則見 [x509-constraints.md](design/x509-constraints.md) |

### 3.2 相容 Profile

| Profile | 狀態 | 限制 |
|---|---|---|
| TWDIW（數位憑證皮夾） | 部分；需同意專門聲明 | 由於數發部的系統更新而未公開實作細節，由數發部提供的憑證及驗證目前不支持使用；雖然有嘗試模擬部分內容，但不被系統接受，若有相關需求仍僅能使用官方 App。舊版發證端可領卡；新版夥伴卡平台不接受本 App 的應用簽章（[twdiw-application-signature.md](acceptance/twdiw-application-signature.md)） |
| Bonds（離線出示、查驗、身分證卡、年齡證明） | 可用 | |
| Microsoft Entra Verified ID | 可用；需同意專門聲明 | |
| EUDI 參考實作、OpenID4VCI 草案 11／13 | 可用 | |
| MyData、行動自然人憑證、zkPassport | 可用；各需同意專門聲明 | 行動自然人憑證需要 SP 帳號，發布版本不內建，未以真實帳號驗收 |

### 3.3 文件與簽章

| 功能 | 狀態 | 限制 |
|---|---|---|
| 檢查：PAdES、CAdES、XAdES、ASiC、.si、OFD 與 SES、RFC 3161、OpenCerts、SM2、OpenPGP | 可用 | |
| C2PA 2.5 內容憑證與 CAWG 1.3 身分聲明的檢查、簽署，AI 生成與浮水印宣告 | 可用 | 不支援字型容器與 Enhanced RTMP；C2PA 2.5 新增的容器與直播串流尚未以 c2pa-rs 交叉檢查；浮水印只讀宣告、不偵測。c2pa-rs 目前只接受自己的欄位順序，互通時在簽署選項改用（[c2pa-cawg.md](design/c2pa-cawg.md)） |
| 簽署：自然人憑證卡、PIV、OpenPGP 卡、PKCS#11、PKCS#12、系統金鑰、錢包金鑰、CSC、行動自然人憑證 | 可用 | CSC 的 `authorization_details`（RFC 9396）未做 |
| 保證層級 B-B 到 B-LTA、PDF 認證簽章、可見簽章、延長保存 | 可用 | |
| OFD 預覽、發票欄位、數位簽章與電子印章 | 可用 | SM2 金鑰只用於 OFD；名稱寫錯的頁面與資源檔會還原並加註，其他結構檔寫錯則不處理 |
| 電子公文容器、線上簽核點、交換檔（.en、.esw）讀取 | 可用 | 可匯入從商工電子公文等交換系統下載的 .di、.sw、附件與 PDF（多選或 ZIP），並列出缺件。下載的公文沒有簽章，無法證明來源。不同公文有內容相同的附件、交換表單或文書訊息檔時各存一筆；一次匯入多個簽核案件時各自建立容器。簽核檔在簽核後重新排版過（只有換行與縮排不同）時，簽核點顯示為需留意而不是通過；文字、屬性或檔案有任何改變仍為不通過。.esw 不解密；.en、.esw 尚無真實樣本比對 |
| 公文交換收發 | 停用列 | 需要機關或公司的公文電子交換帳號與憑證；錢包只匯入已下載的檔案 |
| 衍生憑證（SD-JWT VC、vc+moica）、Bonds 身分證卡；可改用持有人自己的 X.509 或 OpenPGP 金鑰簽署 | 可用 | 2026-12-28 以前由電子公文（.di）衍生的憑證，「受文者」與「發文機關」可能是錯的，請核對並重新簽發。受文者在交換表單，或只寫「如正副本行文單位」這類指示時，不放入憑證 |
| 大陸出入境記錄的解析 | 可用 | 「国家移民管理局」版面依公開樣張以虛構資料測試，尚無真實 PDF |
| 電子護照、護照衍生憑證、彙整身分憑證、Photo ID mdoc | 可用 | 尚未以真實文件驗收彙整；規則見 [zkpassport.md](design/zkpassport.md#54-z4-文件與憑證整合) |
| 取件入口（MyData、MyDoc、移民署、稅務入口網等） | 可用 | Android 與 iOS 在 App 內開啟，桌面版以外部瀏覽器開啟；MyData 自動填入以真實頁面驗證過，未在手機實測；iOS 版未經 iDroid 或實機驗證 |

### 3.4 零知識證明

| 功能 | 狀態 | 限制 |
|---|---|---|
| 年齡證明（OpenAC） | 可用 | 預設 zkID 6.0.0；回應 Bonds 的請求需另外下載可選的 v1 檔案 |
| 網站查驗證明（zkTLS，TLSNotary） | 可用 | 查驗頁：學信網學籍報告（中、英文）、移民署入出國日期證明書。手機實測 11 至 12 秒、峰值約 0.45 至 0.48 GB |
| mdoc 零知識出示（Longfellow） | 可用 | 只支援 P-256 發行端，且發行端簽章的保護標頭只能有 alg（電路限制）；Windows 沒有 Longfellow 函式庫 |
| zkPDF | 可用；手機上很慢 | 版型：福州大學在學證明、國家移民管理局通行證關聯查詢結果與出入境記錄。手機實測約 670 至 730 秒、峰值約 2.4 至 2.5 GB，建議改在電腦版、自架主機或臨時證明器產生 |
| zkPassport 查驗與回應（手機、自架或臨時證明器產生；可離線、區網或藍牙交換） | 可用 | 人臉比對只在 Android 版回應，且只用本專案的電路或本專案金鑰的官方 Android 電路，請求方須接受本專案；金鑰證明的撤銷註冊表非空時暫不支援；改了電路介面的新版本需更新 App |
| 臨時證明器（`diw-server prover` 或電腦版配對） | 可用 | 同一次配對可用於 zkPassport、zkPDF 與 zkTLS |

版型與電路的 Release 見 [release-assets.md](release-assets.md)，效能見 [p4-benchmarks.md](research/p4-benchmarks.md)。

### 3.5 平台

| 平台 | 發佈 | 零知識後端 |
|---|---|---|
| Android arm64-v8a、x86_64 | APK、AAB、分割 APK 組 | 全部；Barretenberg 5（舊 zkPassport 電路）在 Play 版是隨選模組 |
| Android armeabi-v7a、x86 | 同一個 APK | 沒有證明後端，只有相片解碼 |
| Windows x86_64 | .msi、jar；實驗：原生執行檔 | 年齡證明、zkTLS、zkPDF、zkPassport；沒有 Longfellow |
| Linux x86_64 | AppImage、jar；實驗：原生執行檔 | 全部（glibc 2.38、libstdc++ 13、x86-64-v2 以上）；較舊的系統或 CPU 自動改用相容版：年齡證明、zkTLS、OPRF、BBS，沒有 zkPDF 與 zkPassport 的證明與驗算 |
| macOS arm64（14 以上） | 只有 jar | 全部 |
| Linux ARM64 | 沒有安裝檔 | 原生函式庫可交叉建置 |
| iOS arm64（16.4 以上） | CI 產生 ad-hoc 簽章的 .ipa（iDroid 與側載用），未上架 | 年齡證明、zkTLS、zkPDF、Longfellow、BBS、zkPassport 查驗；zkPassport 的證明只在 Android 與電腦版 |

Windows 與 Linux 的 CPU 支援 AVX2 時自動使用較快的 `-v3` 程式庫。密碼學、OpenPGP（rPGP）、XML 解析（libxml2）與 Brotli 解碼優先用原生程式庫，載入失敗或不支援時退回共用的 Kotlin 程式，JVM 平台再退回 Bouncy Castle 等 JVM 實作；電腦版的藍牙中心端（btleplug）與相機掃描（nokhwa）也由原生程式庫提供，macOS 需在 App 套件宣告用途。原生函式庫的建置見 [native/README.md](../native/README.md)。

### 3.6 介面

| 功能 | 狀態 | 限制 |
|---|---|---|
| 主題、顏色與對比；跟隨系統顏色 | 可用 | 讀不到系統顏色時選項停用並說明原因 |
| 介面語言：繁體中文、簡體中文、英文、日文、韓文，可加入其他語言 | 可用 | 日文與韓文為機器翻譯，待人工校對；法律文件簡體顯示繁體原文，日文與韓文顯示英文譯本 |
| 設定十組與返回實際前一頁 | 可用 | 規則見 [settings.md](design/settings.md) |
| 首次啟動同意、法律聲明與專門聲明 | 可用 | 見 [legal/README.md](legal/README.md) |
| 第三方元件清單（依平台由建置產生） | 可用 | Android 版未在實機檢視，iOS 版未在 iDroid 檢視；見 [third-party/README.md](../third-party/README.md) |
| 使用教程 | 可用 | 只有繁體中文 |

## 4. 未完成與待決定

| 項目 | 說明 | 等待 |
|---|---|---|
| P6 iOS | NFC（CoreNFC）與 DC API（Identity Document Provider 擴充）需要付費 Apple 開發者帳號；ad-hoc 簽章拿不到鑰匙圈與 Secure Enclave 時改用檔案金鑰；未支援的項目見 [p6-ios.md](design/p6-ios.md) 第 4 節 | 付費開發者帳號與實機 |
| 原生程式庫拆分 | 基礎功能與各證明後端拆成多個 UniFFI crate，Android 與電腦版可分庫按需下載，iOS 仍合成一個靜態庫 | 排程 |
| Windows 程式碼簽章 | `tools/windows-sign.ps1` 在本機簽署並傳回 Release；exe、dll 簽章成功，重建 MSI 的問題已修正 | 使用者重跑確認 MSI 能產生、安裝與零知識功能正常，見 [release.md](release.md#windows-程式碼簽章) |
| 手動的 `Stable release` workflow | 腳本與 workflow 在 main，但穩定版至今都以推標籤發佈，還沒執行過；換版本線需要 secret `RELEASE_TOKEN` | 下次發佈時試用 |
| TWDIW 新版夥伴卡與數發部驗證 | 應用簽章照官方 App 1.0.14 的格式實作，不被系統接受；官方 App 1.0.15 的點對點驗證尚未對照 | 數發部公開實作細節、合法的應用金鑰或官方契約 |
| zkPassport 加鹽唯一識別碼 | 本專案 OPRF 的服務端已實作，FaceMatch 授權未接。以 zkPassport 的 App 身分產生官方人臉比對證明不做 | 排程 |
| 完整版 Linux 程式庫改用 Zig 與靜態 libc++（`DIW_ZK_LINUX_LIBCXX=1`） | 可讓舊系統也使用 zkPDF 與 zkPassport；選用，預設未開 | 決定是否改為預設 |
| CSC `authorization_details` | RFC 9396 | 可測的服務 |
| CAWG 身分聲明的預設編碼 | 規格要求決定性編碼，c2pa-rs 以自己的欄位順序驗證；預設照規格 | c2pa-rs 修正或使用者決定 |
| France Identité 互通 | 協定已具備，缺合作夥伴登錄 | 使用者決定是否申請 |
| 台灣 G2C | 尚無公開標準，只留接口；政府規劃 117 年提供民眾端服務 | 外部 |
| AGP 10 前的模組調整 | 屆時 `core` 改用 `com.android.kotlin.multiplatform.library`，`app` 的 Android 進入點拆成獨立模組 | AGP 10 發佈前排程 |
| Code scanning 剩餘告警 | 規格必須使用的演算法、取件網頁必須的 JavaScript 與證明器的憑證釘選，屬設計需要或誤報 | 使用者以 won't fix／false positive 關閉 |

不規劃：Android HTTPS App Links、TWDIW 高安全皮夾、zkOFD、戶政司電子戶籍謄本的 zkTLS（查驗頁不回內容）。

## 5. 待實機驗證

雲端環境沒有實機，下列項目只有自動測試或桌面模擬。步驟與判定在 [device-test-checklist.md](research/device-test-checklist.md)。

| 範圍 | 項目 |
|---|---|
| 近距離 | 兩支手機的 NFC 交握（協商式、靜態）、NFC 資料傳輸、HCE 與多錢包並存、感應查驗（N1 至 N7） |
| DC API | 多重簽章請求、系統選擇器多張證件、收卡 |
| 發證與出示 | 公開發證端（EUDI）以錢包證明或公開用戶端領卡、以 ES384、ES512、EdDSA 裝置金鑰領卡與出示（TEE）、以 ML-DSA-65 與 ML-DSA-87 硬體金鑰領卡與出示（Android 17 以上，TEE 與 StrongBox）、mdoc transaction_data、付款交易、VICAL 與 RICAL、外部查驗方加密的 request object（`request_uri_method=post`） |
| TWDIW | 新版夥伴卡領卡、平台改版後的出示重測 |
| 簽章 | 自然人憑證卡與 CSC 的 B-LTA、延長保存、PDF 可見簽章（以 Acrobat 檢查）、PIV、OpenPGP 卡（YubiKey NFC 與 USB） |
| 文件 | 電子公文匯入（多選與 ZIP，含一次多個簽核案件）、簽核後重新排版的簽核檔和 .di 宣告的附件、Big5 舊檔在 Android 上的讀取、交換檔真實樣本、C2PA 相機與編修軟體樣本、錢包簽出的 C2PA 檔（含 GIF、TIFF、SVG、音訊、JPEG XL、BMFF、PDF、ZIP 等容器與 C2PA 2.5 新增的文字、只附加文字、MIDI、Ogg、Parquet、ONNX、SafeTensors、BlockFact、WARC、直播串流，與更新 manifest、壓縮 manifest、多部分資產雜湊、錢包發行的身分彙整）在 c2pa-rs、contentcredentials.org 與 Adobe Content Authenticity 的檢查結果、自然人憑證卡與 PIV 的 RSA-PSS 簽章（卡片原始 RSA）、分享到常用 App 的檔名 |
| 查驗方（P5） | 兩機線上查驗（服務端轉送與區網直連）、近距離 QR + 藍牙查驗與聲明、X.509 與 OpenPGP 卡證據、Bonds 藍牙加密與對原版 Bonds 的未加密傳輸 |
| 臨時證明器 | 手機掃描配對碼後，以電腦產生 zkPassport 與 zkPDF 證明、擔任 zkTLS 查驗主機 |
| 信任聯盟 | 加入服務端時一併信任聯盟、`/verify` 與發證端經聯盟取得信任、更換錨點金鑰的彈窗 |
| 介面 | 主題顏色跟隨系統、第三方元件清單、MyData 自動填入 |
| 零知識 | 兩機年齡證明（藍牙、區網、動態 QR）、zkTLS 手機查驗方（區網與中繼）、Longfellow 近距離、release APK 的原生函式庫載入 |
| 失敗、取消與返回 | 文件簽署、文件庫、憑證領取、Verified ID、TWDIW 取件與卡片、生物辨識、PIN 對話框，在操作途中按「取消」或返回 |
| Android 17 | 區域網路權限：年齡證明、zkTLS、zkPassport、線上查驗與 TWDIW 出示的區網直連，在允許、拒絕、關閉對話框與系統不再詢問時 |
| 電子護照 | 實體護照與台胞證的完整流程、zkPassport 官方網站查驗揭露日期的回應（修正後重測）、zkPassport 與官方 App 互通（含官方 App 是否忽略請求的 `diw` 與連結的 `diw_*` 參數）、兩支本錢包的 zkPassport 區網與藍牙交換及預先下載後的離線查驗、人臉比對的相機與轉頭檢查（平台完整性的 Play Integrity 權杖，Play 安裝與側載的判定差異；語音提示與放大的提示字、選用 FaceNet-512 的 Play 隨選安裝與比對）、實機金鑰證明憑證鏈的形狀與讀取、金鑰證明版在手機上的證明時間 |
| 桌面 | PC/SC 讀卡機、PKCS#11、Windows 與 Linux 安裝檔、原生版的中文輸入法與讀取 JVM 版留下的資料、藍牙中心端（Bonds 藍牙與 ISO 18013-5）、相機掃描 QR Code |
| iOS | iDroid 以外的實機（側載）、CoreBluetooth 的近距離出示與 Bonds 藍牙、相機掃描與機讀區、信任清單更新、零知識證明與查驗、區網直連、取件入口的 App 內下載與 MyData 自動填入、關於頁的第三方元件清單 |

已有實機紀錄：D1 裝置的金鑰證明與 NFC 讀取自然人憑證（[device-results-D1-2026-10-10.md](research/device-results-D1-2026-10-10.md)）。開發期間使用者回報過的實機結果（TWDIW 舊版發證端領卡、DC API 選擇器、Verified ID 出示的修正）記在各階段的驗收與後續文件，沒有整理成完整的實機紀錄，平台改版後要重測。

## 6. 外部條件

這些不是程式缺陷，沒有對應的資格就無法驗收：

- 內政部行動自然人憑證 SP 帳號（開發者沒有；發布版本不內建）。
- 合格信任服務提供者（QTSP）的正式 CSC 服務；目前只有 EUDI 測試服務。
- 機關的公文電子交換帳號與憑證。
- TWDIW 官方平台對第三方 App 的准入。
- Google Play 的審查與 Play Integrity。

## 7. 相依與工具版本

| 項目 | 版本 |
|---|---|
| Kotlin、AGP、Compose Multiplatform | 2.4.21（CodeQL 支援前不升 2.5）、9.5.3（`android.builtInKotlin=false`、`android.newDsl=false`）、1.13.0（Material3 1.13.0） |
| Gradle | 9.9.4 |
| Multipaz | 0.103.0（近距離 NFC 支援第二版的 NFC Concurrent Channel Engagement 與 2021 版交握，CCE 純 NFC 時可再次感應續傳；尚未實機驗證） |
| Ktor | 3.6.3（OkHttp 5.5） |
| Bouncy Castle | 1.87 |
| JDK | 21（Android 目標為 17） |
| Android | compileSdk 37.1（App 與功能模組，Compose 1.13 需要；core 37）、minSdk 29、targetSdk 37、NDK 28.2.13676358 |
| Rust | 1.101.0（`native/rust-toolchain.toml`） |
| Barretenberg、Noir | 6.0.0（另有 5.0.0 選用元件）、1.0.0-rc.3 |
| TLSNotary | 0.1.0-beta.1（查驗方與證明方必須同版） |
| rPGP、libxml2、btleplug、nokhwa | 0.23.1、2.15.4（原始碼在 `native/vendor/libxml2`）、0.13.7、0.10.11 |
| cryptography-kotlin、KotlinCrypto hash | 0.6.0、0.8.0 |
| Xcode、Gobley | 27.3（iOS 27.3 SDK，Multipaz 0.103 需要）、gobley-uniffi-bindgen 0.3.7 |

版本以 `gradle/libs.versions.toml`、根目錄 `build.gradle.kts` 與 `native/Cargo.lock` 為準；升級由 Renovate 開 PR。函式庫帶入的 Guava 由根目錄 `build.gradle.kts` 提高到版本目錄的 `guava` 下限（保留 -android／-jre；22 版以前沒有後綴的版本，例如 Android lint 工具經 jimfs 1.1 要求的 18.0，改用 -jre，由 Gradle 模組中繼資料在 Android 上選 Android 版），以避開 GHSA-xxph-c9ww-hj94。

刻意不升或等上游的相依（2026-11-26 檢查 Dependabot 與 Renovate 儀表板）：

| 相依 | 狀況 | 原因 |
|---|---|---|
| bincode 1.3（zktls） | Renovate 限制在 2 以下 | 3.0.0 是只會編譯失敗的空版本，專案已停止維護（RUSTSEC-2025-0141）；之後改用其他格式時再換 |
| LiteRT 1.4 | Renovate 限制在 2 以下 | Multipaz FaceNet 以 LiteRT 1.4 建置，2.x 可以編譯但臉部比對要實機確認 |
| Noir（acvm 等）、TLSNotary、Spartan2 的 git 版本 | digest 更新要在儀表板核准 | Noir 版本跟著 `native/circuits/VERSIONS` 與已編譯的電路；TLSNotary 仍是 beta 協定，版本間不互通；Spartan2 對應 OpenAC 年齡電路金鑰（v2 用 `0578977f`、Bonds 相容 v1 用 `d687dbb6`，兩個版本各自釘選） |
| crypto-bigint 0.5.5（RUSTSEC-2026-0387，部分運算時間不固定） | 等上游 | 由 elliptic-curve 0.13 帶入（TLSNotary 的 k256／p256 0.13、zkryptium 的 bls12_381_plus）；修正在 0.7.6，要等它們改用 elliptic-curve 0.14。本專案自己的 P-256 用 p256 0.14 |
| tracing-subscriber 0.2.25（CVE-2025-58160，記錄中的 ANSI 跳脫字元） | 未編譯進產物 | 只是 ark-relations 的選用相依留在 `Cargo.lock`，`cargo tree` 沒有任何建置路徑用到；Dependabot 告警可標為不受影響 |
