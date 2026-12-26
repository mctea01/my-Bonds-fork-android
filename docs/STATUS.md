# 專案現況

最後更新：2026-12-25（證明的執行緒數依可用 CPU 決定，Linux 與 Windows 另附 AVX2 版原生程式庫）。變更細節看 git 紀錄與各列備註。

這一頁是專案狀態的唯一來源：各階段、各功能目前做到哪裡、還缺什麼、哪些等實機驗證。其他文件不再各自寫「目前狀態」，需要時連到這裡。

同日 PR #234（iOS 與以純 Kotlin 取代 JVM 元件）：以純 Kotlin 取代 JVM 元件第一步：CMS 簽章、RFC 3161 時戳、OCSP／CRL 驗證與 PDF、.p7s／.p7m、時戳檔檢查改為 commonMain 的共用程式（`core/.../pki`、`PkiCore`、`CmsCore`、`SignedFileInspection`），Android、電腦版與 iOS 走同一份；TIFF、JBIG2 與 PNG 輸出也搬到共用程式；JSON-LD 1.1 處理器也改為共用的純 Kotlin（通過 W3C 測試集，取代 Titanium），iOS 可檢查 RDFC 的 Data Integrity，壓縮出的相對 IRI 必須能解析回原 IRI，否則保持絕對（jsonld.js 與 Titanium 在主機前綴相同、首段含冒號、base 有 query 時會改變 IRI），屬性範圍 context 不論遠端或行內、值是物件或字串都可覆寫受保護詞彙，前向參照的詞彙沿用所在 context 的 base URL，自訂 @index 映射只以字串當鍵，語言映射支援 @value 別名，清單、圖形包裝與 @id／@type／語言映射的關鍵字別名取自詞彙自身的 context，@vocab 後綴要能展開回原 IRI 才使用（冒號、關鍵字），@type 以套用屬性範圍 context 後的環境壓縮，@id 映射的鍵以外層 context 壓縮，自訂 @index 屬性以外層 context 的詞彙展開（同一 context 稍後才定義的詞彙也可），型別為 @id 的自訂索引值以外層 context 重新壓縮成鍵、無法往返時改放 @none，前綴後的剩餘部分以 // 開頭時不壓縮成 compact IRI，@json 詞彙的 JSON 陣列整個保留、物件的鍵不改寫，@json 詞彙配 @list 容器時只有一個值的清單直接寫成該值、其他清單改用完整 IRI，同一 @json 詞彙有多個 JSON 值時全部改用完整 IRI 的值物件，@json 詞彙不論容器都直接寫出 JSON 值，映射項目的鍵依套用型別範圍 context 後的環境判斷（jsonld.js 會攤平並把單項陣列縮成純量）；Brotli 解碼改為共用程式（C2PA 的 brob 與 `br` 內容編碼，取代 org.brotli:dec）；XML 解析、正規化、XMLDSig／XAdES 與公文簽核點改為共用程式（自寫 XML 解析器，取代 JDK DOM、Android 的 Xerces 與 iOS 的 NSXMLParser），iOS 可檢查 XML 簽章並簽 XAdES B-B／B-T 與簽核點；簽署端（CMS 與 CAdES 屬性、PAdES、ASiC-E、XAdES 的 B-B 到 B-LTA、OCSP／CRL 收集、錢包自發憑證）改為共用程式，iOS 也能簽這些格式並檢查 ASiC 容器，EU DSS 交叉驗證全部通過；同日修正 iOS 的影像辨識與 PDF 預覽旋轉，iOS 的 http 時戳、OCSP、CRL 與 AIA 下載改走 socket 避開 ATS，連結系統 SQLite，ZIP 檔名比照 JVM 選字（Big5、GB 18030、Shift_JIS、EUC-KR），選檔先限讀 64 MB 再判斷超限、保持螢幕開啟改在主執行緒；OpenPGP 改為所有平台共用（隔日改以 rPGP 為引擎，見下），iOS 可查驗 OpenPGP 檔並加解密，與 Bouncy Castle、GnuPG 交叉驗證；iOS 的原生程式庫改以 Gobley 產生 Kotlin/Native 綁定（`zk-native-ios` 模組與 `native/ios-staticlib.sh`，先接上 bbs-2023 的 BBS，macOS CI 已建置並連結，未經 iDroid 執行）；2026-12-19 起密碼學元件改用有人維護的專案（使用者決定，順序為原生 Rust crate、維護中的 Kotlin 套件、JVM）：雜湊、AES／3DES、RSA、ECDSA、SM2、Ed25519 與 secp256k1 還原改走 `CryptoChain`（RustCrypto、cryptography-kotlin 0.6.0 與 KotlinCrypto、Bouncy Castle），自寫的 SHA-3／SM3／Keccak 與 secp256k1 已刪除，CMS 也能驗 Ed25519，JVM 上 RSA 驗章不再用純 Kotlin 大數運算；OpenPGP 改用 rPGP 0.23.1（原生），JVM 與 Android 沒有原生程式庫或 rPGP 不支援時退回 bcpg，自寫的 OpenPGP、AES、曲線運算、BZip2 與 AES Key Wrap 已刪除（iOS 無法驗證 brainpoolP512r1 ECDSA、短雜湊的舊 ECDSA 簽章與加密給 ElGamal 等少數情況）；cargo audit 檢查後更新 rPGP、serde_json 與 serde，剩兩筆不影響錢包的上游弱點記於 `native/.cargo/audit.toml`，之後的弱點由 Renovate 的 GitHub 與 OSV 弱點警示開更新 PR（不另加 CI 檢查）；XML 解析依使用者決定改用原生 libxml2 2.15.4（vendor 原始碼靜態編入，不載入外部 DTD 與實體，W3C XML 測試集與 JDK 一致，自寫解析器留作退路，兩者的元素與 DTD 內容模型巢狀都限 256 層；xmlutil 不處理 DTD 屬性預設值所以不用），App 啟動時就載入原生程式庫讓原生引擎優先，CMS／OCSP 的 ASN.1 讀取因維護中的套件只收 DER 而保留；Brotli 解碼改用原生的 brotli-decompressor（沒有原生程式庫時用 google/brotli 的 Kotlin 解碼器）；XML 依序替換，見 `docs/design/p6-ios.md` 第 6 節第 8 項；電子護照證明在沒有原生程式庫時改回報 native_unavailable 而非連結錯誤；2026-12-25 簽章能力補齊 iOS：C2PA／CAWG 簽章檢查（ML-DSA 驗章加入密碼學鏈）、OFD 簽章與電子印章檢查、GM/T 0010 SignedData、OFD 簽署與印章製作、PKCS#12 讀寫（PBES2 含 SM4、PBMAC1 與 3DES／RC2／RC4 舊式加密）與軟體金鑰簽署（原生層簽 ECDSA、SM2 與 ML-DSA 的 COSE 簽章，RSA 由平台提供者簽）改為共用程式，JVM 的 PKCS#12 先用共用程式、不收的檔案才退回 KeyStore，與 JDK、Bouncy Castle、OpenSSL 交叉驗證；同日 iOS 以 CoreBluetooth 實作 Bonds 藍牙連線兩端並接上 Multipaz 的 ISO 18013-5 藍牙傳輸，電腦版以原生程式庫的 btleplug 0.13.7（Linux BlueZ，libdbus 靜態編入；Windows WinRT；macOS CoreBluetooth）當藍牙中心端，用於 Bonds 藍牙查驗與 ISO 18013-5（Multipaz 的中心端管理器跑在 `DesktopBleCentralHal` 上），以模擬周邊的測試驗證，未經實機；同日 AATL 與 EUTL 的下載與驗證改為共用程式（AATL 的 PDF 簽章改用共用的 CMS 驗章，以真實清單驗證），iOS 也會更新信任清單，iOS 接上相機掃描 QR Code（Multipaz 相機）與機讀區（Vision 文字辨識），掃描畫面與 Android 共用；C2PA 外部資料下載改由原生程式庫執行（ureq 與 rustls，系統信任庫，C2PA 14.10.5.3 的防護與 JVM 版相同，以同一組測試驗證），iOS 與電腦版優先使用，電腦版與 Android 保留 JVM 版；零知識的年齡證明（OpenAC）與 zkPDF 改為共用程式並經共用原生介面呼叫（JVM 與 iOS 同一份），iOS 接上零知識環境，實機的 iOS 原生程式庫加入 OpenAC、TLSNotary 與 zkPDF（Barretenberg 6），資產庫的雜湊與解壓改由原生程式庫處理，zkTLS 自查網頁改用原生程式庫的 TLS 用戶端（iOS 可用，電腦版優先），zkTLS 的證明與查驗（持有端、查驗端與中繼站連線）改為共用程式，iOS 可經中繼站或查驗伺服器證明與查驗，iOS 也能在區域網路上直連（Bonds 區網連線與 zkTLS 改用共用的 ktor-network socket 伺服器，網路卡由 getifaddrs 取得，分類規則與 JVM 共用），zkPassport 的橋接加密（原生程式庫新增 AES-GCM、曲線點乘與 secp256k1 公鑰、zlib／gzip）、登錄表、CSCA 比對與查驗端改為共用程式，iOS 可查驗 zkPassport 請求，iOS 最低版本升為 16.4（Barretenberg 需要），建置改用 Xcode 27.3（Multipaz 0.103 需要 iOS 27.3 SDK）；電腦版以原生程式庫的 nokhwa 0.10.11（Linux V4L2、Windows Media Foundation、macOS AVFoundation，MJPEG 以 zune-jpeg 解碼）開相機掃 QR Code，與手機共用掃描畫面（Windows 的 Media Foundation 延遲載入，沒有它的 Windows N 版只是不開相機；macOS 需 App 套件宣告相機用途，`java -jar` 執行時預設不開；機讀區辨識仍只在手機，未經實機）（未經 iDroid 或實機驗證；zkPassport 的持有端證明仍只在 JVM）。前一日：iOS 版（P6）第一階段，見 `docs/design/p6-ios.md`；彙整身分憑證，任何文件都可當基礎與來源、每欄標示來源。

**維護規則：** 會改變狀態的提交或 PR（完成或新增功能、留下未完成項目、平台支援改變、決定改變）要在同一個 PR 內更新本頁與「最後更新」的日期；規則見 [AGENTS.md](../AGENTS.md#文件分支pr-與-ci)。本頁只寫結論，細節放在連結的文件。

## 1. 一眼看完

- 版本線 `0.5`（[version.properties](../version.properties)，對應 P5），main 每次更新由 CI 發佈 nightly；穩定版由手動的 `Stable release` workflow 發佈為 `v<版本>` 標籤，見 [release.md](release.md#穩定版發佈)；已發佈 `v0.5.13`、`v0.5.25`。
- P1 到 P4 與其後的延伸功能都已合併進 main；P5（驗證者透明與主動驗證）已完成並合併（PR #152）；P6（iOS）第一階段進行中。
- 平台：Android（API 29 以上）與 Windows、Linux 桌面版為正式發佈；macOS 只提供 jar；iOS（16 以上）為開發中，CI 產生 ad-hoc 簽章的 .ipa（iDroid 與側載用），尚未上架。
- 正式服務端在另一個 repo [diw-wallet-server](https://github.com/mctea01/diw-wallet-server)，狀態見該 repo 的 `docs/STATUS.md`。
- 多數功能以自動測試與測試伺服器驗收，實機驗證只做了一部分，見第 5 節。

## 2. 階段

| 階段 | 內容 | 狀態 | 紀錄 |
|---|---|---|---|
| P0 | 骨架與風險實測 | 完成（2026-10-10） | [validation-2026-10-10.md](research/validation-2026-10-10.md) |
| P1 | 標準核心：OpenID4VCI 1.0、OpenID4VP 1.0、SD-JWT VC、mdoc、DC API | 完成（PR #1） | [p1-acceptance.md](acceptance/p1-acceptance.md) |
| P2 | OpenID4VC 全組合與相容 Profile（TWDIW、Bonds、Verified ID、草案 11／13、EUDI）、ISO 18013-5 近距離 | 完成（PR #5、#7） | [p2-acceptance.md](acceptance/p2-acceptance.md)、[p2-followup.md](acceptance/p2-followup.md) |
| P3 | 文件、簽章、時戳、衍生憑證、電子公文、取件入口 | 完成（PR #8、#9、#11） | [p3-acceptance.md](acceptance/p3-acceptance.md)、[p1-p3-followup-2026-10-16.md](acceptance/p1-p3-followup-2026-10-16.md) |
| P4 | 零知識證明：zkPDF、zkTLS、年齡證明、mdoc ZK | 完成（PR #12，2026-11-06） | [p4-zkp.md](design/p4-zkp.md)、[p4-work-packages.md](design/p4-work-packages.md) |
| P5 | 驗證者透明與主動驗證（查驗方身分、代表關係、線上與近距離查驗） | 完成（PR #152）；實機驗收見第 5 節 | [p5-verifier.md](design/p5-verifier.md) |
| P6 | iOS | 第一階段進行中：core 與 App 的 Kotlin 程式可編譯為 iOS，標準核心（OpenID4VCI、OpenID4VP、SD-JWT VC、mdoc、W3C JWT VC、狀態清單、信任評定）與文件保存可用；PDF、CMS（.p7s／.p7m）與時戳檔的簽章檢查、XML 簽章（XMLDSig、XAdES、公文簽核點）及 JSON-LD（RDFC 的 Data Integrity）、Brotli 解碼、OpenPGP（查驗、公開金鑰、加密與以卡解密）以共用的純 Kotlin 程式支援，PAdES、CAdES、ASiC-E、XAdES 由 B-B 到 B-LTA 與公文簽核點可簽、可收集 OCSP／CRL，ASiC 容器可檢查（與 Android、電腦版同一份）；bbs-2023 的 BBS 改由 iOS 靜態程式庫（Gobley 綁定）提供，macOS CI 已建置並連結，未經 iDroid 執行；2026-12-25 起 OFD 與 C2PA／CAWG 的簽章檢查、GM/T 0010 SignedData、OFD 簽署與電子印章、PKCS#12 金鑰簽署與新建 SM2 金鑰檔也改用共用程式（同日加入 ML-DSA 金鑰與 SM4 加密，只剩 Ed25519 金鑰不收，JVM 同樣不能簽）；藍牙（Bonds 藍牙連線兩端、ISO 18013-5 以 QR Code 啟動的 BLE）以 CoreBluetooth 實作，AATL／EUTL 信任清單下載、相機掃描 QR Code 與機讀區也已接上，都未經實機驗證；零知識證明、NFC、區網尚未支援；iOS workflow 已在 macOS 建置（第一次因缺系統 SQLite 連結失敗，已補），未經 iDroid 或實機驗證 | [p6-ios.md](design/p6-ios.md) |

P4 之後合併的工作：

| 工作 | 狀態 | 設計與紀錄 |
|---|---|---|
| 全專案 Review 後續（OpenID Federation、PIV、CSC 補全、C2PA、可見簽章、付款交易、交換檔、直接分享） | 完成，剩餘項目見第 4 節 | [review-followups.md](design/review-followups.md) |
| OpenPGP 與 OpenPGP 卡 | 完成 | [openpgp.md](design/openpgp.md) |
| 自簽發憑證改用持有人自己的 X.509 或 OpenPGP 金鑰簽署（衍生憑證、彙整身分憑證、網頁紀錄、Photo ID） | 進行中（PR 審查中）；自動測試通過，實機（自然人憑證卡、YubiKey OpenPGP）尚未驗證；服務端更新 core submodule 後即可查驗 | [self-issued-keys.md](design/self-issued-keys.md) |
| TWDIW 新版應用簽章（1.0.14 格式） | 實作完成；數發部系統更新後未公開實作細節，模擬的內容不被系統接受，數發部提供的憑證及驗證目前不支持 | [twdiw-application-signature.md](acceptance/twdiw-application-signature.md) |
| 法律聲明、首次啟動同意、專門聲明（PR #80）；首次啟動改為一頁勾選（2026-11-27，Play 測試回饋「要同意的內容太多」） | 完成；用戶協議與隱私權政策為唯一的必要勾選項，各專門聲明為預設不勾選的可選項，文件名稱點開看全文，各項附重點摘要與營運者官方說明連結；行動自然人憑證只在有可用 SP（內建、手動或服務端）時才詢問；未勾選的服務之後可在設定開啟 | [legal/README.md](legal/README.md) |
| i18n：英文與繁體中文（PR #89）；簡體中文與新增語言的方法（PR #173）；日文與韓文（2026-12-19） | 完成；簡體中文由繁體中文轉換（OpenCC），法律文件顯示繁體原文；日文與韓文為機器翻譯，待人工校對，法律文件顯示英文譯本 | [i18n.md](design/i18n.md)、[translation.md](guides/translation.md) |
| Google Play 上架準備（PR #84）；商店資訊翻譯與版本資訊（2026-11-27） | 封閉測試中（Google 群組 `test-soyokaze`、`my-diw-walllet`，回饋走 GitHub Issues），預計直接發布正式版；商店文字、版本資訊範本與截圖依語言放在 `distribution/play/listing`（zh-TW、en-US、zh-CN，簡體由 `i18n.py play-hans` 轉換，`LocalizationTest` 檢查字數）；版本資訊與 GitHub Release 的變更清單相同（每語言 500 字內）；`google-play.yml` 改用 `tools/play-store.py`（可勾選寫入商店資訊，同版本重跑只更新版本資訊；寫商店資訊時服務帳戶需有「管理商店資訊」權限）；實際上架進度以 Play Console 為準 | [google-play.md](google-play.md) |
| 電子護照讀取與 zkPassport（Z1 到 Z4、PR #121、#127） | 完成 | [zkpassport.md](design/zkpassport.md) |
| zkPassport 人臉比對（PR #134） | Android 版完成：相機比對、本專案電路（金鑰證明版、自我聲明版）、查驗與等級；金鑰證明版的 78 個電路已於 2026-11-15 發佈到 `zkpassport-facematch-v1` release（金鑰雜湊與 `circuits.json` 相同）；2026-11-21 實機回報提示是英文、比對一直失敗：提示改為 App 的語言，失敗改報原因與最高相似度，JPEG 2000 照片改由錢包解碼；重測最高相似度 0.46；2026-11-26 門檻以 LFW 校準為誤接受十萬分之一（`tools/facematch-eval`）：MobileFaceNet 0.47（同一人 90% 通過），每次比對取 5 幀正臉特徵平均（`AveragedFaceSession`）；FaceNet-512 做成選用隨選模組 `features/facenet`（門檻 0.74，同一人 65% 通過），在 zkPassport 設定切換與安裝；2026-11-27 實機回報 0.47 能通過、戴眼鏡時失敗：新增「朗讀人臉比對的指示」開關（手機文字轉語音），比對畫面的提示字放大；語音與 Play 隨選安裝待實機驗證；2026-11-28 加入最高等級「平台完整性」：zkPassport 官方 Android 電路以本 App 身分與本專案的 Play Integrity 金鑰證明（服務端 `play-integrity` 功能解開權杖，金鑰只放 secret，`/info` 只公布雜湊），取不到權杖時退回金鑰證明版；2026-12-04 金鑰雜湊不再需要 zkPDF，服務端的相容版原生程式庫也能用；2026-12-10 支援 0.23.0 官方電路的金鑰證明撤銷（撤銷註冊表為空時以空樹證明，非空時暫不支援並報 `facematch:attestation_revocation`）；2026-12-24 解開權杖的服務改為獨立的「Play Integrity 服務」設定（預設留空即用正式服務端，可填 App 擁有者開放的公開服務端）；尚未以實機權杖測試 | [zkpassport.md](design/zkpassport.md) 第 5.5、5.6 節 |
| 原生依賴跨平台：Windows zkPDF（無 GPL 執行階段）、Linux ARM64、Android 32 位元（PR #121） | 完成 | [native-dependencies](research/native-dependencies/README.md) |
| OFD 預覽、發票欄位、簽署與 SES 電子印章（PR #122） | 完成 | [AGENTS.md](../AGENTS.md) 規則 3 與 P3 要點 |
| OFD 寫錯元素或屬性名稱的檔案還原（`OfdRepair`） | 完成；以一份真實檔案在本機核對過，與同一份文件的 PDF 版一致 | [AGENTS.md](../AGENTS.md) 的 `document/ofd` |
| 電腦版版面與鍵盤操作（PR #146） | 可用：寬視窗改側邊導覽列、內容限寬置中、按鈕列自動換行、捲軸、視窗大小記憶；Esc／Alt+左鍵／滑鼠側鍵返回、Ctrl+1 至 5 切分頁、Ctrl+, 設定、PIN 欄 Enter | [guides/desktop-usage.md](guides/desktop-usage.md) |
| 桌面版原生執行檔修正（PR #146） | 2026-11-15 修正 Windows 版無法輸入、右鍵即錯誤退出（AWT 原生回呼的 JNI 設定缺漏），CI 改以 Robot 實際打字、右鍵與貼上檢查；2026-11-19 Windows 原生版改用 Java2D 的 GDI 管線（JDK 25 的 Direct3D 管線經記憶體區段 VarHandle 寫入，原生映像缺註冊）；CI 上原生 Windows 版收不到 Robot 的鍵盤與滑鼠事件（桌面沒把視窗放在游標下），但經 AWT 事件佇列送入的點擊與按鍵能進入 PIN 欄位，這種情況以結束碼 4 警告並照常上傳 Artifact；2026-11-20 使用者在實體 Windows 確認原生版可輸入、右鍵與中文輸入法正常；2026-11-20 使用者回報原生版讀卡機顯示 TerminalFactory 無法初始化：native-image 把 javax.smartcardio 的 j2pcsc 當成自己會連結的 JDK 函式庫，System.loadLibrary 不會開啟任何檔案，第一次呼叫即 UnsatisfiedLinkError；改為隨執行檔附上 j2pcsc，由 PcscReaders 以完整路徑載入，並補 PC/SC 提供者的反射與 JNI 註冊，CI 比對 JVM 與原生版的 PC/SC 自我檢查結果須相同；同日修正原生版 Ctrl+V 貼上時 AssertionError（剪貼簿排序資料格式時以反射取 java.rmi.MarshalledObject 建構子），自我檢查加入剪貼簿來回測試；2026-11-20 使用者回報 SQLITE_BUSY（資料庫被鎖住）：同一資料夾同時開了兩個 App（含 JVM 版與原生版並開），改為以資料夾內的 app.lock 只允許一個執行 | [release.md](release.md)、[AGENTS.md](../AGENTS.md) 的零知識證明要點 |
| bbs-2023（含三種可選功能，PR #123） | 完成 | [bbs-2023.md](design/bbs-2023.md) |
| 信任鏈完整顯示到根憑證、T3 根憑證審閱後加入自訂信任 | 完成：文件簽章、時戳、mdoc 發行端與讀卡機、電子護照 CSCA、憑證的簽發者與狀態清單、查驗方都經同一個憑證畫面補齊到根憑證；CSCA 的鏈結憑證（新金鑰由舊金鑰簽署、名稱相同）不當成根，繼續走到自簽的 CSCA（2026-11-20 修正，台灣護照原本顯示「找不到根憑證」）；其他項目未經實機驗證 | [AGENTS.md](../AGENTS.md) 規則 3 |
| X.509 完整解析與金鑰、擴充限制 | 完成：憑證畫面顯示每個欄位與擴充（含未知擴充與 critical 旗標）；所有 X.509 判定都檢查終端憑證依用途的 keyUsage 與 extKeyUsage（TSA、OCSP 回應者、C2PA、mdoc 文件簽署者、文件簽章）、basicConstraints、pathLen、keyCertSign、nameConstraints（含錨點）、憑證政策樹、未知 critical 擴充與演算法強度；違規為 T4（`CERTIFICATE_CONSTRAINT`），SHA-1 與短 RSA 金鑰最高 T3（`WEAK_ALGORITHM`）；只有自動測試，未以真實憑證樣本逐一核對 | [x509-constraints.md](design/x509-constraints.md) |
| 證明速度：依 CPU 數決定執行緒、AVX2 版原生程式庫（PR #258） | 完成：電腦版與伺服器的 zkPDF、zkPassport 證明用可用 CPU 數（最多 8）的執行緒，手機維持 2；Linux 與 Windows 另附 `-v3` 版，CPU 支援時自動使用。4 vCPU 主機上，4 個執行緒讓整份 zkPDF 證明少約 33% 時間，AVX2 版再少約 7%；CI 的 Linux 與 Windows 自我檢查都載入 `-v3` 版，證明與驗證測試通過；AMD、一般桌上型電腦與 zkPassport 電路尚未量測，Windows 未經實機測試 | [x86-avx2-benchmark.md](research/native-dependencies/x86-avx2-benchmark.md) |
| Linux 原生程式庫相容版與載入順序 | 完成：`linux-*-compat`（不含 Barretenberg，以 Zig 對 glibc 2.28 連結，基準指令集，不需 C++ 執行環境）；`ZkNative` 依 CPU 旗標與能否開啟選擇。完整版改用 Zig 與靜態 libc++（`DIW_ZK_LINUX_LIBCXX=1`）為選用，預設未開；該建置的 zkPDF 與 FaceMatch P-256 驗證金鑰已比對一致，Debian 10 可開啟；aarch64 相容版以 Zig 連結時去掉 rustc 的 `--fix-cortex-a53-843419`（Zig 不接受，cargo-zigbuild 0.20.1 沒濾掉） | [native/README.md](../native/README.md) |
| 版本與發佈（版本線 0.5、穩定版發佈、Release 頁下載指引） | 腳本與文件在 main：`tools/stable-release.sh` 決定版本並推標籤，`tools/release-notes.py` 產生 Release 內文（下載指引放最上方一次，下面是上一個穩定版以來的變更）；`stable-release.yml` 與改過的 CI workflow 已由使用者貼上；`minor`、`major` 需要 secret `RELEASE_TOKEN` | [release.md](release.md) |
| 桌面版 GraalVM 原生執行檔（PR #125） | 實驗：Linux、Windows 由 CI 建置並通過自我檢查，附在 nightly 與穩定版的「實驗版」；macOS 不支援。JVM 版仍是正式發行。2026-11-27 Windows 執行檔加入版本資源（檔案描述、產品名稱、版本、著作權與 Apache License 2.0）與 App 圖示，CI 以 Windows 讀回檢查；發佈資料夾附 `LICENSE`、`NOTICE`，`self-check.txt`、`smoke-stderr.txt` 改放 `native-check-<os>` Artifact。2026-12-11 起 UniFFI 綁定（JNA 回呼介面、結構、程式庫代理）的反射設定由 `:test-servers:uniffiNativeMetadata` 自綁定產生，放在 core 的 `META-INF/native-image/diw-wallet/core/reachability-metadata.json`，不再依賴測試有沒有走到；`UniffiNativeMetadataTest` 在 CI 檢查它與綁定一致 | [release.md](release.md)、[AGENTS.md](../AGENTS.md) 的零知識證明要點 |
| 關於頁的第三方元件清單 | 完成：「設定 > 關於 > 第三方元件與授權」依平台列出這個版本實際包含的元件（Android 與桌面版各自的 Maven 相依、每個打包的原生程式庫所連結的 Rust crate、C/C++ 程式庫、執行階段、模型、電路、內建資料、使用時下載的資產、安裝檔附帶的執行環境），可搜尋與分組，每項附授權全文與元件自帶的授權或聲明檔；清單由建置產生（`app/third-party.gradle.kts`、`native/third_party.py`），授權不在 `third-party/components.json` 的相依會讓建置失敗；`NOTICE` 與 `LICENSE` 改在 App 內顯示建置當下的版本。桌面版以測試與截圖確認，Android 版只經 CI 建置，未在實機檢視 | [third-party/README.md](../third-party/README.md) |
| 一般使用者的使用教程 | 完成：[user-guide.md](guides/user-guide.md) 涵蓋安裝、首次啟動、收卡、出示、文件、簽署、衍生憑證、查驗、電子護照與 zkPassport、設定、電腦版與常見問題，附測試資料繪製的畫面；App 在設定清單第一列、關於頁與首次啟動完成頁以瀏覽器開啟它。教程只有繁體中文 | [user-guide.md](guides/user-guide.md) |

## 3. 功能狀態

狀態用語：**可用**（已在 main、有自動測試）、**部分**（列出缺的部分）、**停用列**（畫面上顯示為停用並寫明原因）、**未做**。

### 3.1 數位憑證

| 功能 | 狀態 | 備註 |
|---|---|---|
| OpenID4VCI 1.0 與草案 11 至 13 領卡 | 可用 | 用戶端驗證依授權伺服器選擇（錢包證明、private_key_jwt、公開用戶端） |
| 格式：mdoc、SD-JWT VC、W3C VC（JWT、JSON-LD、Data Integrity、bbs-2023） | 可用 | bbs-2023 可選功能的發證是 DIW 擴充 |
| OpenID4VP 1.0（DCQL、transaction data）與舊版草案 | 可用 | 加密的 request object：`request_uri_method=post` 時以 `wallet_metadata.jwks` 登錄每次新產生的金鑰（不重用、不能追蹤），支援未簽章與先簽後加密（Nested JWT）；GET、以值傳遞與 DC API 沒有登錄金鑰的管道，加密的請求會被拒絕；只有測試驗證端的自動測試，未與外部查驗方互通 |
| Digital Credentials API 出示與收卡 | 可用 | 只有 W3C 格式的卡片（如 TWDIW）不會出現在系統選擇器 |
| ISO 18013-5 近距離出示與查驗（NFC、QR、BLE；PC/SC 只讀） | 可用 | 兩機 NFC 互通待實機驗證；電腦版的藍牙（2026-12-25，原生 btleplug）只當 GATT 中心端：查驗時讀取對方在 QR Code 提供的周邊伺服器模式，出示時連到查驗端的周邊，也能當 Bonds 藍牙查驗端；未經實機驗證，macOS 需要以 `-Ddiw.bluetooth.macos=true` 開啟（App 套件要宣告藍牙用途） |
| OpenID Federation 1.0（查驗方與發證端） | 可用 | |
| 狀態清單（Token Status List、Bitstring、StatusList2021、RevocationList2020、IdentifierList） | 可用 | |
| 查驗分頁：離線挑戰、感應查驗、年齡、網站查驗、zkPassport | 可用 | |
| 查驗端 core（`PresentationVerifier`）：mdoc、SD-JWT VC、W3C VC（JWT 與 Data Integrity、bbs-2023）、衍生憑證；數位憑證 API 請求（`DcApiRequests`：OpenID4VP 簽章與未簽章、ISO 18013-7 附錄 C）與回應 | 可用 | 服務端網頁查驗端（`verifier`）用它查驗全部證件；W3C JWT 憑證不讀狀態清單（有狀態清單時標示未檢查）；附錄 C 與數位憑證 API 的實機出示待驗收。沒有 `claims` 的查詢與 `vc+sd-jwt` 格式名稱不再讓 Multipaz 的 DCQL 解析拋例外（2026-12-19 修正，服務端曾以 HTTP 400 拒絕護照衍生憑證）；護照衍生憑證與 Photo ID 附上 DG1 與 SOD、被動驗證在查驗端重做到信任的 CSCA 且每個出示欄位都與晶片相符時，保證層級為「機關簽章文件衍生」；Bonds MyData 問答（戶籍、所得、勞保）檢查憑證回答的就是請求的 `bonds_rule`（`VerifierSession.bondsRule`）、一次性簽發金鑰、釘選的類型雜湊與來源文件欄位，屬「持有人衍生」。驗過的 zkPDF 段落證明與 zkPassport 證明以 `ZkBrowserProof` 附在結果中（拆好公開輸入、附金鑰或釘選的金鑰檔名，標明 Barretenberg 6.0.0 或 5.0.0），供查驗端在別處重做密碼學檢查；`ZkPdfNativeEngine(verifyWithoutCrs = true)` 只用驗證金鑰驗證。`VerifierCatalog` 列出查驗頁可請求的憑證類型、欄位名稱與中文標示（2026-12-24）；錢包的錯誤回應（`access_denied` 等）在 `direct_post.jwt` 也以一般表單欄位送出，state 相符才當成持卡人的回答；`CryptoSelfCheck` 以自製的 SOD 與 RFC 3161 時戳檢查執行環境的簽章演算法（服務端原生執行檔曾缺 BouncyCastle 演算法，全部簽章驗證失敗）|
| 查驗分頁：線上查驗（OpenID4VP，服務端轉送與區網直連）、近距離 QR + 藍牙查驗、以誰的身分查驗（錢包憑證、X.509、OpenPGP 卡） | 可用 | 服務端轉送需要服務端開啟 `oid4vp` 功能（`relay` 不含它），沒開時查驗頁標示原因並改用區網直連；X.509 身分簽署的 x5c 由錢包補齊中間憑證（使用者與內建中繼憑證、AIA），不含根憑證；X.509 金鑰只用於線上查驗；NFC 資料傳輸時持有端無法核對近距離聲明，標示「未核對」 |

### 3.2 相容 Profile

| Profile | 狀態 | 備註 |
|---|---|---|
| TWDIW（數位憑證皮夾） | 部分；需同意專門聲明 | 由於數發部的系統更新而未公開實作細節，由數發部提供的憑證及驗證目前不支持使用；雖然有嘗試模擬部分內容，但不被系統接受，若有相關需求仍僅能使用官方 App（App 內的互通設定、政府皮夾卡片與數位憑證皮夾授權都有加註；授權服務依平台 vpList 的 listKey 分為快速授權列表與試營運授權列表，與官方 App 相同）。舊版發證端可領卡；新版夥伴卡平台（moda.wallet.gov.tw）不接受本 App 的應用簽章 |
| Bonds（離線出示、查驗、身分證卡、年齡證明） | 可用 | |
| Microsoft Entra Verified ID | 可用；需同意專門聲明 | |
| EUDI 參考實作、OpenID4VCI 草案 11／13 | 可用 | |
| MyData、行動自然人憑證、zkPassport | 可用；各需同意專門聲明 | 行動自然人憑證需要 SP 帳號，發布版本不內建 |

### 3.3 文件與簽章

| 功能 | 狀態 | 備註 |
|---|---|---|
| 檢查：PAdES、CAdES、XAdES、ASiC、.si、OFD 與 SES、RFC 3161、OpenCerts、SM2、OpenPGP、C2PA | 可用 | C2PA 依 2.5 的驗證規則（宣告清單、遮蔽、動作、hashed URI 參照；外部資料與直播 `manifestUri` 只在使用者對該檔案要求時下載並比對，https、公開位址、轉址與大小限制），claim 簽章另接受 ESP256／384／512 與 ML-DSA，讀取並顯示 AI 揭露、環境永續、儲存庫收據、外部參照與連結資源完整性宣告；讀取 C2PA 2.5 附錄 A 的各容器（字型除外；HTML、TTML、文字、只附加文字、MIDI、Ogg、Parquet、ONNX、SafeTensors、BlockFact、WARC 為 2.5 新增）與資料、方塊、BMFF（含 Merkle 樹：規格優先，c2pa-rs 的媒體時間解讀為回退）、集合（ZIP、WARC）、區段（只附加文字的檢查點鏈）、多部分資產雜湊，HTML 等外部 store 只加註不下載，更新 manifest 與 `brob` 壓縮 manifest；直播串流（第 15 章：初始化區段、逐段 manifest 的序號與 `previousManifestId` 鏈、`emsg` 可驗證區段資訊與 `c2pa.session-keys`，單一檔案、單一區段或多個區段檔合成皆可，Enhanced RTMP 不支援）；CAWG 1.3 身分（X.509 與身分彙整憑證）依規格驗證 |
| C2PA 內容憑證簽署與 CAWG 身分聲明 | 可用 | JPEG、PNG、WebP、GIF、TIFF、DNG、SVG、WAV、AVI、MP3、FLAC、JPEG XL、BMFF、PDF（增量更新）、ZIP 與 Office 內嵌，C2PA 2.5 新增的 HTML、TTML、程式碼與 Markdown 等結構化文字、純文字、log 與 JSON Lines（每次簽署加一個檢查點）、MIDI、Ogg、Parquet、ONNX、SafeTensors、BlockFact、WARC 也內嵌（文字依檔名判斷格式），其他檔案與無法嵌入的檔案（加密或認證 PDF、ZIP64 等）為外部清單；可只加更新 manifest（ZIP、TIFF、PDF 除外）、壓縮 manifest，MPF 與 Motion Photo 的 JPEG 自動加多部分資產雜湊；新容器尚未以 c2pa-rs 交叉檢查；RSA 金鑰改用 PS256，EC 依曲線用 ES256／384／512，可選 ESP256／384／512，ML-DSA-44／65／87 金鑰亦可簽（P-384、P-521、ML-DSA 金鑰只能簽 C2PA）；依 2.5 寫入 `allActionsIncluded` 與 `specVersion`；MP4、MOV、CMAF 等可簽為直播串流（逐段 manifest、可驗證區段資訊加臨時 P-256 session key，或兩者），未以 c2pa-rs 交叉檢查。身分聲明預設以標準的決定性編碼簽署，c2pa-rs（含 contentcredentials.org）目前只接受它自己的欄位順序，可在簽署選項改用。錢包也能自己當身分彙整服務：以自己的 did:jwk 發行 `cawg.identity_claims_aggregation`，列出高可信發行者（T1、T2）發給你、狀態政策不拒絕的憑證中的姓名，可與 X.509 身分並存；預設以裝置安全硬體的 P-256 金鑰（ES256）簽，c2pa-rs 只驗 EdDSA，可改用以 App PIN 保護的 Ed25519 軟體金鑰；以 c2pa-rs 樣本的格式與獨立的 Ed25519 驗章核對，未以 c2pa-rs 實際驗證；見 [c2pa-cawg.md](design/c2pa-cawg.md) |
| AI 生成與浮水印宣告（IPTC 來源類型、軟綁定、SynthID） | 可用 | 只讀宣告、不偵測浮水印；SynthID 沒有公開偵測器，提供 Google 官方查驗頁連結（需登入、有每日次數） |
| 簽署：自然人憑證卡、PIV、OpenPGP 卡、PKCS#11、PKCS#12、系統金鑰、錢包金鑰、CSC、行動自然人憑證 | 可用 | CSC 的 `authorization_details`（RFC 9396）未做；RSA-PSS 供 C2PA 使用（卡片以原始 RSA 加錢包端 PSS 編碼） |
| 保證層級 B-B 到 B-LTA、PDF 認證簽章、可見簽章、延長保存 | 可用 | |
| OFD 預覽、發票欄位、數位簽章與電子印章 | 可用 | SM2 金鑰只用於 OFD；名稱寫錯的頁面與資源檔會還原並加註，頁面清單以外的結構檔（Document.xml 等）寫錯則不處理 |
| 電子公文容器、線上簽核點、交換檔（.en、.esw）讀取 | 可用 | .esw 不解密；交換檔尚無真實樣本比對 |
| 公文交換收發 | 停用列 | 需要機關的公文電子交換帳號與憑證 |
| 衍生憑證（SD-JWT VC、vc+moica）、Bonds 身分證卡 | 可用 | 錢包自己衍生的 SD-JWT VC（文件、護照、彙整身分）由文件發行 DID 簽發、沒有 x5c，Multipaz 讀不到其欄位，所以標準 OpenID4VP 查詢改走自有 DCQL（`Oid4vpHolder.needsOwnDcql`，2026-12-19 修正：原本只要查詢列出欄位就找不到憑證），選了 zkPDF 證據時一併附上各欄位的開啟值；以端對端測試驗證，未經實機出示；多筆記錄（出入境記錄）為 JSON 陣列，畫面以表格顯示，舊憑證的字串也轉成表格；大陸出入境記錄依查詢證件分欄（台胞證、居住證、港澳證件、護照、外國人永久居留身份證、居民身份證），文字解析支援「中华人民共和国出入境管理局」與「国家移民管理局」兩種版面（後者有編號、「公民身份号码」、證件名稱在列內，推測是居民身份證用戶的版面），依網路公開的樣張以虛構資料測試；使用者實測港澳臺居住證不能線上申請，外國護照似乎也不行，所以 zkPDF 第 2 版只放台胞證與港澳通行證，後一種版面要有真實 PDF 才能定錨點；身分證卡可用自然人憑證卡或行動自然人憑證（經服務端、內建或自填的 SP 帳號）簽署；行動自然人憑證未以真實 SP 帳號驗收 |
| 電子護照（BAC、PACE、被動驗證）、護照衍生憑證、彙整身分憑證、Photo ID mdoc | 可用 | 護照衍生憑證可揭露相片（DG2 原檔），揭露 DG2 時查驗方核對相片；彙整身分憑證是獨立的憑證類型（vct `identity-bundle:2`，仍可讀 `:1`），姓名與出生地分成本國文字與拉丁文字兩組，每組是保留所有寫法的陣列（只用拉丁文字的證件沒有本國文字欄）；證件號碼依種類（國民身分號碼、護照、駕照、簽證、居留許可、港澳臺居住證、社會保險與醫療保障號碼等）各為一個陣列，每筆記號碼、發證國、州別、名稱、效期與跟人或跟證件，不限臺灣；My Number、韓國居民登錄號碼與日本健保、年金號碼只用來比對來源，社會保險號碼與過期證件預設不勾選，製作時可逐筆勾選，以個人資訊為基礎、不以文件為基礎，來源可為已有憑證、已簽署檔案、未簽署檔案（不限臺灣證件），以證件號碼串連（有背書的來源另可用出生日期加姓名，無法比對時由持有者確認），推薦並優先採用有背書（T1、T2）的來源，每個欄位標示來源與信任等級，證據逐欄記錄並列出各來源與最弱信任等級；戶籍資料依統號切分住戶、不採用親屬欄位並讀取記事中的原姓名，見 [zkpassport.md](design/zkpassport.md#54-z4-文件與憑證整合) 第 7 項；衍生憑證、Photo ID 與讀出的護照檔案依文件內容命名（證件種類、發照國、效期或文件標題與日期），不用檔名與證件號碼，舊憑證在升級後改名一次；尚未以實體護照、台胞證與真實文件驗收 |
| 取件入口（MyData、MyDoc、移民署、稅務入口網等） | 可用 | 桌面版以外部瀏覽器開啟；MyData 登入頁自動填入身分證統一編號與出生日期（略過誘餌欄位，真正的身分證欄是密碼型時依它自己的提示填入，名稱或提示寫密碼、PIN、驗證碼的欄位一律不填，寫入遮罩欄位的真正值並模擬輸入事件），以 Playwright 對真實頁面驗證、未在手機實測；保存統一編號後自動重試打不開的 MyData 文件，也試出生日期 |

### 3.4 零知識證明

| 功能 | 狀態 | 備註 |
|---|---|---|
| 年齡證明（OpenAC） | 可用 | 主機、藍牙、區網、動態 QR；預設 zkID 6.0.0（`openac-age-v2`），回應 Bonds 的請求需另外下載可選的 v1 檔案 |
| 網站查驗證明（zkTLS，TLSNotary） | 可用 | 查驗頁：學信網學籍報告（中、英文）、移民署入出國日期證明書；手機實測 11–12 秒、峰值約 0.45–0.48 GB。入口：「使用」與「從清單選擇」不需文件；文件內容頁只在文件符合查驗頁時顯示，並帶入文件印出的號碼（認文件與帶入號碼的規則在版型包，已安裝的錢包更新版型包後才有）。學信網的規則已用真實的學籍報告（中、英文版）核對：認得文件、讀得出驗證碼 |
| mdoc 零知識出示（Longfellow） | 可用 | 只支援 P-256 發行端；Windows 沒有 Longfellow 函式庫 |
| zkPDF | 可用；手機上很慢 | 版型：福州大學在學證明、國家移民管理局通行證關聯查詢結果與出入境記錄（2 頁；第 2 版以 `claimSets` 接受台胞證與港澳通行證，持有端用最新版本）；欄位可在任一頁（每頁一串證明，最多 4 頁），其他頁整頁不公開（[p4-circuits.md](design/p4-circuits.md) 第 3.13 節）。手機實測（arm64-v8a、15 GB）約 670–730 秒、峰值約 2.4–2.5 GB，建議改在電腦版或自架主機產生；版型與電路的 Release 見 [release-assets.md](release-assets.md) |
| zkPassport 查驗與回應 | 可用 | 回應可在手機、自架證明器或臨時證明器產生（人臉比對由手機比對並簽署後也可轉送，伺服器 PR #38）；兩支本錢包之間可經服務端轉送、區網或藍牙交換（這些路徑無法確認查驗方網域，接受前一律強提示確認），設定可預先下載註冊表狀態與電路後離線查驗與回應，離線結果標示註冊表狀態的日期（[zkpassport.md](design/zkpassport.md) 第 5.7、5.8 節）；揭露的生日與到期日以 ISO 日期放進查詢結果（官方 SDK 以日期讀取，2026-11-19 修正）；憑證包裡的 Aadhaar（UIDAI）憑證以自己的類型計入憑證樹（2026-11-16 起的憑證包含這類憑證，之前錢包算出的樹根與註冊表不符，證明停在 `certificates_root`，2026-11-20 修正）；人臉比對只在 Android 版回應，且只能用本專案電路（請求方須列出 `diw`），桌面版拒絕；查驗端接受官方與本專案的人臉比對證明並標示等級0.23.0 起完整性證明多輸出驗證方式（公開輸入 3 個），查驗端改依電路版本切開並要求晶片讀取，單純揭露日期不再多產生 `compare_expiry`／`compare_birthdate`（官方查驗端拒收，本錢包查驗端顯示「證明組無法解讀」）；2026-12-10 內建電路版本改為 0.23.0，持有端（手機與伺服器）讀鏈上電路註冊表的最新根與其 manifest 動態選版本，新版本證明失敗時以內建版本重試並記下不再嘗試；改了電路介面的新版本仍需更新 App（[zkpassport.md](design/zkpassport.md) 第 5.9 節） |

### 3.5 平台

| 平台 | 發佈 | 零知識後端 |
|---|---|---|
| Android arm64-v8a、x86_64 | APK、AAB、分割 APK 組 | 全部；Barretenberg 5（舊 zkPassport 電路）在 Play 版是隨選模組 |
| Android armeabi-v7a、x86 | 同一個 APK | 沒有證明後端，只有相片解碼 |
| Windows x86_64 | .msi、jar | 年齡證明、zkTLS、zkPDF、zkPassport；沒有 Longfellow |
| Linux x86_64 | AppImage、jar | 全部（glibc 2.38、libstdc++ 13、x86-64-v2 以上）；較舊的系統或 CPU 自動改用相容版：年齡證明、zkTLS、OPRF、BBS，沒有 zkPDF 與 zkPassport |
| macOS arm64（14 以上） | 只有 jar | 全部 |
| Linux ARM64 | 沒有安裝檔與 CI | 原生函式庫可交叉建置；Linux 的 Barretenberg 改用 clang 編譯（GCC 版對 P-256 簽章電路算出不同的驗證金鑰）後，ARM64 交叉建置尚未重新驗證 |
| iOS arm64（16 以上） | ad-hoc 簽章的 .ipa（CI Artifact，iDroid 與側載用）、模擬器 .app | 沒有證明後端（第一階段，見 [p6-ios.md](design/p6-ios.md#4-尚未支援第一階段)） |

### 3.6 介面

| 功能 | 狀態 | 備註 |
|---|---|---|
| 主題：淺色、深色、跟隨系統；預設顏色（靛藍、藍、青綠、紫、石墨）與三種對比 | 可用 | 預設跟隨系統，可改回 Bonds 靛藍；判定色不隨主題改變；見 [settings.md](design/settings.md#3-外觀與語言) |
| 主題顏色跟隨系統 | 可用 | Android 12 以上用桌布配色（Material You）；Windows、macOS、GNOME、KDE 讀系統強調色；讀不到時選項停用並說明原因；Android 版只經 CI 編譯，未在手機實測 |
| 設定分組與返回 | 可用 | 十組，零知識證明分五頁；能從多處進入的頁面返回實際前一頁（`ScreenState`）；見 [settings.md](design/settings.md) |
| 介面語言 | 可用 | 繁體中文、簡體中文、英文、日文、韓文（日文與韓文為機器翻譯），可加入其他語言 |

## 4. 未完成與待決定

| 項目 | 說明 | 等待 |
|---|---|---|
| P6 iOS 第一階段 | 標準核心與文件保存已能在 iOS 編譯；尚未支援的功能與移植方向見 [p6-ios.md](design/p6-ios.md#4-尚未支援第一階段)；iOS workflow（`.github/workflows/ios.yml`）已在分支上，第一次在 macOS 連結失敗（缺系統 SQLite）已補 | macOS 建置通過後以 iDroid 安裝測試 |
| Windows 程式碼簽章 | `tools/windows-sign.ps1` 在本機以 YubiKey（或 `-SignCommand` 的 jsign 等命令）簽署 MSI、其中的程式與 jar 內的零知識原生程式庫（改寫 `.sha256`），或實驗原生版，並傳回 Release；2026-11-21 使用者在 Windows 實跑：exe、dll 簽章成功，以 WiX 7 重建 MSI 時的 WIX0091 已由 PR #165 修正；2026-11-27 簽署改為列舉資料夾與子資料夾內所有 .exe、.dll（原生版的 `bin\jawt.dll`），簽完確認沒有遺漏，否則失敗 | 使用者重跑確認 MSI 能產生、安裝與零知識功能正常，見 [release.md](release.md#windows-程式碼簽章) |
| Release 附上原生桌面版 | `release` 工作打包 `desktop-native` 的 Windows 與 Linux 執行檔附到 nightly 與穩定版，下載指引列在「實驗版」，README 與使用教程補上解壓與執行步驟；改過的 `github-actions-ci.yml` 已由使用者貼上（PR #168） | 合併後確認下一次 nightly 有這兩個檔案 |
| TWDIW 新版夥伴卡與數發部驗證 | 應用簽章格式已照 1.0.14 實作（appHash 為 `tw.gov.moda.diw`，簽章金鑰是本錢包自己的應用配對）；數發部系統更新後未公開實作細節，模擬部分內容仍不被系統接受，數發部提供的憑證及驗證目前不支持，App 與文件已加註請使用官方 App；官方 App 已到 1.0.15（2026-11，更新說明為調整無障礙功能、新增點對點驗證），尚未對照 | 數發部公開實作細節、合法的應用金鑰或官方契約；對照 1.0.15 的點對點驗證 |
| P4 驗收文件 | P4 沒有寫獨立的驗收文件，結果記在 [p4-work-packages.md](design/p4-work-packages.md) 第 2.1 節與 [p4-benchmarks.md](research/p4-benchmarks.md) | 視需要補 |
| ZK 資產發佈 workflow | `ZK assets`（target：zkpdf、facematch、openac）已由使用者加入，`openac-age-graph-v1` 與 `openac-age-v1` 已於 2026-12-17 發佈；舊的 `zkpdf-v1` Release 已無引用，可刪除 | 年齡證明 v2：新版 workflow（target `openac` 建置 `openac-age-v2`、新增 `openac-v1` 鏡像）已加入，`openac-age-v2` 已於 2026-12-18 從原始碼建置並發佈 |
| zkPassport 官方人臉比對電路與加鹽唯一識別碼 | 以 zkPassport 的 App 身分產生證明不做；官方 Android 電路以本 App 身分與本專案 Play Integrity 金鑰產生的「平台完整性」證明已實作（只有本錢包查驗端接受，金鑰值只放服務端 secret）。本專案 OPRF 的服務端已實作，FaceMatch 授權未接 | 使用者在 Play Console 下載回應加密金鑰並設定服務端 secret；實機驗證 |
| CSC `authorization_details` | RFC 9396 | 可測的服務 |
| CAWG 身分聲明的預設編碼 | 規格要求決定性編碼，c2pa-rs 0.92 以自己的欄位順序驗證；預設照規格，互通選項可改 | c2pa-rs 修正或使用者決定 |
| France Identité 互通 | 協定已具備，缺合作夥伴登錄 | 使用者決定是否申請 |
| 台灣 G2C | 尚無公開標準，只留接口 | 外部 |
| AGP 10 前的模組調整 | AGP 9 以 `android.builtInKotlin=false`、`android.newDsl=false` 保留 KMP 模組直接套用 Android 外掛的結構；AGP 10 移除這兩個選項，屆時 `core` 改用 `com.android.kotlin.multiplatform.library`，`app` 的 Android 進入點拆成獨立模組 | AGP 10 發佈前排程 |
| Code scanning 剩餘告警 | 依規格必須使用的演算法（電子護照 BAC 的 3DES、安全通訊的 AES-ECB、RFC 3394 金鑰包裝、OpenPGP v4 指紋的 SHA-1；CodeQL 不認得的 RSASSA-PSS、SM3withSM2）、取件入口網頁必須的 JavaScript 與下載介面、zkPassport 證明器的憑證釘選，屬設計需要或誤報 | 使用者在 Code scanning 以 won't fix／false positive 關閉 |

不規劃：Android HTTPS App Links、TWDIW 高安全皮夾、zkOFD、戶政司電子戶籍謄本的 zkTLS（查驗頁不回內容）。

## 5. 待實機驗證

雲端環境沒有實機，下列項目只有自動測試或桌面模擬。步驟與判定在 [device-test-checklist.md](research/device-test-checklist.md)。

| 範圍 | 項目 |
|---|---|
| 近距離 | 兩支手機的 NFC 交握（協商式、靜態）、NFC 資料傳輸、HCE 與多錢包並存、感應查驗（N1 至 N7） |
| DC API | 多重簽章請求、系統選擇器多張證件、收卡 |
| 發證與出示 | 公開發證端（EUDI）以錢包證明或公開用戶端領卡、mdoc transaction_data、付款交易、VICAL 與 RICAL、外部查驗方加密的 request object（`request_uri_method=post`） |
| TWDIW | 新版夥伴卡領卡、平台改版後的出示重測 |
| iOS | 以 iDroid 安裝 .ipa、開啟錢包、領卡與出示、鑰匙圈與 Secure Enclave 是否可用、檔案匯入與分享 |
| 簽章 | 自然人憑證卡與 CSC 的 B-LTA、延長保存、PDF 可見簽章（以 Acrobat 檢查）、PIV、OpenPGP 卡（YubiKey NFC 與 USB） |
| 文件 | 交換檔真實樣本、C2PA 相機與編修軟體樣本、錢包簽出的 C2PA 檔（含 GIF、TIFF、SVG、音訊、JPEG XL、BMFF、PDF、ZIP 等容器與 C2PA 2.5 新增的文字、只附加文字、MIDI、Ogg、Parquet、ONNX、SafeTensors、BlockFact、WARC、直播串流，與更新 manifest、壓縮 manifest、多部分資產雜湊、錢包發行的身分彙整）在 c2pa-rs、contentcredentials.org 與 Adobe Content Authenticity 的檢查結果、自然人憑證卡與 PIV 的 RSA-PSS 簽章（卡片原始 RSA）、分享到常用 App 的檔名 |
| 查驗方（P5） | 兩機線上查驗（服務端轉送與區網直連）、近距離 QR + 藍牙查驗與聲明、X.509 與 OpenPGP 卡證據、Bonds 藍牙加密與對原版 Bonds 的未加密傳輸 |
| 零知識 | 兩機年齡證明（藍牙、區網、動態 QR）、zkTLS 手機查驗方（區網與中繼）、Longfellow 近距離、release APK 的原生函式庫載入 |
| 失敗、取消與返回 | 文件簽署與文件庫的操作可按「取消」停止，返回會停止在該畫面進行中的簽署（等卡片、行動自然人憑證或 CSC 授權時）且不儲存；已簽好的結果一定保存；離開畫面後才完成的操作不再把畫面拉回去。卡片、生物辨識、PIN 對話框被關閉時顯示「已取消」。憑證領取與 Verified ID 返回後，舊流程不覆蓋新流程，晚到的憑證照樣保存並提示；TWDIW 取件與條碼在離開後停止，不再跳頁或保持螢幕常亮 |
| Android 17 | targetSdk 37 的區域網路權限：年齡證明、zkTLS、zkPassport、線上查驗與 TWDIW 出示的區網直連第一次使用時會跳出「附近的裝置」權限並等待回覆，允許後同一次操作繼續，不必重試；拒絕或按返回關閉對話框時改走中繼、藍牙或顯示原因，再試一次會重新詢問；系統不再詢問時提示到系統設定開啟；離開畫面會停止等待 |
| 電子護照 | 實體護照與台胞證的完整流程、zkPassport 官方網站查驗揭露日期的回應（修正後重測）、zkPassport 與官方 App 互通（含官方 App 是否忽略請求的 `diw` 與連結的 `diw_*` 參數）、兩支本錢包的 zkPassport 區網與藍牙交換及預先下載後的離線查驗、人臉比對的相機與轉頭檢查（平台完整性的 Play Integrity 權杖，Play 安裝與側載的判定差異；語音提示與放大的提示字、選用 FaceNet-512 的 Play 隨選安裝與比對）、實機金鑰證明憑證鏈的形狀與讀取、金鑰證明版在手機上的證明時間 |
| 桌面 | PC/SC 讀卡機、PKCS#11、Windows 與 Linux 安裝檔、原生版的中文輸入法與讀取 JVM 版留下的資料 |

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
| Rust | 1.100.1（`native/rust-toolchain.toml`） |
| Barretenberg、Noir | 6.0.0（另有 5.0.0 選用元件）、1.0.0-rc.3 |
| TLSNotary | 0.1.0-beta.1（查驗方與證明方必須同版） |

版本以 `gradle/libs.versions.toml`、根目錄 `build.gradle.kts` 與 `native/Cargo.lock` 為準；升級由 Renovate 開 PR。函式庫帶入的 Guava 由根目錄 `build.gradle.kts` 提高到版本目錄的 `guava` 下限（保留 -android／-jre；22 版以前沒有後綴的版本，例如 Android lint 工具經 jimfs 1.1 要求的 18.0，改用 -jre，由 Gradle 模組中繼資料在 Android 上選 Android 版），以避開 GHSA-xxph-c9ww-hj94。

刻意不升或等上游的相依（2026-11-26 檢查 Dependabot 與 Renovate 儀表板）：

| 相依 | 狀況 | 原因 |
|---|---|---|
| bincode 1.3（zktls） | Renovate 限制在 2 以下 | 3.0.0 是只會編譯失敗的空版本，專案已停止維護（RUSTSEC-2025-0141）；之後改用其他格式時再換 |
| LiteRT 1.4 | Renovate 限制在 2 以下 | Multipaz FaceNet 以 LiteRT 1.4 建置，2.x 可以編譯但臉部比對要實機確認 |
| Noir（acvm 等）、TLSNotary、Spartan2 的 git 版本 | digest 更新要在儀表板核准 | Noir 版本跟著 `native/circuits/VERSIONS` 與已編譯的電路；TLSNotary 仍是 beta 協定，版本間不互通；Spartan2 對應 OpenAC 年齡電路金鑰（v2 用 `0578977f`、Bonds 相容 v1 用 `d687dbb6`，兩個版本各自釘選） |
| crypto-bigint 0.5.5（RUSTSEC-2026-0387，部分運算時間不固定） | 等上游 | 由 elliptic-curve 0.13 帶入（TLSNotary 的 k256／p256 0.13、zkryptium 的 bls12_381_plus）；修正在 0.7.6，要等它們改用 elliptic-curve 0.14。本專案自己的 P-256 用 p256 0.14 |
| tracing-subscriber 0.2.25（CVE-2025-58160，記錄中的 ANSI 跳脫字元） | 未編譯進產物 | 只是 ark-relations 的選用相依留在 `Cargo.lock`，`cargo tree` 沒有任何建置路徑用到；Dependabot 告警可標為不受影響 |
