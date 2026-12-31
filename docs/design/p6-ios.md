# P6：iOS 版

狀態：規格與現行設計（第一階段）。進度以 [STATUS.md](../STATUS.md) 為準。

## 1. 目標與範圍

- 同一份 Compose Multiplatform 介面與 `WalletModel` 跑在 iOS（iPhone、iPad，iOS 16.4 以上，arm64；Barretenberg 用到的 C++ 浮點數格式化從 iOS 16.3 起才有）。
- 第一階段的目標：App 能建置、安裝、開啟錢包，標準核心（OpenID4VCI、OpenID4VP、SD-JWT VC、mdoc、W3C JWT VC、狀態清單、信任評定）與文件保存可用；需要 JVM 程式庫（Bouncy Castle、PDFBox、Titanium JSON-LD、Java XML 簽章）或原生程式庫的功能先標示「iOS 版尚未支援」，之後逐項移植。
- 測試裝置：使用者以 [iDroid](https://github.com/tiann/iDroid) 在 Android 手機上執行 iOS 使用者空間，也可以用 macOS 的模擬器或以自己的憑證側載到 iPhone。

## 2. 結構

| 位置 | 內容 |
|---|---|
| `core/src/iosMain` | 平台實作：CommonCrypto 雜湊與 AES、`SecRandomCopyBytes`、zlib、`SecTrust`、CoreImage（圖片中的 QR Code）、`NSXMLParser`、Big5 與 GB18030 解碼、ZIP 讀寫 |
| `core/src/commonMain/.../crypto` | 跨平台純 Kotlin：`EcMath`（P-256、P-384、secp256k1 的點解碼、解壓縮與 ECDSA 驗證，Montgomery 乘法）、`Hashes`（Keccak-256、SHA-3、SM3）、`Secp256k1`（以太坊位址還原）；`PortableCryptoTest` 與 JVM（Bouncy Castle）逐一比對 |
| `app/src/iosMain` | `IosPlatform`、`IosApp`、`MainViewController`、介面的 actual（語言、主題、網頁檢視） |
| `iosApp/` | SwiftUI 宿主、`Info.plist`、App 圖示、XcodeGen 的 `project.yml` |
| `tools/ios-build.sh` | macOS 上建置：`device` 產生 ad-hoc 簽章、未加密的 arm64 `.ipa`，`simulator` 產生模擬器用的 `.app` |

Kotlin 程式編成靜態 framework `DiwShared`，由 Xcode 的建置步驟呼叫 `:app:embedAndSignAppleFrameworkForXcode`，Compose 資源由同一步驟複製到 App 內。Xcode 專案不進 repo，由 XcodeGen 產生。Multipaz 0.103 連結 iOS 27.3 SDK 才有的 IdentityDocumentServices API，所以要 Xcode 27.3 以上；`tools/ios-build.sh` 在目前的 Xcode 太舊且未設 `DEVELOPER_DIR` 時，自動改用已安裝且 SDK 夠新的 Xcode（xcode-27 runner 預設 27.1，另有 27.3）。

## 3. 平台服務

| 項目 | iOS 做法 |
|---|---|
| 儲存 | Multipaz `IosStorage`（SQLite）放在 Application Support/DIW-MY-WALLET，不備份到 iCloud；值以 `EncryptedStorage` 的 AES-256-GCM 加密，金鑰放鑰匙圈（本機限定、第一次解鎖後可讀）。鑰匙圈拒絕 App 時（沒有 entitlement 的簽章，例如 iDroid）改放同資料夾內有資料保護的金鑰檔，安全性較低 |
| 憑證金鑰 | Secure Enclave（`SecureEnclaveSecureArea`，需要使用者驗證時用 Face ID、Touch ID 或密碼）；先試建立並刪除一把金鑰，不能用（模擬器、iDroid）時只用 App PIN 軟體金鑰。裝置沒設密碼時新憑證先用軟體金鑰 |
| HTTP | Ktor Darwin（NSURLSession）；明文 HTTP 只允許區網（`NSAllowsLocalNetworking`）。時戳、OCSP、CRL 與 AIA 憑證多半以 http 公布，ATS 會擋，所以 `SignedDataHttp` 的 http 網址交給 `SocketCleartextHttp`（ktor-network 的 socket 上的最小 HTTP/1.1，不經 NSURLSession），https 仍走 Darwin；回應本身有簽章，不需另開 ATS 例外 |
| 連結 | `Info.plist` 登記與 Android 相同的 URL scheme（`openid-credential-offer`、`openid4vp`、`haip-*`、`diw-wallet` 等），OID4VCI 轉址為 `diw-wallet://oid4vci/callback`；其他 App「以此開啟」或分享的檔案進文件保存 |
| 檔案 | `UIDocumentPickerViewController` 挑選與匯出、`UIActivityViewController` 分享 |
| PDF 預覽 | CoreGraphics `CGPDFDocument` |
| 圖片 | Skia，其他格式（HEIC、JPEG 2000 晶片照片）先由 UIKit 轉 PNG；TIFF 多頁與 JBIG2 由共用的純 Kotlin 解碼器（`TiffDecoder`、`Jbig2`、`ImageConversion`，與 Android 相同）處理 |
| 語言 | App 的 `AppleLanguages`，Compose 資源同樣讀它 |
| 主題 | iOS 不提供系統配色，「跟隨系統」用靛色；視窗的淺色或深色跟著 App |
| 取件入口 | `WKWebView` 在 App 內開啟（`PortalWebView.ios.kt`，2026-12-31 加入，未經 iDroid 或實機驗證）：https 頁面在 App 內，其他 scheme（如 `mobilemoica:`）交給系統；附件、PDF、ZIP 與無法顯示的內容由 `WKDownload` 存到暫存檔後交給文件保存，blob 下載由頁面讀出後經 script message handler 傳回（與 Android 相同的 64 MB 上限）；alert、confirm、prompt 以系統對話框顯示，新視窗在同一頁開，從邊緣滑動回上一頁；MyData 自動填入只在 `MyDataProfile.HOST` 的 https 頁面執行，時機與 Android 相同；登入狀態存在預設的網站資料庫 |
| 第三方元件清單 | 建置時產生（`generateThirdPartyIos`）：Kotlin 函式庫取自 `iosArm64CompileKlibraries`，Rust crate 取自 `native/ios-staticlib.sh` 寫出的清單（依 Xcode 的 `PLATFORM_NAME` 選實機或模擬器），加上 `third-party/components.json` 標了 `ios` 的項目（Skia、Longfellow、libxml2、Kotlin/Native 執行環境等）；關於頁可看 NOTICE 與 LICENSE 全文 |

## 4. 尚未支援（第一階段）

畫面上的錯誤以 `core_ios_unsupported`（「iOS 版尚未支援：…」）顯示。

| 功能 | 原因 | 移植方向 |
|---|---|---|
| PKCS#12 裡的 Ed25519 金鑰，只有展開私鑰的 ML-DSA 金鑰 | 共用的 PKCS#12 讀取收 RSA、P-256／P-384／P-521、SM2 與 ML-DSA（RFC 9881 含種子的格式，只簽 COSE，與 JVM 相同）金鑰，以及 PBES2（AES、3DES、SM4）與 PKCS #12 舊式加密（3DES、RC2、RC4）；Ed25519 金鑰在 JVM 也不能簽，只有展開私鑰的 ML-DSA 無法先核對公鑰，所以不收 | 不需處理 |
| AATL、EUTL 下載（2026-12-25 加入，未經 iDroid 或實機驗證） | `TrustListLoader` 已是共用程式（AATL 的 PDF 簽章改用共用的 CMS 驗章），以真實的 Adobe AATL 與歐盟清單驗證過；iOS 也在 App 開著時於到期後更新 | 實機測試 |
| bbs-2023 | 已接上 iOS 靜態程式庫的 BBS（第 6 節第 7 項），2026-12-18 iOS workflow 已在 macOS 建置靜態程式庫並連結成功，iDroid 執行尚未驗證 | iDroid 執行 bbs-2023 |
| 零知識證明：zkPassport 持有端證明（年齡證明、zkPDF、zkTLS 與 zkPassport 查驗於 2026-12-25 加入，未經 iDroid 或實機驗證） | 年齡證明（OpenAC）與 zkPDF 的 Kotlin 程式已改為共用程式（`core/.../zk/native` 的 `FileZkAssetStore`、`OpenAcAgeNativeProver`／`Verifier`、`ZkPdfNativeEngine`，經共用原生介面 `zk/ffi`），iOS 由 `NativeZkEnvironment` 提供；`native/ios-staticlib.sh` 為實機建 OpenAC、TLSNotary 與 zkPDF（Barretenberg 6 以 Xcode 的 clang 建，`DIW_ZK_IOS_FEATURES` 可改），模擬器不含 zkPDF。zkTLS 的自查網頁（`ZkTlsDirect`）改由原生程式庫的 TLS 用戶端（`tls.rs`，rustls 與系統信任庫，電腦版也優先用它，JSSE 退回）；zkTLS 的證明與查驗（`NativeZkTlsEngine`、`ZkTlsVerifierCore`、WebSocket 通道）也改為共用程式，區域網路直連經 `ZkTlsLan` 介面由 JVM 的 socket 提供（Android 依位址選網路），iOS 的區域網路直連用 ktor-network 的 `KtorZkTlsLan`。zkPassport 的橋接加密（`ZkPassportBridge`，AES-GCM、曲線點乘、HKDF 走 `CryptoChain`，原生程式庫補上 AES-GCM、secp256k1 與 zlib／gzip）、登錄表（`ZkPassportRegistry`）、CSCA 比對與查驗端（`NativeZkPassportVerifier`，JVM 沿用 `JvmZkPassportVerifier` 名稱）改為共用程式，iOS 可查驗；持有端證明（`ZkPassportResponder`、`ZkPassportProver`、近場與 OPRF）仍只在 JVM。手機上的證明受 iOS 記憶體上限限制，zkPDF 在手機上本來就建議改用電腦或自架服務 | 搬 zkPassport 持有端（需 iOS 讀護照晶片）；實機測記憶體 |
| 電子護照晶片讀取、NFC、自然人憑證卡 | 需要 CoreNFC 與其 entitlement | CoreNFC（只限有付費開發者帳號的簽章） |
| ISO 18013-5 的 NFC 啟動（區網的 Bonds 連線與 zkTLS 區網直連於 2026-12-25 加入，未經 iDroid 或實機驗證） | 區網連線改為共用的 `PortableBondsLanLink`（ktor-network 的 socket 伺服器，用戶端沿用 `SocketCleartextHttp`），網路卡由 getifaddrs 取得（en0 為 Wi-Fi、bridge100 為個人熱點，行動數據、VPN 與 AWDL 排除），分類規則與 JVM 共用（`LanNics`）；zkTLS 區網直連用同樣的 socket（`KtorZkTlsLan`）；Info.plist 加區域網路用途說明，第一次使用時系統會詢問。NFC 需要 CoreNFC（見上一列） | iDroid 與實機測區網 |
| BLE（2026-12-25 加入，未經 iDroid 或實機驗證） | Bonds 藍牙連線的持有端與查驗端以 CoreBluetooth 實作（`IosBondsLink`、`IosBondsLinkCentral`）；ISO 18013-5 以 QR Code 啟動後走 Multipaz 的 CoreBluetooth 傳輸；持有端只在 App 位於前景時廣播 | 實機測試；iDroid 的藍牙支援沒有文件 |
| 相機掃描 QR Code 與機讀區（2026-12-25 加入，未經 iDroid 或實機驗證） | 掃描畫面與 Android 共用；相機與 QR Code 偵測用 Multipaz compose（AVFoundation），機讀區用系統的 Vision 文字辨識，都在本機處理 | 實機測試；iDroid 的相機支援沒有文件 |
| C2PA 的外部資料下載（2026-12-25 加入，未經 iDroid 或實機驗證） | 改由原生程式庫下載（`native/diw-zk-ffi/src/fetch.rs`：ureq 3.6、rustls 與 ring，憑證以系統的信任庫檢查），位址政策在解析時套用（只連到通過的位址），https、無帳密、轉址上限、內容編碼與位元組上限、整體期限都和 JVM 版相同；電腦版也優先走原生下載，JVM 版留作退回，Android 仍用 JVM 版；iOS 沒有退回，原生程式庫無法載入時回報無法下載 | 實機測試 |
| Digital Credentials API、人臉比對 | iOS 的對應 API 不同 | 待評估 |

## 5. 以 iDroid 測試

依 iDroid 專案說明（2026-12，v0.5）：在 Android arm64 手機上直接執行 iOS 27 使用者空間，不經模擬；只能安裝未加密的 `.ipa`（App Store 下載的加密 App 不行）；arm64e 的 PAC 關閉；Metal 轉到 Vulkan（Adreno GPU 最完整，Mali 部分）。鑰匙圈、Secure Enclave、CoreNFC、藍牙的支援程度沒有文件，所以 App 都有退路：鑰匙圈不能用時用金鑰檔，Secure Enclave 不能用時用 App PIN 軟體金鑰。

步驟：

1. 從 CI 的 `ios` Artifact（或 `tools/ios-build.sh device`）取得 `DiwWallet-<版本>-ios-arm64.ipa`。
2. 在 Android 手機上分享這個檔案，選 iDroid 的「Install in iOS」。
3. 開啟 DIW MY WALLET；「設定 > 關於」的「平台」一列會顯示 iOS 版本與裝置型號。

回報問題時請附上畫面、iDroid 版本與手機型號；App 的錯誤訊息若是「iOS 版尚未支援」屬於第 4 節的已知範圍。

參考：iDroid 專案頁 <https://github.com/tiann/iDroid>；Android Authority 報導 <https://www.androidauthority.com/idroid-run-ios-on-android-3745743/>；Techaeris 報導 <https://techaeris.com/2026/12/11/idroid-ios-on-android/>。

## 6. 以純 Kotlin 取代 JVM 元件

電腦版不能整個改成 Kotlin/Native：Compose Multiplatform 1.13 的原生版本只有 iOS 與 macosArm64，Multipaz 0.102 的原生版本只有 iOS（2026-12-18 查 Maven 發佈檔）。改為把只有 JVM 才有的元件逐一寫成 commonMain 的純 Kotlin，以 JVM 的既有測試與 Bouncy Castle 比對後，Android 與電腦版也改用同一份程式，iOS 同時補上功能，電腦原生版要維護的反射設定也跟著減少。

| 順序 | 元件 | 狀態 |
|---|---|---|
| 0 | TIFF、JBIG2 解碼與 PNG 輸出（`TiffDecoder`、`Jbig2`、`ImageConversion`，壓縮經 `Inflate`、`PlatformCrypto.deflate`） | 已搬到 commonMain |
| 1 | CMS 簽章、RFC 3161 時戳、OCSP／CRL 驗證 | 完成：`core/.../pki`（BER、`Signatures`、`Cert`、`CmsSignedData`、`TimeStampToken`、`OcspResponse`、`Crl`）與 `document/PkiCore`、`CmsCore`、`SignedFileInspection`；JVM 的 `CmsChecks`、`PkiSupport` 只剩轉接，PDF、.p7s／.p7m、時戳檔與 CAdES 封存時戳在所有平台走同一份程式 |
| 2 | JSON-LD 1.1 expand／compact／toRdf | 完成：`core/.../w3c/ld` 的 `LdContext`、`LdExpansion`、`LdCompaction`、`LdToRdf`、`LdIri`，取代 Titanium JSON-LD 與 Jakarta JSON（只留在測試做比對） |
| 3 | XML 解析、正規化與 XMLDSig 驗證（XAdES、AATL／EUTL） | 完成：`document/xml/XmlParser`（自寫，所有平台）、`XmlC14n`、`XmlDsig`（驗章與 XAdES B-B 到 B-LTA 簽署）、`ApprovalSignatures`（公文簽核點）與 `XmlTree` 都是共用程式；Android 不再帶 Xerces，iOS 不再用 NSXMLParser；iOS 可檢查 XML 簽章、簽 XAdES B-B／B-T 與公文簽核點 |
| 4 | Brotli 解碼 | 完成：`core/.../util/brotli`（google/brotli 官方 Kotlin 解碼器改為共用程式），C2PA 的 brob 與外部資料的 `br` 內容編碼改用它，取代 org.brotli:dec（只留在測試做比對） |
| 5 | 簽署端（CAdES、PAdES、ASiC-E、XAdES）與驗證資料收集 | 完成：`pki/DerWriter`（DER 編碼）、`document/sign/SigningCore`（CMS SignedData 與 CAdES 屬性、B-B 到 B-LTA、PAdES 增量簽署與延長、ASiC-E、CSC 回傳 CMS 的檢查、錢包自發憑證）、`ValidationCollector`（OCSP 請求、CRL、AIA 補鏈）與 `Asic`（ASiC 清單與容器檢查）都是共用程式；JVM 的 `DocumentSigning` 只剩轉接，Bouncy Castle 只用於 OFD、SM2 金鑰檔與 PKCS#12；iOS 可簽 PAdES、CAdES、ASiC-E、XAdES 各等級、收集撤銷資訊並檢查 ASiC 容器 |
| 6 | OpenPGP | 完成：2026-12-18 先改為自寫的共用純 Kotlin；2026-12-19 依第 8 項改用 rPGP（原生，所有平台）並以 bcpg 退回（JVM、Android），自寫實作已刪除；iOS 可查驗 OpenPGP 檔、讀公開金鑰、加密與以卡解密 |
| 7 | 原生程式庫：iOS 以 Gobley（`gobley-uniffi-bindgen` 0.3.7，與本專案同為 UniFFI 0.29.4）由同一份 Rust 介面產生 Kotlin/Native（cinterop）綁定 | 第一步完成：`native/generate-bindings.sh` 同時產生 JVM 與 iOS 綁定；iOS 綁定與轉接在 `zk-native-ios` 模組，`native/ios-staticlib.sh` 建 `aarch64-apple-ios`／`aarch64-apple-ios-sim` 靜態程式庫，Xcode 連結，Swift 啟動時呼叫 `IosZkNative.install()`；目前接上 BBS（bbs-2023）；2026-12-18 iOS workflow 在 macOS 建置與連結成功，iDroid 執行尚未驗證 |；2026-12-25 起零知識的 Kotlin 程式經共用原生介面 `core/.../zk/ffi`（`native/generate-ffi-facade.py` 由 Gobley 的共用宣告產生，JVM 由 `JvmZkFfi` 接 JNA 綁定、iOS 由 `IosZkFfi` 接 cinterop 綁定），資產庫的 SHA-256 與 gzip 解壓改由原生程式庫處理（`files.rs`，JVM 無原生時退回 java.util.zip）；這一層也適用於日後的 Kotlin/Native 電腦版
| 8 | 改用有人維護的專案（2026-12-19 使用者決定：自寫的密碼學元件無法及時處理 CVE）：順序為原生（Rust crate）、維護中的 Kotlin 套件、JVM | 第一步完成：雜湊、AES／3DES、RSA PKCS#1 v1.5／PSS、ECDSA、SM2、Ed25519、點解壓與 secp256k1 金鑰還原改走 `crypto/CryptoChain`（見下方「密碼學鏈」）；自寫的 `Hashes`（SHA-3、SM3、Keccak）、`Secp256k1` 已刪除，`Signatures` 只讀 DER 結構不再自己運算；第二步完成：OpenPGP 改 rPGP（bcpg 退回）；第三步完成：Brotli 改用原生 brotli-decompressor（Kotlin 解碼器退回）；第四步完成：XML 解析改用原生 libxml2（使用者決定，自寫解析器退回）；第五步評估後保留 CMS 的 BER 讀取；第六步：cargo audit 與 Renovate 弱點警示 |
| 9 | OFD、C2PA 簽章檢查，GM/T 0010 SignedData，OFD 簽署與電子印章，PKCS#12 與 SM2 金鑰檔 | 完成（2026-12-25）：`C2paInspection`、`C2paSignatures`、`CawgIdentities`、`CoseCrypto`、`OfdInspection`、`OfdSignatures`、`GmSignedData`、`sign/OfdSigning`、`sign/OfdSeals`、`sign/Pkcs12`、`sign/SoftwareKeySigner` 搬到 commonMain，所有平台同一份；JVM 的 `pkcs12Signer` 先用共用程式，共用程式不收的檔案（見第 4 節）才走 KeyStore |

第 1 項的驗章支援 RSA PKCS#1 v1.5、RSASSA-PSS、ECDSA（P-256、P-384、P-521、secp256k1、brainpoolP256r1／P384r1／P512r1）與 SM2（SM3，預設 ID），2026-12-19 起也支援 Ed25519（RFC 8419）；DSA 回報「不支援的演算法」（檢查結果為未檢查，不判為失敗）。運算由第 8 項的密碼學鏈執行。`test-servers` 的 `PortablePkiTest` 以 Bouncy Castle 產生的簽章、CMS（DER、BER、SKI、無簽署屬性）、時戳、OCSP 與 CRL 比對；文件檢查的既有測試（`DocumentInspectorTest`、`LongTermSigningTest`、`DocumentSigningTest`、C2PA、zkPDF、電子護照等）在 JVM 上改走純 Kotlin 版後全數通過。

第 5 項的輸出與 Bouncy Castle 逐位元比對（`PortableSigningTest`、`LongTermSigningTest`）：CMS 各等級是 Bouncy Castle 重新編碼後不變的 DER，簽署者、簽章時戳與封存時戳以 Bouncy Castle 驗證通過，OCSP 請求與 `OCSPReqBuilder` 相同，時間、OID、整數與 SET OF 排序與其編碼器一致，自發憑證的延伸欄位與其產生的相同；`tools/dss-check`（EU DSS 6.5）驗證測試簽出的 PAdES、CAdES、ASiC-E、XAdES 由 B-B 到 B-LTA 全部 TOTAL_PASSED。

第 2 項通過 W3C JSON-LD 1.1 測試集的 expand、compact、toRdf 全部適用案例（1,081 項；未跑的是 JSON-LD 1.0 專屬、HTML 輸入與廣義 RDF），`JsonLdSuiteTest` 在環境變數 `DIW_JSONLD_SUITE` 指向 w3c/json-ld-api 的 tests 資料夾時執行；`PortableJsonLdTest` 每次以 Titanium 比對測試資料裡的 JSON-LD 文件（展開、壓縮、RDFC-1.0 正規化 N-Quads 與安全模式的拒絕都一致）。語言標籤比照 jsonld.js 與 Titanium 轉小寫，簽署的 RDF 才會與發證端一致。

第 4 項的 `PortableBrotliTest` 以 org.brotli:dec 比對 google/brotli 的測試串流（35 個，含靜態字典與轉換）、逐位元組截斷與隨機翻轉位元的損壞串流（兩邊同樣成功或失敗，唯一差異是新解碼器依 RFC 7932 第 3.4 節拒絕超出字母表的簡單前綴碼符號）與錢包自己的編碼器輸出；環境變數 `DIW_BROTLI_TESTDATA` 指向 google/brotli 的 tests/testdata 時另外比對全部原檔。

第 3 項的 `PortableXmlTest` 以舊的 JDK DOM 與正規化比對：內嵌的邊界案例（C14N 規格範例、實體、預設屬性、命名空間、UTF-16、billion laughs）、測試資料的 XML 與 OFD 內的 XML，每份文件比對六種正規化與每個元素子樹的結果；環境變數 `DIW_XMLTS` 指向 W3C XML 測試集（xmlconf）時，2,021 個檔案的接受與拒絕、正規化結果都與 JDK 相同。刻意不同的只有 XML 1.0 第五版的名稱字元與 1.x 版本號（JDK 依第四版）、XML 1.1 文件（當 1.0 讀），以及實體值裡 `&#13;` 保留為 CR（測試集的預期輸出如此，JDK 轉成 LF）。既有的 XAdES、公文、OFD、信任清單、C2PA 測試（165 項）全數通過。

第 6 項的 `PortablePrimitivesTest` 以 JDK 與 Bouncy Castle 比對 AES、CFB、AES Key Wrap、EAX、OCB、GCM、HKDF、Ed25519（含 RFC 8032 向量）、X25519 與 bzip2（含 Bouncy Castle 在高度重複資料上改寫的隨機化區塊）；`PortableOpenPgpTest` 以 Bouncy Castle 產生的 RSA、DSA／ElGamal、ECDSA／ECDH（P-256、P-384、P-521、brainpoolP256r1、brainpoolP512r1）、舊式 EdDSA 與 Curve25519、v4 與 v6 的 Ed25519／X25519 金鑰比對指紋、到期、旗標與重新編碼，驗證其 v3、v4、v6 簽章（各雜湊、二進位與文字），由 Bouncy Castle 解開共用程式加密的訊息（v6 收件人時為 SEIPD v2 OCB），並解開 Bouncy Castle 以 AES、3DES、SEIPD v2（EAX、OCB、GCM）、LibrePGP AEAD 與 ZIP、ZLIB、BZip2 壓縮加密的訊息；裝有 gpg 時另以 GnuPG 2.4 的 RSA、Ed25519／Cv25519、NIST P-384、brainpoolP256r1 金鑰互相加解密（含 GnuPG 預設的 OCB 封包）與驗證其簽章。不支援的演算法：CAST5、IDEA、Blowfish、Twofish、Camellia（解密時回報）、RIPEMD-160 雜湊與 Ed448／X448（簽章回報為無法驗證）、LibrePGP v5 金鑰的簽章。文字簽章（0x01）的換行與 Bouncy Castle 相同：前面不是 CR 的 LF 轉成 CR LF，單獨的 CR 不變。v6 主金鑰的到期依 RFC 9580 讀直接金鑰簽章（Bouncy Castle 1.87 不讀）。

第 7 項的做法：JVM 與 Android 仍用 UniFFI 官方產生的 JNA 綁定（介面代理）。Gobley 的 JVM 綁定改為 JNA 直接對應，電腦原生版的 GraalVM 設定（`:test-servers:uniffiNativeMetadata`）要整份改寫並重新驗證，換來的只是同一套產生器，所以先不換。Kotlin/Native 只在 macOS 處理 cinterop，含 cinterop 的模組在 Linux 會停用 iOS 編譯，所以綁定放在獨立的 `zk-native-ios` 模組，App 只在 macOS 主機依賴它；core 的 iOS `Bbs` 經 `BbsEngine` 介面取得實作，Linux 仍能編譯 core 與 App 的 iOS 程式。綁定的型別檢查曾以暫時的 linuxX64 目標在 Linux 通過。Rust 靜態程式庫只能在 macOS 建（依賴需以 Xcode 連結），Kotlin framework 為靜態，`libdiw_zk.a` 由 Xcode 專案的 `OTHER_LDFLAGS` 連入。

### 密碼學鏈（第 8 項）

`core/.../crypto/CryptoChain` 依序詢問三層，第一個不是 null 的回答就是結果（驗章的 false 也是最終結果）；某層不提供某演算法、某種金鑰或某種輸入時回答 null，交給下一層：

1. 原生：`native/diw-zk-ffi/src/crypto.rs`，只把名稱與位元組格式對應到 RustCrypto 的 crate（`rsa` 0.10、`p256`／`p384`／`p521`／`k256` 0.14、`bp256`／`bp384`、`sm2`、`sm3`、`sha1`／`sha2`／`sha3`／`md-5`、`aes`／`des`／`cbc`／`ecb`）與 `ed25519-dalek` 3.0（`verify_strict`，拒絕小階金鑰）。JVM 與 Android 在 `ZkNative` 載入程式庫後放上 `NativeCrypto`；iOS 由 `IosZkNative.install()` 放上 `IosNativeCrypto`。RSA PKCS#1 v1.5 依 RFC 8017 9.2 註 2 同時接受有無 NULL 參數的 DigestInfo，簽章前導零補齊或去除；ECDSA 先把 s 正規化為低值（secp256k1 的 crate 只收低 s）。brainpoolP512r1 與 MGF1 雜湊不同於內容雜湊的 PSS 沒有對應 crate，交給下一層。
2. 維護中的 Kotlin 套件：`LibraryCrypto` 用 cryptography-kotlin 0.6.0（JVM 與 Android 走 JDK 的 JCA 提供者，以 `CryptographyProvider.JDK()` 取得，不經服務載入；iOS 走 CommonCrypto 與 Security framework）與 KotlinCrypto hash 0.8.0（SHA-3、Keccak，純 Kotlin）。RSA 需要原始訊息（提供者自己雜湊），只有雜湊時回答 null；SM2、3DES、金鑰還原不提供。
3. JVM：`JvmCrypto` 用 Bouncy Castle（以雜湊驗章時用輕量 API：`NONEwithRSA` 對 DigestInfo、`PSSSigner.createRawSigner`、`ECDSASigner`、`SM2Signer`）與 JCA 的區塊加密，涵蓋鏈上所有演算法。iOS 這一層是系統的 CommonCrypto（雜湊、AES、3DES）。

私鑰簽署（第 9 項的 PKCS#12 軟體金鑰）也走這條鏈：ECDSA（P-256、P-384、P-521，RFC 6979 決定性）、SM2 與 ML-DSA（由 32 位元組種子展開）由原生層簽，Bouncy Castle 也能簽 ML-DSA，SM4 解密在原生層與 Bouncy Castle，原生層不簽 RSA（`rsa` crate 的私鑰運算不是常數時間，RUSTSEC-2023-0071），RSA 由 `LibraryCrypto`（JDK 提供者、iOS 的 Security framework）或 Bouncy Castle 簽；PKCS #12 舊式加密需要的 RC2 也在原生層與 Bouncy Castle。每個簽章回傳前都以憑證驗過。`CryptoChainTest` 讓每層的簽章由 Bouncy Castle 與 JDK 驗證，`Pkcs12InteropTest` 讀 JDK、Bouncy Castle（含 3DES、RC2 舊式加密與 PBMAC1）與 OpenSSL（含 `-legacy`）產生的檔案，並確認共用程式產生的 SM2 金鑰檔可由 Bouncy Castle 與 OpenSSL 開啟（JDK 沒有 SM2 曲線）。

`DocCrypto`（雜湊、AES、3DES、Keccak、以太坊位址還原）、`PlatformCrypto` 的 JOSE 部分（RS*／PS*、SHA-256、點解壓、ECDSA）、`Signatures`（CMS、PDF、XML、OFD、時戳、OCSP、CRL 的驗章）與 OpenPGP 的 RSA、ECDSA、Ed25519 驗章都經過這條鏈。`test-servers` 的 `CryptoChainTest` 對每一層分別以 Bouncy Castle 與 JDK 比對雜湊（含 SM3、Keccak）、AES 與 3DES、RSA（1024／2048 位元，PKCS#1 有無 NULL、去掉前導零的簽章、PSS 各鹽長）、七條曲線的 ECDSA（壓縮與未壓縮點、20／32／64 位元組雜湊、高 s）、SM2（預設與自訂 ID）、Ed25519 與 secp256k1 還原；CI 的 JVM 測試帶有 Rust 程式庫，三層都會跑到，本機 `DIW_ZK_NATIVE=skip` 時可用 `DIW_ZK_NATIVE_LIBRARY` 指向自建的 `native/target/release/libdiw_zk.so`。

第二步（OpenPGP）完成：引擎改為 rPGP 0.23.1（`native/diw-zk-ffi/src/pgp.rs`，JVM 與 Android 的 `NativePgpEngine`、iOS 的 `IosNativePgpEngine`），JVM 與 Android 沒有原生程式庫時、或 rPGP 回報不支援時用 Bouncy Castle bcpg（`BcPgpEngine`，`PgpEngines.Chain`）；引擎只回報事實，信任規則仍在共用的 `OpenPgpInspection`／`PgpFacts`。rPGP 不處理 brainpoolP512r1 的 ECDSA、雜湊短於曲線長度的 ECDSA（RFC 9580 禁止）、加密給 ElGamal 與部分 GnuPG AEAD 封包，iOS 沒有 bcpg，這幾項在 iOS 無法驗證或加密（見 openpgp.md 第 4 節）。自寫的 `EcMath`、`Curve25519`、`Aes`、`BlockModes`、`util/Bzip2` 與 OpenPGP 封包、憑證、訊息程式已刪除；OpenPGP 卡解密用的 AES Key Wrap 改走鏈上的 `KW` 模式（RustCrypto aes-kw、Bouncy Castle `RFC3394WrapEngine`）。

第三步（Brotli）完成：原生程式庫載入後由 Dropbox 的 brotli-decompressor 6.4.2 解碼（`native/diw-zk-ffi/src/brotli.rs`，`NativeBrotli`／`IosNativeBrotli` 放上 `Brotli.native`），沒有程式庫時用 google/brotli 的 Kotlin 解碼器；原生解碼器拒絕大視窗串流、串流後的多餘位元組，並和 google/brotli 的 C 解碼器一樣拒絕不為零的填充位元（Kotlin 解碼器放行）。`PortableBrotliTest` 每項都對兩個解碼器各跑一次，原生解碼器的損壞串流結果須與 Kotlin 解碼器相同（填充位元除外），google/brotli 全部 45 個測試串流兩者皆通過。bzip2 只用在 OpenPGP，已隨 rPGP 改用 libbz2-rs-sys。

XML（第四步）評估：xmlutil 0.91 的 `KtXmlReader` 會略過 DTD 的 ATTLIST，不補預設屬性也不認 ID 型別，而 C14N 要算入預設屬性、XAdES 以 ID 找被簽元素，換過去會改變含 DTD 文件的簽章結果；Rust 的 roxmltree、quick-xml 也不處理屬性預設值。2026-12-24 使用者決定改用原生 libxml2：

- 原始碼：libxml2 2.15.4 官方發行檔（download.gnome.org，SHA-256 98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821）中解析器需要的檔案放在 `native/vendor/libxml2`，`native/diw-libxml2` 以 cc 編成靜態庫（只開執行緒，不含 HTTP、目錄、iconv、ICU、zlib、驗證、XPath、輸出），所以 Android、iOS、Linux（含 Zig 相容版）、macOS、Windows 都同一份建置。維護狀況：原維護者 2025-09 卸任，2026 年起由新維護者持續修正並發版（2.15.2 到 2.15.4）；README 仍寫著不建議處理不受信任的資料，所以這裡關掉所有外部載入並保留預設的實體放大限制。升級時換掉 vendor 目錄並更新 `diw-libxml2/build.rs` 的版本號。
- 轉接：`diw-libxml2/csrc/diw_xml.c` 以 SAX2 讀取（XML_PARSE_NOENT、DTDATTR、NO_XXE、NONET、NO_SYS_CATALOG、IGNORE_ENC，另設拒絕一切的 resource loader），把內容寫成事件流，Kotlin 的 `XmlEvents` 依此建同一棵 `DomDocument`；位元組的解碼仍在 Kotlin（Big5、GB18030 等不需要 iconv）。JDK 也接受的命名空間錯誤（實體、記號、處理指令名稱含冒號，`:a` 這類名稱，不是合法 URI 的命名空間名稱）不當成錯誤，其餘命名空間錯誤與 Kotlin 解析器一樣拒絕。
- 順序：`XmlParser.native` 在原生程式庫載入時設定，之後所有解析走 libxml2；載入失敗或程式庫無回應時用自寫解析器。App 啟動時就在背景載入原生程式庫（`WalletModel` 呼叫 `zk.probe()`），密碼學、OpenPGP、Brotli 與 XML 的原生引擎因此一開始就生效。
- 比對：`PortableXmlTest` 兩個解析器都跑，W3C XML 測試集 2,017 個檔案與 JDK 結果相同；另有 4 個檔案 libxml2 依規格判定而 JDK 不同（E13、E18 的未宣告實體、ibm69n05、uri01），已註明。差異：libxml2 在實體展開超過輸入五倍（且超過 1 MB）時拒絕，自寫解析器與 JDK 允許到 5,000 萬字元。兩者的元素巢狀與 DTD 內容模型的括號巢狀都限制 256 層、實體巢狀 20 層（樹以遞迴走訪，過深的文件在解析時就拒絕）。

CMS／OCSP（第五步）評估：簽章運算已走密碼學鏈，剩下的是 ASN.1 結構讀取（`core/.../pki` 的 `Ber`、`Cms`、`Revocation`、`TimeStamps`）。維護中的選項都只收 DER：Multipaz 的 `org.multipaz.asn1` 遇到不定長度直接拒絕（"Indeterminate length not supported"），RustCrypto 的 `der`／`cms` crate 也只解 DER，而 PDF 與 .p7m 的 CMS 實際上常是 BER，所以保留自寫的 BER 讀取（Kotlin 有邊界檢查，`PortablePkiTest` 以 Bouncy Castle 交叉比對）。

相依弱點檢查（第六步）：`native/.cargo/audit.toml` 是 `cargo audit` 的設定（在 `native/` 執行）。2026-12-24 的檢查修掉 rsa 0.9（Marvin）、curve25519-dalek 4、serde_json 1.0.154 與被撤回的 serde 1.0.229（rPGP 升到 0.23.1、釘選版本更新）；留下兩筆並寫明理由：crypto-bigint 0.5 只經 zkryptium 的 bls12_381_plus 與 TLSNotary 進來，tracing-subscriber 0.2 只是 ark-relations 的相依且沒有安裝 subscriber。使用者不要另加 CI 檢查（避免依賴更新混亂），所以不加 workflow：弱點由現有的 Renovate 追蹤，`renovate.json` 除了 GitHub 弱點警示（`vulnerabilityAlerts`）也開了 `osvVulnerabilityAlerts`，OSV 資料庫含 RustSec 公告，有修正版時開安全更新 PR；`cargo audit` 只在手動檢查時執行。

尚未換掉的自寫元件：C14N（沒有維護中的 Kotlin 實作；libxml2 的 c14n 需要它自己的樹，未採用）；JSON-LD 沒有維護中的 Kotlin 多平台實作，JVM 可退回 Titanium。

Kotlin/Native 直接以 cinterop 使用 C 與 Objective-C（結構、指標、回呼；靜態程式庫連進執行檔），C++ 要包 `extern "C"`，Swift 要經 `@objc`；回呼不能捕捉閉包（用 `StableRef`），記憶體以 `memScoped` 管理。

## 7. 建置與 CI

- Linux 能編譯 iOS 的 Kotlin（`:core:compileKotlinIosArm64`、`:app:compileKotlinIosArm64`），連結 framework 與產生 `.ipa` 要 macOS、Xcode 與 XcodeGen。`zk-native-ios`（cinterop）與 Rust 靜態程式庫（`native/ios-staticlib.sh`，需 rustup，自動安裝 `rust-toolchain.toml` 指定的版本與 iOS 目標）也只能在 macOS 建置；Xcode 專案的建置前步驟會先建靜態程式庫再跑 Gradle。
- CI 的 iOS workflow（`.github/workflows/ios.yml`）在 push 到 main 與 pull request 時於 macOS 執行：編譯、`tools/ios-build.sh device Release` 與 `simulator Debug`，上傳 `ios` Artifact（保留 14 天）。`.ipa` 為 ad-hoc 簽章：iDroid 與側載工具（以使用者自己的憑證重簽）可用，App Store 與 TestFlight 需要正式簽章，尚未設定。
