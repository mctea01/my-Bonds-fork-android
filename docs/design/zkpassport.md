# zkPassport 支援與整合：研究與方案

性質：規格。撰寫日期：2026-11-05。方案已定（第 8 節，2026-11-05 使用者決定）；Z1 到 Z4、本專案 OPRF 與「交給自己的證明器」都已實作並合併進 main（PR #121、#127），人臉比對不提供。各小節內註明日期的段落是實作時的更正與進度。目前狀態見 [專案現況](../STATUS.md)。

標記：**【確認】** 已讀過 zkPassport 原始碼（`zkpassport/circuits`、`zkpassport/zkpassport-packages`、`zkpassport/noir_rs`、`zkpassport/zkpassport-docs`，2026-11-04 的 main）或本 repo 程式碼；**【推論】** 依已知資料推論，需在實作時驗證。

P4 的設計文件（`p4-zkp.md`、`p4-circuits.md`、`p4-work-packages.md`）在同一個資料夾，本文以檔名引用。

## 1. 結論

建議把 zkPassport 當成「電子護照（ICAO 9303 晶片證件）」這種新文件的零知識證據，掛進既有的「一份文件、一張衍生憑證、多層證據」架構，而不是另做一個獨立功能。分四層，依序做：

| 層 | 做什麼 | 價值 | 大小 |
|---|---|---|---|
| Z1 電子護照文件 | 以 NFC 讀取護照晶片（BAC／PACE），做被動驗證（SOD 簽章、DSC 到 CSCA），存成文件分頁的一種證件，有結構化預覽與卡面 | 其他三層的基礎；不依賴 zkPassport 服務也能用 | 中 |
| Z2 zkPassport 查驗 | 查驗分頁產生 zkPassport 請求 QR，由使用者的 zkPassport App（或本錢包）回應，在本機驗證證明 | 可以查驗任何 zkPassport 使用者 | 中 |
| Z3 zkPassport 相容回應 | 本錢包掃描網站或 App 的 zkPassport 請求 QR，用 Z1 讀到的護照資料以 zkPassport 的公開電路產生證明並回應 | 使用者不必另裝 zkPassport App；同一份護照資料同時服務本專案與 zkPassport 生態 | 大 |
| Z4 文件與憑證整合 | 護照衍生 SD-JWT VC（含 zkPassport 證據）、以 bind 電路把證明綁到持有者金鑰、ISO 23220 Photo ID mdoc、年齡證明多一種後端、護照與其他文件的關聯 | 使用者要的「既有功能與 zkPassport、文件、憑證整合」 | 中到大 |

FaceMatch 與加鹽唯一識別碼（OPRF）：zkPassport 的版本綁定官方 App 的應用程式識別碼與 TACEO 的 OPRF 節點，本錢包產生的這兩種證明一定會被 zkPassport 的查驗端拒絕（第 3.5 節）。依使用者決定，本專案仍以同一批電路完成這兩項，改用本專案自己的值（本 App 的 app id、Play Integrity 金鑰、本專案的 OPRF 金鑰，私密的部分以 secret 保存），在本專案的查驗端可以驗證（第 5.5 節）。

可行性的關鍵事實：

- zkPassport 的證明系統與 P4 相同（Noir 電路、Barretenberg UltraHonk），電路以 Apache-2.0 公開，查驗端只核對驗證金鑰雜湊是否在 zkPassport 的電路註冊表裡，不核對是哪個 App 產生的（FaceMatch 除外）。所以本錢包用同一批電路產生的證明，一般的 zkPassport 查驗端會接受。【確認：`zkpassport-sdk/src/public-input-checker.ts` 只在 FaceMatch 核對 app id hash】
- zkPassport 已把 App 端的輸入產生（`zkpassport-core`）、請求流程狀態機（`zkpassport-ffi` 的 `driver.rs`）與 bridge 協定（`zkpassport-bridge`）移植成 Rust，授權 MIT，可以直接放進本專案的 `native/` 工作區。【確認：`zkpassport-packages/rust/Cargo.toml` 的 `license = "MIT"`】
- 臺灣護照在 zkPassport 的支援清單上（`passport_support: 1`），中國大陸護照也是；臺灣身分證沒有晶片，不適用。【確認：`registry-sdk/src/document-support-rules.json` 的 TWN、CHN 項目】
- 主要成本是 Barretenberg 版本：zkPassport 用 barretenberg-rs 6.0.0（bb.js v6），P4 釘選 bb 2.1.9，證明與驗證金鑰格式很可能不相容。決定把 P4 的 bb 升到 v6.0.0，全專案只留一套（第 4.2 節）。

## 2. zkPassport 是什麼

zkPassport（Obsidion Labs）讓使用者以手機 NFC 讀取護照、身分證或居留證的晶片，在手機上產生零知識證明，只揭露查驗方要求的屬性（年齡、國籍、姓名等），同時證明證件是發證國簽發且未被竄改。【確認：zkpassport-docs `intro.md`、`faq.md`】

### 2.1 元件與授權

| 元件 | 內容 | 授權 | 本專案可用的方式 |
|---|---|---|---|
| `zkpassport/circuits` | Noir 電路，約 10 類（sig-check DSC 與 ID data、data-check integrity、disclose、compare age／birthdate／expiry、inclusion／exclusion 國籍與發證國、sanctions、bind、facematch、oprf-auth、outer 聚合），依簽章演算法與 TBS 長度展開成數百個 package | Apache-2.0 | 不必自己編譯：查驗端與持有端都用 zkPassport 發佈的封裝電路（含 vkey），以 SHA-256 與註冊表核對 |
| `zkpassport-packages` | TypeScript SDK（`@zkpassport/sdk`）、UI 按鈕、utils、registry SDK 與合約、bridge 測試伺服器、Rust 移植 | SDK、UI、registry-sdk、bridge 為 Apache-2.0；Rust 工作區為 MIT；utils、合約、explorer 的 package.json 沒有寫授權 | 以 Rust crate 引用 `zkpassport-core`、`zkpassport-bridge`、`zkpassport-ffi` 的 driver；TypeScript 只當行為依據 |
| `zkpassport/noir_rs` | Noir 執行與 bb 證明、驗證的 Rust 包裝（zkPassport 的 fork） | Apache-2.0 | 可作為 Z2、Z3 的證明後端 |
| zkPassport 行動 App | React Native，含 128 MB SRS（2^21）、47 MB FaceMatch 模型 | 尚未開源（官方說正式上架後才開源） | 只能互通，不能引用 |
| 服務端 | bridge（`wss://bridge.zkpassport.id`）、電路 CDN（`circuits2.zkpassport.id`）、憑證包（`certificates.zkpassport.id`、IPFS）、制裁清單、查驗 API（`verifier.zkpassport.id`）、dashboard、雲端證明器（壓縮證明用） | 服務條款 | 見第 6 節：每一項都有自架或替代方式，FaceMatch 以外都不是必要 |

【確認】版本：電路 0.21.1、Noir 1.0.0-beta.22、SDK 依賴 `@aztec/bb.js` 5.0.0 與 `@aztec-foundation/bb.js` 6.0.0；電路版本 0.22.0 以上用 bb v6。

### 2.2 證明的組成

一次完整的查驗至少四個子證明【確認：`faq.md`、`rust/crates/zkpassport-core/src/outer.rs`】：

1. `sig_check_dsc_*`：CSCA 對 DSC 的簽章，CSCA 屬於憑證註冊表的 Merkle 樹（公開輸入含憑證樹根）。
2. `sig_check_id_data_*`：DSC 對 SOD 簽署屬性的簽章。
3. `data_check_integrity_*`：DG1 等資料群組的雜湊與 SOD 相符，並檢查效期。
4. 揭露或述詞證明，一項要求一個：`disclose_bytes`、`compare_age`、`inclusion_check_nationality`、`exclusion_check_sanctions`、`bind` 等。

前三個是「基礎證明」，掃描證件後就產生並快取（10 到 50 秒，RSA 不超過 1 GB 記憶體，P-521 或 brainpoolP512r1 可到 2 GB）；第 4 類在使用者同意請求時才產生（1 到 10 秒）。子證明之間以 Poseidon2 承諾串接（`comm_in`／`comm_out`）。另有 `outer` 聚合證明（`compressed`、`compressed-evm` 模式），由 zkPassport 的雲端證明器產生，用於鏈上驗證。

## 3. 協定與信任模型

### 3.1 請求

查驗方的 SDK 產生網址（QR 或連結）【確認：`zkpassport-sdk/src/index.ts` `_getUrl`】：

```
https://zkpassport.id/r?d=<網域>&t=<請求 ID>&c=<base64 查詢 JSON>&s=<base64 服務資訊>
  &p=<查驗方公鑰>&m=<fast|compressed|compressed-evm>&v=<SDK 版本>&dt=<最早可接受的 integrity 證明時間>
  &dev=<0|1>[&nt=<唯一識別碼種類>][&oprf_k=…][&r=<返回深層連結>]
```

`/c` 是 iOS App Clip 的路徑。查詢 JSON 是每個屬性一項：`disclose`、`eq`、`gte`／`gt`／`lte`／`lt`／`range`（年齡、出生日期、效期）、`in`／`out`（國籍、發證國）、`sanctions`、`facematch`、`bind`（使用者地址、chain id、自訂資料）。服務資訊含名稱、logo、用途、scope、chain。

### 3.2 傳輸（bridge）

查驗方與持有端經 bridge 中繼的 WebSocket 通訊，bridge 只轉送密文【確認：`rust/crates/zkpassport-bridge/src/lib.rs` 的協定註解與實作】：

- secp256k1 ECDH，公鑰 33 bytes 壓縮格式。信封有兩版，由請求連結的 `bv` 決定，持有端在 handshake 以 `v` 告知（2026-12-24 起本錢包兩端都支援，產生的連結帶 `bv=2`，沒有 `v` 的 handshake 仍當第 1 版接受）：
  - 第 1 版：AES-256-GCM 的金鑰直接取共享點壓縮編碼的前 32 bytes，沒有 KDF；nonce 為 `sha256(bridge_id)[0..12]`，同一個工作階段的每一則訊息都用同一個 nonce。
  - 第 2 版（@obsidion/bridge 0.13）：每個方向各一把金鑰，HKDF-SHA256（ikm 為共享點的 X，salt 為建立者公鑰接持有端公鑰，info 為 `obsidion-bridge v2 creator-to-joiner` 或 `joiner-to-creator`）；每則訊息新的 nonce，格式 `0x02 ‖ nonce(12) ‖ 密文 ‖ tag`；附加資料為 `0x02 ‖ 方向 ‖ 外層 JSON-RPC id`，換 id 重送或反射回送都打不開。實作在 `ZkPassportBridgeChannel`，以 @obsidion/bridge 的 envelope-v2 測試向量檢查（`ZkPassportBridgeEnvelopeTest`）。
- 訊息為 JSON-RPC：持有端送 `accept`／`reject`、每個子證明一則 `proof`（`proof`、`vkeyHash`、`version`、`name`、`total`）、最後 `done`（查詢結果），失敗送 `error`。內文 deflate 後 base64、分段。
- bridge 在轉送時加上來源連線的 `Origin`；持有端以 `ooc` 參數可取得建立者連線的 origin。

### 3.3 查驗

`verify()` 的本機路徑【確認：`index.ts` `verifyLocally`、`public-input-checker.ts`、`bb-verifier.ts`】：

1. 依電路版本取電路清單（manifest），每個子證明的 vkey 雜湊必須在清單裡，清單的根要等於鏈上電路註冊表的根。
2. 以 bb 驗證每個 UltraHonk 子證明。
3. 重算公開輸入並核對：憑證樹根在鏈上憑證註冊表中且以證明日期為準有效、`current_date` 與 `dt`、網域與 scope 的雜湊、查詢參數承諾、子證明之間的承諾串接、FaceMatch 的 app id 與 attestation 根金鑰。
4. 失敗時可退回 zkPassport 的查驗 API（`verifierMode` 可強制只用本機）。

註冊表合約在 Ethereum 主網（chain 1，也支援 Base 8453），測試網為 Sepolia；SDK 預設用內建 RPC，0.18 起可設定自己的 `rpcUrl`。

### 3.4 唯一識別碼

未加鹽時，唯一識別碼是 Poseidon2(證件資料、網域、scope)：同一份證件對同一服務固定、跨服務不同；但完整知道晶片資料的人（例如發證國）也能算出。加鹽版本用 vOPRF，且要求 strict FaceMatch。【確認：`faq.md`、`api.md`】

### 3.5 FaceMatch 與 App 綁定

FaceMatch 電路在 Android 上驗證 Play Integrity 權杖與 Android 金鑰證明鏈，並把 app id 雜湊放進參數承諾；SDK 只接受 zkPassport 官方 App 的兩個值（iOS `YL5MS3Z639.app.zkpassport.zkpassport`、Android `app.zkpassport.zkpassport`）。【確認：`zkpassport-sdk/src/constants.ts`、`public-input-checker.ts` 第 2132 行附近、`circuits/src/noir/bin/facematch/android`】因此本錢包不可能產生被一般查驗端接受的 FaceMatch 證明；這也是加鹽唯一識別碼不可用的原因。

## 4. 與本專案的契合點

| 項目 | 本專案現況 | zkPassport | 結論 |
|---|---|---|---|
| 證明系統 | Noir beta.15＋bb 2.1.9，UltraHonk ZK（P4 `native/circuits/VERSIONS`）【確認】 | Noir beta.22＋barretenberg-rs 6.0.0【確認】 | 同一家族，版本不同（4.2） |
| SRS | P4 已下載 Aztec 儀式的 BN254 g1 前綴（134,217,792 bytes）【確認：p4-status】 | App 內建 128 MB，涵蓋 2^21 | 同一份公開儀式，可共用一份資產【推論：需比對前綴雜湊】 |
| NFC | `core/document/card` 有 `CardChannel` 抽象，Android 以 `IsoDep` 讀自然人憑證（`AndroidNfcReaders.kt`）【確認】 | 晶片讀取在未開源的 App 內 | 護照讀取（BAC／PACE、安全訊息）要自己寫，可重用 `CardChannel` 與 NFC 掃描畫面 |
| 信任 | `TrustRegistry` 的角色有 ISSUER、VERIFIER、DOCUMENT、TSA 等，沒有證件 CSCA【確認：`TrustRegistry.kt`】 | 鏈上憑證註冊表 | 新增 CSCA 錨點（4.3） |
| ZK 後端 | `ZkProofEngine` 以後端名稱與電路識別碼區分（p4-zkp.md 第 4 節） | — | 新增後端 `zkpassport-ultrahonk` |
| mdoc | Multipaz 0.102 有 ISO 23220 Photo ID doctype，含 `org.iso.23220.datagroups.1`（dg1 到 dg16、sod）【確認：Multipaz `PhotoID.kt`】 | — | Z4 的標準出示路徑 |
| 影像與人臉 | Multipaz 有 `multipaz-jpeg2000`（DG2 相片常為 JPEG 2000）與 `multipaz-facenet`【確認：Multipaz repo】 | FaceMatch 用自家模型與裝置證明 | DG2 預覽用 jpeg2000；本機人臉比對只能作為本錢包自己的 T3 證據 |

### 4.1 NFC 讀取護照

- 實作 ICAO 9303 第 10、11 部分：MRZ（相機 OCR 或手動輸入號碼、生日、效期）導出 BAC 金鑰；優先 PACE（EF.CardAccess），退回 BAC；安全訊息（3DES 或 AES）；讀 EF.COM、EF.SOD、DG1、DG2，選讀 DG11、DG12、DG14、DG15。
- 被動驗證：SOD（CMS SignedData）簽章以 DSC 驗證、DSC 以 CSCA 驗證、各 DG 雜湊與 SOD 相符；沿用 P3 的 CMS 與 X.509 程式碼。
- 防複製：有 DG14 時做 Chip Authentication，有 DG15 時做 Active Authentication；結果寫在證件詳情，不影響 zkPassport 證明（zkPassport 不做這兩項【推論：電路沒有 CA／AA 相關 package】）。
- 函式庫：建議以 Kotlin 自行實作在 `commonMain`（Apache-2.0，可跨平台與兜底）；JMRTD 0.8.1 功能完整但為 LGPL-3.0，只建議當測試對照。
- MRZ 相機 OCR：Android 可用 ML Kit 文字辨識【推論】；一律保留手動輸入。

### 4.2 Barretenberg 版本

zkPassport 的證明要用它發佈的 vkey 與相同 bb 版本驗證；本專案的 zkPDF 釘選 bb 2.1.9（aztec-packages `v2.1.9`，以 `native/zkpdf-prover/tools/build_bb.py` 從原始碼靜態建置，Android 每個 ABI 的 `.so` 約 15 到 16 MB）【確認】。zkPassport 用 barretenberg-rs 6.0.0（對應 aztec-packages `v6.0.0`，目前最新的 tag）【確認】。

使用者 2026-11-05 指出原生函式庫已經偏大，要求評估升級。建議**把 P4 的 bb 升到 v6.0.0，全專案只留一套 bb**，不要兩套並存：

- bb 只被 zkPDF 使用；OpenAC 用 Spartan2、zkTLS 用 TLSNotary、Longfellow 由 Multipaz 提供，都不受影響【確認：`native/*/Cargo.toml`】。
- 要改的地方：`build_bb.py` 的 tag 與 REVISION、`cpp/bridge.cpp` 對 `bbapi` 的呼叫（v2 到 v6 之間 API 有變動【推論】）、Noir 從 beta.15 升到與 bb v6.0.0 搭配的 v1.0.0-rc.3（P4 串 2026-11-05 查證；rc.3 沒有官方 release 執行檔，要以 cargo 自行建置，且移除了 `--bounded-codegen`）、`zkpdf-prover` 的 acvm／noirc_abi 版本；zkPDF 電路原始碼與 `PUBLIC_SPEC.md` 的 v1 公開輸入不變，只重新編譯並更新 `VERSIONS` 的 ACIR 與 VK 雜湊，重新發佈 zkpdf 的 Release 資產與簽署的範本包。
- 驗證方式：P4 既有的 zkPDF 回歸測試、正負向測試向量與實機量測（證明時間、記憶體峰值）都要在新版本重跑，結果不得變差到超出 p4-zkp.md 第 8 節的門檻。
- 升級後 zkPassport 的證明與 zkPDF 共用同一個 bb 與同一份 SRS；zkPassport 需要的 Noir 執行（witness 產生）也與 zkPDF 共用 acvm。zkPassport 發佈的電路包以 Noir beta.22 編譯，rc.3 的 acvm 能否讀取 beta.22 的 ACIR 序列化格式要在 Z2 開始時先驗證【推論】；bb v6 本身就是 zkPassport 用來證明 beta.22 電路的版本，所以 bb 端可以共用；不相容的只會是產生 witness 的 acvm。不相容時，在 zkPassport 這邊另外鎖一版 beta.22 的 acvm（純 Rust，不含 bb，體積小，Cargo 可以重新命名並存）。不採用以 rc.3 重新編譯 zkPassport 電路，因為編譯結果不同時 vkey 雜湊就對不上它的註冊表。
- 附帶好處：`build_bb.py` 目前因 v2.1.9 的 POSIX 依賴而不支援 Windows，v6 是否改善要在升級時確認【推論】。

時間點：在 P4 收尾前（M4b 正式範圍凍結前）由 P4 升級，zkPDF 的正式資產只發佈一次（第 8 節第 8 項）。

2026-11-06 實測更正：zkPassport 目前發佈的 0.21.1 電路以 bb 5.0.0 產生 vkey 與證明（SDK `bb-verifier.ts`：0.22.0 起才用 bb v6，0.22.0 尚未發佈）。以 compare_age 與 zkpassport-packages 的測試向量核對：Noir rc.3 的 acvm 可以讀取並執行 beta.22 的 ACIR；bb v6 由同一份 ACIR 算出的 vkey 與發佈的不同；bb.js 5.0.0 的證明 bb v6 不接受，bb v6 的證明 bb.js 5.0.0 也不接受。所以只用 bb v6 時，0.21.1 的證明不能在本機查驗或產生，要等 0.22.0，或另外加入 bb v5（使用者決定中）。

不採用的做法：兩套 bb 並存（每個 ABI 多約 15 MB，且兩套靜態 C++ 可能符號衝突）；只用 zkPassport 的查驗 API（違反盡量不依賴伺服器與隱私原則，只當可選退回）。

### 4.3 信任分級

zkPassport 的證明只證明「DSC 由憑證註冊表裡的某個 CSCA 簽發」，註冊表由 zkPassport 維護。本專案自己判定：

- 下載該憑證樹根對應的憑證包，重算樹根與鏈上值相符。證明不會揭露用了樹中哪一張 CSCA，所以只有在請求同時揭露發證國（或以 `in` 限定發證國）時，才能以本專案的 CSCA 錨點判定：憑證包中該國的 CSCA 全部在錨點中為 T2，否則 T3。沒有發證國資訊時一律 T3，畫面寫「依 zkPassport 註冊表」。Z2 建立請求時預設加上發證國揭露，讓結果可以判到 T2。
- CSCA 錨點來源：ICAO PKD 主清單（Master List）、德國 BSI 與法國 ANTS 等公開的主清單、各國公開的 CSCA；臺灣護照 CSCA 的公開來源要查證【推論：外交部領事事務局】。以新角色 `TrustRole.TRAVEL_DOCUMENT`（CSCA）加入 `TrustRegistry`，沿用「使用者可匯入、測試憑證加標記」的規則。
- Z1 的被動驗證直接以 CSCA 錨點判定，不經 zkPassport。
- `devMode` 的模擬護照（發證國「Zero Knowledge Republic」，ZKR）只在測試環境接受並加測試標記。

## 5. 方案細節

### 5.1 Z1 電子護照文件

- 加入證件畫面新增「電子護照（NFC）」：MRZ 掃描或輸入、NFC 讀取、被動驗證結果、確認後存檔。
- 文件分頁的結構化預覽：個人（姓名、國籍、出生日期、性別）、證件（種類、號碼、發證國、效期）、晶片（被動驗證、CA／AA、DSC 與 CSCA）、DG2 相片（JPEG 2000 經 `multipaz-jpeg2000` 解碼）；卡面影像用於 DC API 選擇。
- 原始 DG 與 SOD 以 App 私有儲存加密保存，DG2 屬敏感資料；同一本護照重讀時更新而非新增，換發的新護照與舊護照可並存（沿用文件並存規則）。
- 不依賴 zkPassport 的任何服務，可單獨交付。

實作狀態（2026-11-06，Z1 完成）：

- 核心在 `core/document/mrtd`：機讀區解析（`Mrz`：TD1、TD2、TD3，檢查碼，名字以 `<` 分段全部保留，DG11 的完整姓名另外顯示；姓名可能被截斷時加註）、BAC 與 PACE（`MrtdAccess`：通用對應 GM，ECDH 與 DH，標準參數 0 到 2、8 到 18，3DES 與 AES 128／192／256）、安全通訊（`SecureChannel`）、晶片驗證 CA（v1 3DES 與 AES）、主動驗證 AA（RSA ISO 9796-2 與 ECDSA，挑戰與回應保存，查驗時重新驗證）、LDS 解析（`Lds`：COM、DG1、DG2 相片、DG5、DG11、DG12、DG14、DG15）、讀取流程（`MrtdReader`）。讀取結果是 `MrtdDump`（`urn:diw-wallet:emrtd:1` 的 JSON，副檔名 `.emrtd.json`），存成一般檔案，隨文件加密保存。
- 被動驗證在 `MrtdInspection`：SOD 的 CMS 簽章、DSC 到 CSCA（新信任角色 `TrustRole.TRAVEL_DOCUMENT`，不在系統角色內）、每個資料群組的雜湊、DSC 國別與機讀區簽發國比對。沒有 CSCA 錨點時結果為部分驗證。
- 內建 CSCA（2026-11-10 起）：`tools/trust-roots/update_roots.py` 下載德國 BSI 的 CSCA 主清單，以釘選的 BSI 自簽根（SHA-256 `2084AED7…ADA8`，指紋見 BSI 官網）驗主清單簽署者與 CMS 簽章，產生 `BuiltInCscas`（117 個國家與地區、600 張，含台灣與 C=CN 的護照、香港、澳門 CSCA）。只用於 `TRAVEL_DOCUMENT` 角色與正式環境，等級 T2；驗證一律走 BouncyCastle（brainpool 與明確參數的 EC 金鑰）。主清單不含中國大陸國家移民管理局卡式通行證（台胞證等）的 CSCA，這類仍需匯入。
- 信任錨點頁也可匯入 ICAO 主清單（.ml，驗章後加入，世代交替的連結憑證當中繼憑證，過期的略過），或匯入 PEM。
- SOD 內容類型：除 id-icao-ldsSecurityObject 外，接受 id-data（中國大陸卡式通行證）、舊的 1.3.27.1.1.1 與台灣護照實測的 2.23.136.1.1.6.2，內容仍須解析為 LDSSecurityObject，並在結果附註；其他類型拒絕並顯示類型。
- App：檔案分頁「讀取電子護照」（機讀區三欄或貼上機讀區自動填入、CAN、內建 NFC 或外接讀卡機），檔案預覽顯示相片、所有名字、DG11／DG12 與晶片資訊，詳細頁顯示雜湊比對結果。
- JPEG 2000 相片：`multipaz-jpeg2000` 不在 Maven Central，目前無法解碼時只列出格式並保留原始資料，之後再決定解碼方式。
- 測試：`test-servers` 的 `mrtd/SoftwarePassport` 模擬晶片，`MrtdTest` 含 ICAO 9303 附錄 D 的 BAC 與安全通訊已知答案、PACE 各組合、CA、AA、複製晶片、竄改與未知 CSCA。尚未以實體護照測試。

### 5.2 Z2 zkPassport 查驗

- 查驗分頁新增「zkPassport」：以既有的查驗設定畫面選擇要求（年齡門檻、國籍包含或排除、揭露欄位、效期、bind），產生第 3.1 節的網址與 QR；`d` 用本專案控制的網域（例如使用者 VPS 上的查驗網頁網域），scope 依用途。
- 以 Kotlin 或 `zkpassport-bridge` 連接 bridge，收齊子證明後以升級後的 bb（4.2）在本機驗證，公開輸入檢查移植 `public-input-checker.ts`；FaceMatch 與 OPRF 的檢查同時接受 zkPassport 的值與本專案的值（5.5），結果標明是哪一種。
- 鏈上註冊表根：用 JSON-RPC `eth_call` 讀取，RPC 位址可設定（內建公開 RPC 與使用者自訂）；查到的根、電路清單與憑證包快取在本機，離線時以快取驗證並顯示「註冊表狀態截至 ○○」。
- 結果用既有的判定卡：每個揭露與述詞一列，標示「零知識證明（zkPassport）」與信任等級（4.3）。
- 要求 FaceMatch 或加鹽識別碼時，可選「zkPassport 官方」或「本專案」：前者只有官方 App 能回應，後者只有本錢包能回應（5.5）。

實作狀態（2026-11-06，Z2 未加 FaceMatch 與加鹽識別碼）：

- 原生 `native/zkpassport-verify`（`diw-zk-ffi` 的 zkpdf 功能）：證明組解讀與承諾串接、公開輸入與查詢參數承諾（揭露、年齡、國籍與發證國的包含或排除、bind）、日期與效期、網域與 scope、識別碼類型（模擬護照只在測試模式）、電路清單根（高度 12 的 Poseidon2 樹）與金鑰雜湊、憑證包樹根（v0 與 v1，含撤銷與主清單樹），以 bb v6 驗證每個子證明。只回報證明承諾的值，查詢的每個條件都要有證明支撐。測試以 zkPassport 正式的 0.21.1 清單、compare_age 金鑰與 2026-11 主網憑證包核對到鏈上的值。
- Kotlin `core/zkpassport`：請求網址與 SDK 查詢（`ZkPassport`）、bridge 建立端（`ZkPassportBridgeProtocol`，ECDH、AES-GCM、zlib 分塊、ping、重連與 replay）、電路清單與金鑰、憑證包、`isRootValid`（`ZkPassportRegistry`，依清單版本與憑證樹根快取在本機）、工作階段（`JvmZkPassportVerifier`，最多重連 5 次）。證明全部失敗於 bb 且使用者開啟時才問 zkPassport 查驗 API，結果標示。
- 信任：揭露或限定的發證國，其憑證包中仍有效的 CSCA 金鑰全部是本 App 的 `TRAVEL_DOCUMENT` 錨點時為 T2（結果卡通過），否則 T3（結果卡注意）並列出比對數；憑證包下載失敗或雜湊不符時維持 T3。CSCA 憑證已過期的金鑰兩邊都不計（錨點本來就只取現在有效的），並在結果註明個數：CSCA 效期涵蓋其簽發證件的效期，只有已過期的證件會連到已過期的 CSCA（例如台灣的註冊表有 6 個金鑰，其中 2 個已過期，其餘 4 個都在內建 CSCA 中）。
- App：查驗分頁「以 zkPassport 查驗護照」（需同意 zkPassport 專門聲明 v2），設定網域、服務名稱、用途、揭露欄位、最低年齡、國籍與發證國條件、綁定資料，測試環境可接受測試護照；QR 與在本機開啟、進度、結果卡（揭露值、條件、識別碼與其可關聯性、證明日期、技術細節）與歷史紀錄。零知識證明設定頁有網域、主網與 Sepolia 節點（空白用內建公開節點）與查驗 API 開關（預設關閉）。Windows 沒有 zkPDF 原生元件，入口會說明無法查驗。
- 2026-11-21 實機（本錢包對本錢包，電路 0.23.0）：(1) 查驗端回報 `proof:data_check_integrity_…:proof_invalid`，開啟查驗 API 時卻由官方服務判定通過。原因是 0.23.0 起完整性電路多輸出驗證方式（`@zkpassport/utils` 0.41 的 `VerificationMethod`，晶片為 100），公開輸入由 2 個變 3 個，查驗端仍以 2 個切開證明。現在依證明組的電路版本決定個數，並要求驗證方式為晶片（其他值回 `verification_method:<值>`）。(2) 只揭露效期時，持有端多產生一個上下限都是效期本身的 `compare_expiry`；官方查驗端拒收（"Minimum expiry date should be equal to default date value"），本錢包查驗端不認得這個電路而顯示「證明組無法解讀」。單純揭露日期現在只靠 `disclose_bytes`，與官方 SDK 一致。
- 2026-11-11 實機：官方 App 以 0.21.0 電路回傳的證明以 bb v6 驗證失敗（`proof_invalid`），與 4.2 一致。使用者決定：電路版本低於 0.22.0 且只有子證明驗證失敗時，結果改為「無法在這台裝置驗證」並說明需要 Barretenberg 5（錯誤碼 `backend_legacy:<版本>`），開啟「允許 zkPassport 查驗服務判定」時交由官方服務判斷，不內建 bb 5。
- 2026-11-11 使用者改決定：加入 bb 5 作為選用元件，所有版本功能一致。`native/zkpassport-bb5` 是獨立的動態函式庫 `diw_bb5`（aztec-packages `v5.0.0`，`7aa2bd616d632801fe65d97ee8a4434f26886b40`，同一個 `build_bb.py --version v5` 建置），只匯出 `diw_bb5_abi`、`diw_bb5_revision`、`diw_bb5_verify` 三個函式，所以它的 C++ 符號不會和 `diw_zk` 裡的 bb v6 衝突；`diw-zk-ffi` 以 `zkpassport_legacy_backend` 開啟它，`zkpassport_verify_legacy` 做與 `zkpassport_verify` 相同的檢查，只是子證明改由 bb 5 驗證。只驗證、不產生證明，CRS 只用 [1]₁ 與 Aztec 儀式的 [x]₂。
  - 查證：本機以這個 bb 5 從 zkPassport 發佈的 0.21.1 compare_age 電路包重新推導 vkey，與發佈的 vkey 逐位元組相同（`zkpassport-bb5` 的 `derives_the_published_key`，需要電路包與 CRS 前段）；在同一個行程裡先後使用 bb 5 與 bb v6 都正常（`diw-zk-ffi` 的 `legacy_backend_loads_beside_barretenberg_6`）。目前沒有公開的 bb 5 證明可當測試向量，真實證明的驗證待實機確認。
  - 交付：Google Play 版是隨選動態功能模組 `features/bb5`，在設定的 zkPassport 區段或查驗結果頁安裝；GitHub 的 APK 與電腦版已內含（[release.md](../release.md)「Android 選用元件與 APK」）。沒有元件時仍回 `backend_legacy:<版本>`，開啟「允許 zkPassport 查驗服務判定」時交由官方服務；服務的回覆會記在錯誤裡（`verifier_api:rejected`、`verifier_api:unavailable:<HTTP 狀態>`），開關在證明送達時讀取，請求進行中切換也有效。
  - 建置：上游 `cmake/arch.cmake` 對 x86_64 一律加 `-march=skylake`（AVX2），`build_bb.py` 以 `tools/portable_x86_64.cmake` 拿掉它並改用 x86-64-v2（Android x86_64 ABI 的基準），bb v6 與 bb 5 都適用。
- 未驗證：離線時註冊表查詢會失敗，「註冊表狀態截至」的離線模式尚未提供。

### 5.3 Z3 zkPassport 相容回應

- 使用分頁的掃描器辨識 `https://zkpassport.id/r?…`（Android 無法驗證 zkpassport.id 的 App Links，所以以 App 內掃描為主，不註冊攔截該網域）。
- 同意畫面：顯示 `d`、bridge 回報的建立者 origin、服務名稱與用途、每項要求；`d` 與 origin 不一致或 origin 不是 https 時以 `RiskConfirmDialog` 強提示（第 7 節的轉送攻擊）。服務名稱與 logo 來自請求本身，一律標示「未經驗證」，除非能對上 zkPassport dashboard 的網域註冊【推論：dashboard 有公開查詢介面需確認】。
- 基礎證明在 Z1 讀取護照後背景產生並快取（依 p4-zkp.md 第 8 節的裝置分級與前景服務）；揭露證明在同意後產生，產生後先本機驗證再送出。
- 使用 zkPassport 發佈的電路包；執行前以本機 bb 由電路 ACIR 算出 vkey，其 Poseidon2 雜湊必須等於 manifest 的葉，manifest 再以 Poseidon2 樹根對鏈上電路註冊表（不從清單外載入，與 P4 的資產規則一致）。只核對檔案雜湊不夠：電路決定哪些值公開，清單外的電路可以把晶片資料變成公開輸入。
- 請求要 FaceMatch 或 OPRF 時，本錢包可以用本專案的值產生（5.5），但 zkPassport 的查驗端會拒絕；同意畫面先說明這一點，使用者仍要送出才產生。`compressed` 模式需要 zkPassport 雲端證明器，預設不做，使用者同意後才交給它。
- 協定沒有公開規格，SDK 升級曾要求 App 最低版本（SDK 0.17 需要 App 1.4.0）；以 SDK 的 e2e 測試與 bridge acceptance 測試建立回歸測試，並以設定頁顯示支援的協定版本。

Z3 進度（2026-11-07，core 與 App 流程完成，依聲明 v3 正式開放）：

- `ZkPassport.parseLink` 讀 `https://zkpassport.id/r`（與 App Clip 的 `/c`）連結成 `ZkPassportIncoming`（網域、查驗方公鑰、查詢、服務資訊、模式、SDK 版本、dev）。
- `ZkPassportHolderBridge` 是 bridge 的持有端：第一次連線以 `moc` 帶交握、以 `ooc` 向 bridge 取得建立者連線的 origin；之後 bridge 標示其他 origin 的訊框一律丟棄（與 @obsidion/bridge 的 joiner 相同）。加解密與建立端共用 `ZkPassportBridgeChannel`。
- `ZkPassportResponder`：連線並取得 origin（`originMatches` 比對連結的網域，不符時 App 以強提示確認）、送 `accept`／`reject`，再送證明器產生的訊息；證明期間連線中斷時重新連線。
- 測試以本機 bridge 讓本錢包的查驗端與回應器完整交換一次。完整流程仍需 0.22.0 電路。
- App（`ZkPassportFlow.answer`）：`WalletModel.handleUri` 辨識請求連結（掃描或開啟），需要 zkPassport 聲明（v3 涵蓋回應請求，2026-11-07 使用者決定直接正式開放，不限測試環境）。先以 `ZkPassportHolder.connect` 開 bridge 取得 origin，同意畫面（`OfflineUi.ZkPassportAnswerConsent`）列出請求自述的網域、服務與用途（標示未經驗證）、`asks` 整理的每項要求與已保存的電子護照；origin 不符時以 `RiskConfirmDialog` 再確認。同意後以該護照 `MrtdDump` 的 SOD、DG1、DG2 證明並送出，拒絕送 `reject`；兩者都記入紀錄（不保存證明）。FaceMatch 與 fast 以外的模式只能拒絕；回應時不使用 OPRF（未加鹽識別碼）。e2e 測試 `zkPassportAnswerFlow`。
- 專門聲明 v3（中英文，`LegalTexts.kt`／`LegalTextsEn.kt` version 3）涵蓋回應請求與本 App 服務端的 OPRF；已同意 v2 的使用者下次開啟 App 會被要求重新確認。
- 名字的揭露規則（2026-11-12）：zkPassport 的 `firstname` 只含機讀區名字欄的第一段（遮罩範圍與 SDK 的 DisclosedData 都到第一個填充字元為止），連字號或空格分隔的名字只送出第一段。這是上游規則，錢包改不了，已回報為 zkpassport-packages issue #421（https://github.com/zkpassport/zkpassport-packages/issues/421）。同意畫面以 `ZkPassport.disclosedPreview` 依相同規則預覽所選護照將送出的值，名字會被截掉時另外提示；需要完整名字的查驗方應請求 `fullname`。
- 交給自己的證明器（2026-11-12，聲明 v4）：同意畫面可選「在這台裝置」「自架證明器」（設定的 `zkProverUrl`／`zkProverToken`）或「臨時證明器」（`diw-server prover` 印出的一次性 QR，`diw-prover://v1?u=&p=&c=`，只接受內網位址，釘選連結內的 TLS 憑證 SHA-256）。core 的 `ZkPassportProverTarget`（Device、Host、Paired）與 `ZkPassportRemote`（工作 POST／輪詢 GET／取消 DELETE，只送 SOD 與 DG1，不送 DG2）；配對協定與服務端見 diw-wallet-server 的 DESIGN 3.9、3.10。配對由 `ProverPairing` 管理（2026-12-27 起不限 zkPassport）：配對回應的 `features` 列出該證明器提供的 `zkpassport`、`zkpdf`、`zktls`，沒有這個欄位的舊版視為只有 zkPassport；同一工作階段的呼叫逐一送出，因為服務端要求計數遞增。設定的「zkPassport」與「服務端與自架主機」兩頁都顯示配對狀態與可用功能，可掃描配對碼或結束配對；紀錄附記證明器位址。互通測試在服務端 `ZkPassportClientInteropTest`（以真實錢包用戶端對 TLS 前端配對與權杖模式）。
- 專門聲明 v4（中英文 version 4，2026-11-12）加入「交給自己的證明器」與其資料流；已同意 v3 的使用者會被要求重新確認。

手機端證明（2026-11-06 完成基礎，Z3、Z4-4、5.5 共用）：

- 輸入產生與流程沿用 zkPassport 官方的 Rust 實作（`zkpassport-core` 與 `zkpassport-ffi` 的 sans-IO driver，MIT），收在 `native/vendor/zkpassport`（以 git 相依取得時，上游子模組的 SSH 網址會讓 Cargo 失敗，所以收進 repo；2026-12-03 同步到上游 `1aa9d00`，帶入 Aadhaar、tier-2、最新根與依鏈別選網路；2026-12-24 同步到 `cd84d20`，帶入 Aztec 綁定請求、128 數值臉紋雜湊、名稱範圍上限、MRZ 年份判讀與橋接信封第 2 版；`src/` 只改了公開鹽取模與 RSA 簽章補零兩處，見 `native/vendor/zkpassport/README.md`）。電路的選擇、順序與輸入都與官方 App 相同。
- `diw-zk-ffi` 匯出 `ZkPassportProofSession`（driver 的 next／provide）與 `zkpassport_prove`（執行電路並以 bb v6 證明，回傳公開輸入接證明的 hex 與 vkey；先做上一節的 vkey 雜湊核對，不符回 `circuit_vkey_mismatch`）。compare_age 在 x86_64 release 約 4 秒（含 vkey 計算）。
- Kotlin `ZkPassportProver`（jvmCommonMain）：鏈上 `latestRoot` 取最新憑證根，憑證包要雜湊到該根，manifest 的電路根要在註冊表有效，之後下載電路逐一證明；註冊表檔案以網址快取（憑證包以根、manifest 以版本、電路以雜湊命名，不會過期），只接受 zkpassport.id 的 HTTPS 主機。bridge 的 `proof` 訊息補上 SDK 需要的 `vkeyHash` 與 `version`。鹽為每次新產生的 248 位元亂數。
- 預設電路版本 `0.22.0`（2026-12-10 起改為內建 0.23.0 並動態選版本，見 5.9；第一個以 bb v6 產生 vkey 的版本，尚未發佈）；0.21.1 的電路在 vkey 核對就會停下，因為 bb v6 算出的 vkey 與發佈的不同（4.2）。使用者 2026-11-06 決定只用 bb v6、等 0.22.0，不加入 bb v5。
- 測試：原生 `cargo test -p diw-zk-ffi --features zkpdf`（含以 compare_age 實際證明並驗證的 ignored 測試）；`ZkPassportProverTest` 以真實憑證包與 0.21.1 manifest 檢查核對順序與錯誤碼。完整流程需要真實護照與 0.22.0 電路，排在實機驗證。

### 5.4 Z4 文件與憑證整合

1. **護照衍生憑證**：P3 衍生憑證架構新增 vct `urn:diw-wallet:vct:travel-document-derived:1`（IETF SD-JWT VC），欄位全部來自 DG1（遵守「衍生內容來自文件解析」原則）。證據層：
   - 被動驗證摘要（SOD 雜湊、DSC 與 CSCA 指紋），T2 或 T3；
   - zkPassport 基礎證明與承諾（disclosure，出示時可選擇帶上），讓查驗方不看 SOD 也能確認證件真實；
   - 選擇性帶 SOD＋DG1 原文（給不支援 ZK 的查驗方，隱私較低）。
2. **bind 綁定持有者**：以 zkPassport 的 `bind` 電路把證明綁到衍生憑證的持有者金鑰指紋（JWK thumbprint），證明「這張衍生憑證的持有者金鑰就是讀這本護照的人產生的」，避免證明被搬到別人的憑證上。
3. **ISO 23220 Photo ID mdoc**：以 Multipaz 的 Photo ID doctype 產生自簽 mdoc，`org.iso.23220.datagroups.1` 放 dg1、sod（dg2 可選），走 OpenID4VP DCQL、ISO 18013-5、DC API 的標準路徑；發行端是錢包金鑰（T3），但查驗方可自行以 SOD 驗到 CSCA。這是唯一的標準出示方式，與 zkPassport 方言隔離。
4. **年齡與國籍證明**：既有的年齡證明畫面多一個來源「電子護照（zkPassport 電路）」，以 `compare_age` 產生；國籍包含或排除以 `inclusion_check`／`exclusion_check`。出示給 zkPassport 查驗端時走 Z3；給本專案查驗端時包成 SD-JWT VC 證據或直接以 Z2 的格式。
5. **護照與其他文件的關聯**：入出國日期證明書、大陸出入境記錄等文件含證件號碼時，在本機比對 DG1 的號碼與文件解析出的號碼，加入既有的「雙證件關聯」。之後可設計零知識關聯電路，證明 zkPassport 承諾中的證件號碼等於 zkPDF 欄位承諾中的號碼而不揭露號碼；兩邊都是 Poseidon2 承諾，但承諾格式不同，列為後續研究。
6. **簽章**：護照晶片不提供簽章用的私鑰，不適用電子簽章。

實作狀態（2026-11-06，第 2、4 項依賴 Z3 的手機端證明，排在 Z3 之後）：

- 第 1 項：`TravelDocumentFields`，衍生憑證 vct `urn:diw-wallet:vct:travel-document-derived:1`，欄位全部來自 DG1（所有名字都保留），證據 `TravelDocumentPassiveAuthentication` 記錄錢包當時的被動驗證、CSCA 信任等級、晶片驗證與主動驗證、DG1 與 SOD 的 SHA-256。持有者可另外揭露 `travelDocumentDg1` 與 `travelDocumentSod`：查驗方先核對雜湊，再重做被動驗證並比對每個揭露欄位與 DG1。2026-12-17 起另有相片 `picture`（DG2 臉部影像原始位元組的 data URL，JPEG 或 JPEG 2000，不重新編碼）與 `travelDocumentDg2`，證據加 `dg2Sha256`；揭露 DG2 時查驗方核對雜湊、一併做被動驗證，並確認相片等於 DG2 的影像（「電子護照相片」一行），沒有揭露 DG2 時該行為未檢查。zkPassport 證明作為證據的部分隨 Z3 加入。
- 第 3 項：`TravelDocumentPhotoId`，檔案頁「產生 Photo ID」。doctype `org.iso.23220.photoid.1`；`org.iso.23220.1` 放姓、名、出生日期、出生年、年齡門檻（13、15、16、18、21、25、60、65，只會由否變是，不會誇大）、相片（DG2）、效期、發證國與國籍（ISO 3166-1 alpha-2，`D` 轉 DE、`RKS` 轉 XK，非國家代碼不放）、性別（ISO/IEC 5218）、證件號碼；`org.iso.23220.datagroups.1` 放 dg1、dg2、sod 原文。發行者是錢包的文件發行金鑰，憑證為自簽的文件簽發者憑證（keyUsage digitalSignature、EKU mdlDS），效期一年且不超過護照效期，信任為 T3。走既有的 OpenID4VP DCQL、ISO 18013-5 與 DC API 出示，與 zkPassport 方言隔離。本專案查驗端（`PresentationVerifier`）遇到未錨定的 Photo ID 時視為持有者錢包的聲明（T3），以揭露的 dg1、sod（與 dg2）重做被動驗證並比對揭露欄位；持有者綁定仍是錢包的聲明，結果另列一行說明。App 的感應查驗多了「護照 Photo ID（ISO 23220）」要求，同樣以晶片檔案重做被動驗證並列出證據。
- 第 5 項：`TravelDocumentLinks`，護照檔案頁列出文字中記載同一護照號碼的已存文件（PDF 文字層、文字與 XML），英文姓氏也相同時標示；只在本機比對，不放進憑證。零知識關聯電路仍為後續研究。
- 第 7 項（2026-12-17 使用者要求，參照身分證自發卡；2026-12-19 使用者要求從衍生憑證獨立）：彙整身分憑證 `IdentityBundle`，是獨立的憑證類型，vct `urn:diw-wallet:vct:identity-bundle:2`（2026-12-24 因姓名與出生地欄位改變而升版，查驗端仍接受 `:1`；`:1` 直接取代了原本以某份文件衍生、帶 `document` 物件的格式）。和身分證自發卡一樣以個人資訊為基礎，不以任何文件為基礎：持有者在「新增證件 > 彙整身分憑證」（`Screen.IdentityBundle`、`IdentityBundleScreen`）填寫姓名、出生日期與證件號碼（預先帶入身分證自發卡與設定中的身分證統一編號），這份個人資訊（`IdentityBundle.person`，種類 `PERSON`）只用來比對哪些來源是持有者，本身不成為欄位、也不列入證據。憑證不帶 `document` 物件，所有欄位都來自來源。App 全區域上架，來源不限臺灣證件。
  - 三種來源（`Origin`）：已有憑證（錢包持有的憑證，`fromCredential`；錢包自己發的衍生憑證與彙整憑證除外，信任等級取發行者目前的判定，已撤銷、停用或過期為 INVALID，即 T4；欄位依常見名稱讀取：given_name、family_name、birth_date、document_number、personal_administrative_number、Bonds 身分證卡的 name、unifiedNo、birthdate、addressOfHousehold 等，讀不到時再依標籤讀）、已簽署檔案、未簽署檔案。專門解析的檔案有身分證自發卡（自然人憑證簽署的 Bonds 卡，以 `MoicaSignedCredential.verify` 檢查，鏈到 MOICA 為 T2）、晶片證件（號碼與效期、姓名、出生日期、國籍、DG11 的出生地與個人號碼、機讀區選用欄或 DG11 中的身分證號）、通行證與居住證關聯查詢結果、大陸出入境記錄、入出國日期證明書、戶籍資料（只讀持有人自己的區塊）；其他文件以 `fromClaims` 從解析出的欄位取姓名、出生日期、出生地與號碼：台胞證、居住證、護照號碼依標籤標成該欄位，其他號碼記為「其他身分號碼」並保留原標籤。父親、母親、配偶、戶長、養父母、雙親等親屬的姓名、號碼與生日一律不採用；姓名羅馬拼音視為英文姓名。
  - 多語言（2026-12-24 使用者要求，考量非臺灣用戶與多個名稱、多於兩種文字的證件）：姓名與出生地不再分「中文、英文、晶片」，而是依文字分成 `nameNative`、`nameLatin`、`placeOfBirthNative`、`placeOfBirthLatin` 四個欄位，每個欄位是字串陣列，保留各來源所有不同的寫法，最可信來源的寫法排第一。全部字母都是拉丁字母（含重音字母）的寫法歸入拉丁文字，其他文字（漢字、假名、諺文、西里爾、希臘、阿拉伯、希伯來、泰文、天城文等）歸入本國文字；只用拉丁文字的證件沒有本國文字欄。比對同一寫法時只看字母與數字、不分大小寫與字序（「WANG, HSIAO-MING」與「Hsiao Ming Wang」相同），臺與台視為相同；重複的寫法把來源記為佐證，多值欄位不產生衝突。證據中多值欄位另帶 `values` 陣列，與欄位陣列逐項對應各寫法的來源、種類與信任等級，欄位本身的信任等級取最弱者。`:1` 的 `name`、`fullName`、`englishName`、`placeOfBirth` 只保留給舊憑證顯示，`:2` 不再寫出。畫面逐一列出每個寫法、它的文字種類與來源。
  - 證件號碼（2026-12-25 使用者要求，不限臺灣、考量多本護照、駕照、美國各州證件、舊護照、簽證、居留許可與社會保險號碼；`:2` 尚無正式版，直接修改不升版）：每種證件一個欄位，值為物件陣列，不把所有證件放進同一個陣列，查驗方只要護照時不會拿到其他號碼。欄位：`nationalIdNumber`（任何國家的國民身分號碼：臺灣身分證與統一證號、大陸居民身分證、晶片 DG11 個人號碼、PID 的 personal_administrative_number）、`passportNumber`、`drivingLicenceNumber`（ISO 18013-5 有 driving_privileges 者）、`visaNumber`、`foreignResidencePermitNumber`（各國給外國人的居留許可；港澳臺居民居住證不是居留許可，仍是 `residencePermitNumber`）、`travelPermitNumber`、`otherTravelDocumentNumber`、`socialInsuranceNumber`（美國 SSN、臺灣健保卡號、大陸社會保障號碼與社保卡號、英國 NINO、加拿大 SIN、其他醫療保險號碼）、`otherIdNumber`。每筆物件：`number`、`country`（ISO 3166-1 alpha-2）、`jurisdiction`（州或省核發時的 ISO 3166-2，取自 mDL 的 issuing_jurisdiction）、`name`（號碼或證件名稱）、`scheme`（已知的國家號碼種類，例如 TW_NATIONAL_ID、US_SSN、CN_SOCIAL_SECURITY_CARD）、`validUntil`、`identifies`（`person` 終身不變，例如身分證號、SSN、台胞證八碼；`document` 換發即變，例如護照、駕照、健保卡號）。效期併入號碼物件，原本的效期欄位與 `personalNumber` 不再寫出（`IdentityBundle.LEGACY`）。日本 My Number（番号法：法定程序以外不得要求、收集、保存，見數位廳 FAQ Q4-1-3）、日本健保被保險者號碼與年金號碼（健康保險法的告知要求制限）、韓國居民登錄號碼（個人資訊保護法第 24-2 條）只成為 `linkOnlyNumber` 用來比對來源，不進憑證、也不列在查驗欄位。社會保險號碼（NIST SP 800-63A-4：SSN 可用來比對但不是身分證據）與已過期的證件預設不勾選，持有人在製作畫面逐筆勾選；證據不寫號碼。同一欄位內的各筆仍一起出示（逐筆選擇性揭露需要巢狀揭露，尚未實作）。
  - 有背書：檢查有效且信任等級為 T1 或 T2（`Source.endorsed`，憑證以發行者等級計）。畫面在每份來源標示種類、來源類型與「有受信任的簽章背書，建議使用」或信任等級；合併時有背書的來源優先。
  - 關聯規則：以證件號碼串連（只有台胞證號碼的八碼與加兩碼換發次數的十碼視為同一張，其他號碼必須完全相同），可一路接下去，並記下中間經過的來源。晶片與有背書的來源另可用「出生日期相同且姓名相同」與個人資訊或其他可信來源關聯，姓名比對忽略大小寫、標點與字序；出生日期相同但姓名無法比對（簡繁字、不同拼音）時列為待確認，持有者按「確認是本人」才加入並繼續串連。沒有背書的來源只能以號碼關聯。出生日期與個人資訊不同的來源列出但不能加入。來源只以「其他身分號碼」等未說明種類的欄位寫出的號碼，若與另一個已關聯來源的台胞證、護照等號碼相同，改標為那個欄位（`retype`，例如在學證明的「證件號碼」就是台胞證號碼）。
  - 合併：依來源排序（有背書在前，再依信任等級與種類）先到先用，不同寫法列為衝突提示。每個欄位在畫面標示來源、來源類型與信任等級（`fieldTrust`）；其他寫法相同的來源也一併列出（多來源，`Merged.alsoFrom`），欄位的值與信任等級仍以採用的那份為準。
  - 證據 `IdentityBundleSources`：`fields` 逐欄記錄欄位名稱、來源（SHA-256）、來源種類、來源類型（`origin`：CREDENTIAL、SIGNED_FILE、UNSIGNED_FILE）與信任等級，寫法相同的其他來源記在 `alsoFrom`（各含來源、種類、來源類型與信任等級）；`sources` 每份有欄位被保留的來源一筆，記種類、來源類型、SHA-256（憑證為發行內容的 SHA-256）、檢查結果、信任等級、檢查時間、關聯方式（只記欄位名稱，不記號碼）、經過的來源（`linkedThrough`）與提供的欄位；只用來串連的中間來源另列一筆（`linkOnly`），只確認欄位寫法的來源以 `confirms` 列出它確認的欄位（不計入最弱等級）。另記所有來源中最弱的信任等級（有來源沒有受信任的簽章時為 `none`）；來源的等級以實際檢查結果為準（`effectiveTier`）。開啟畫面時依當下的信任設定重新檢查可能被關聯的檔案，發行前再讀一次所有來源，結果與畫面不同時要求重新確認。查驗時對每個揭露的欄位列出它的來源與信任等級，再列出提供這些欄位的來源與它們經過的來源，皆為出示者錢包的聲明（未檢查），並說明整份憑證以最弱來源為準。出示與查驗沿用衍生憑證的路徑（`DerivedCredentials.isDerived` 涵蓋彙整憑證：錢包自發、T3、以證據判斷）。
  - 戶籍資料：「個人戶籍資料」頁的文字層先左欄（統號、出生日期、父親統號…）再右欄（姓名…），統號在姓名之前時每位住戶從自己的統號開始切分（`MyDataParsers.householdLayout`），否則每段會拿到下一位的統號。個人記事中的「原姓名…改名」讀成原姓名（`DocumentFields.FORMER_NAME`，以舊名開立的文件也能以姓名關聯；「原登記母姓名…」這類寫家人的記事不算），「出生地…」讀成出生地。

### 5.5 本專案的 FaceMatch 與加鹽唯一識別碼（2026-11-05 使用者決定）

zkPassport 的這兩項只能被它自己的查驗端接受，這裡做的是同樣強度、但信任本專案的版本。電路沿用 zkPassport 的公開電路，不改電路，只換電路外核對的值。

**FaceMatch**（`facematch/android` 電路）【確認：電路參數】：

- 電路驗證 Android 金鑰證明鏈（Google 根金鑰）、裝置金鑰對 client data 的簽章（含 DG2 雜湊與比對模式）、Play Integrity 權杖的簽章，並把 app id、Play Integrity 驗證公鑰、環境、模式放進參數承諾。
- 本專案的值：app id 為本 App 的套件名稱；Play Integrity 的 Cloud 專案編號、解密金鑰與驗證金鑰都是 diw-wallet-server 的 secret（`DIW_PLAY_INTEGRITY_CLOUD_PROJECT`、`DIW_PLAY_INTEGRITY_DECRYPTION_KEY`、`DIW_PLAY_INTEGRITY_VERIFICATION_KEY`，2026-11-28 使用者決定：不進 repo、不寫進 APK）。伺服器解密並驗證 Google 的簽章後，把簽署的內容、簽章與驗證公鑰交回持有權杖的手機放進電路；`/info` 只公布驗證公鑰的雜湊（`playIntegrity.keyHash`，即電路的完整性公鑰雜湊，算法對上 SDK 的常數），查驗端以它核對。雜湊由原生 `zkpassport_integrity_key_hash` 以 TACEO 的 Poseidon2 計算，只需要輕量的 `oprf` 功能，所以不含 zkPDF 的相容版原生程式庫（1 GB 主機）也能開 `play-integrity`。
- 人臉比對在手機上做：DG2（JPEG 2000）與現場自拍以 Multipaz `multipaz-facenet` 比對，活體檢查沿用 zkPassport 的「轉頭」流程概念。比對結果與模式由裝置金鑰簽進 client data，電路只證明簽章與承諾，不證明比對演算法本身；這與 zkPassport 的信任假設相同（信任 App 與裝置）。
- 前提（2026-11-13 更正）：Play Integrity 不限 Google Play 安裝的版本，裝置有 Google Play 服務就能取得權杖。電路對權杖的判定不是通過或失敗：`appRecognitionVerdict` 不是 `PLAY_RECOGNIZED`，或裝置未達 `MEETS_DEVICE_INTEGRITY` 時，電路把 environment 承諾為 development，由查驗端決定是否接受【確認：`circuits/src/noir/lib/facematch/src/android/token.nr` 的 `verify_integrity_token`】。所以 GitHub Release 或側載的 APK 也能產生這種證明，查驗結果標示「非 Play 安裝」；與 Play 版同簽章、同版本號的 APK 是否得到 `PLAY_RECOGNIZED` 未實測。沒有 Google Play 服務的環境（桌面、AOSP）拿不到權杖，改用第 5.6 節的替代電路。
- Play Integrity 服務（2026-12-24 使用者決定）：錢包的 `playIntegrityUrl` 設定，預設留空，留空時使用正式服務端與它的權杖；填了就只對它送它自己的權杖（可為空），正式服務端的權杖不會送去。查驗端也以這個服務的 `/info` `playIntegrity.keyHash` 接受平台完整性證明。它與信任聯盟、正式服務端的信任無關，錢包不預設指向任何人的服務端。官方套件的權杖只有持有該 App 解密金鑰的服務端能解開，App 擁有者可用服務端的 `play_integrity_public` 讓其他人的錢包免權杖使用（仍只收自己的套件、有次數上限，專案編號因此公開）；Fork 改用自己的套件與 Play Console 金鑰。
- iOS 版（P6）用 App Attest 的同一套電路，屆時再補。

實作狀態（2026-11-28，等級「平台完整性」，種類 `platform`）：

- 電路：直接用 zkPassport 發佈的 `facematch_android_*`（78 個，與本專案金鑰證明版一一對應），依清單的雜湊從 zkPassport 的電路來源下載並核對驗證金鑰，不另外發佈。
- 手機：比對通過後照常以新的硬體金鑰簽聲明，再以原生 `zkpassport_facematch_nonce` 算出 nonce（SHA-256(聲明雜湊 ‖ 簽章 r‖s)，URL-safe base64），向自己的服務端（存取權杖）取 Cloud 專案編號，以 `com.google.android.play:integrity` 送傳統要求；權杖交給服務端 `/integrity/v1/decode` 解開（A256KW、A256GCM）並驗證 ES256 簽章、套件名稱與 15 分鐘內的時間戳。電路輸入由 `zkpassport_facematch_inputs`（`kind=platform`）組成，先核對權杖裡的套件名稱與 nonce，並把 Google 簽章的 s 換成低半值（電路的 ECDSA 檢查拒絕高半值，約一半的簽章會落在那裡）。取不到權杖時退回金鑰證明版，再退回自我聲明版（依請求方接受的種類），都不接受時報 `facematch_integrity`。
- 查驗端：請求勾選「平台完整性」時，App 從自己服務端的 `/info` 讀 `playIntegrity`（app id 與金鑰雜湊）放進請求的 `diw` 擴充與 FaceMatch 政策；原生查驗把 app id 不是官方的官方 Android 證明改判為 `platform`，要求根金鑰是 Google 的、app id 與金鑰雜湊符合，environment 為正式（測試模式除外）。服務端沒有提供時，只勾這一種的請求無法建立。
- 未實測：實機取得的權杖（Play 安裝與側載的判定差異）、Play Console 的金鑰設定。
- 0.23.0 起（2026-12-10）：官方 Android 電路多了「金鑰證明撤銷」。電路證明憑證鏈中每一張中繼憑證（依鏈長一到三張）的序號都不在撤銷樹內，每張各要一份非成員證明，並把樹根放進參數承諾，承諾變成六個參數 `Poseidon2([10, 6, 根金鑰葉, 環境, app id 雜湊, 完整性金鑰雜湊, 模式, 撤銷樹根])`【確認：SDK `commitsAttestationRevocationRoot`，0.23.0 以上】。撤銷樹是深度 20 的有序 Poseidon2 二元樹，葉為 0、排序去重的序號、欄位上限值；空樹的根為 `0x23157e64…1c5525`（原生 `revocation.rs`，與 SDK 相同）。根登錄在根註冊表的第 4 號註冊表（主網目前最新根為 0，即沒有撤銷）。
  - 持有端：電路版本 0.23.0 以上時，先讀第 4 號註冊表的最新根；為 0 時以空樹為每張中繼憑證產生非成員證明（`intermediate_<n>_revocation_proof`、`revocation_root`；2026-12-27 前只給第一張，兩張以上的鏈會以 `acir_input` 失敗），不為 0 時報 `facematch:attestation_revocation`，因為本錢包沒有取得撤銷序號清單（清單位置在根的詳細資料裡，之後有撤銷時再實作）。本專案的金鑰證明版與自我聲明版電路不變，仍是五個參數。
  - 查驗端：原生 `inspect` 回報 `attestationRevocationRoot`，App 判定其有效性後以 `attestationRevocationRootValid` 交給原生查驗：空樹根要第 4 號註冊表最新根為 0，其他根要 `isRootValid(4, 根, 證明日期)`；不符時錯誤 `facematch_revocation`。iOS 根的證明撤銷樹根必須為 0。離線時沿用 5.8 的註冊表紀錄。

**加鹽唯一識別碼（OPRF）**【確認：`oprf-auth` 電路與 `zkpassport-utils/src/oprf`】：

- zkPassport 的流程：手機以 `oprf-auth` 電路證明盲化查詢對應的私密 nullifier 與基礎證明的承諾一致，送到 TACEO 的三個 OPRF 節點（門檻 2），節點檢查 FaceMatch 證明後回傳盲化結果與 DLEQ 證明，揭露電路驗證 DLEQ 並輸出加鹽識別碼與 OPRF 公鑰雜湊。查驗端核對公鑰雜湊等於 TACEO 的公鑰。
- 本專案的版本：diw-wallet-server 新增 OPRF 評估端點，金鑰（BabyJubJub 純量）存在 secret（例如 `DIW_OPRF_KEY`），公鑰與公鑰雜湊公開並內建在 App 與查驗端；端點只回盲化結果與 DLEQ 證明，看不到 nullifier 與證件資料。
- 授權規則（伺服器端）：驗證 `oprf-auth` 證明與基礎證明的承諾一致、基礎證明的憑證樹根有效，並要求同一承諾的本專案 FaceMatch 證明（strict）；沒有 FaceMatch 的版本（非 Play 版）可以改用「裝置金鑰證明＋速率限制」取得較低等級的加鹽識別碼，查驗結果標示「未經人臉比對」。
- 之後可改成多台主機的門檻 OPRF（TACEO 的 `oprf-nr` 協定），降低單一金鑰外洩的風險；第一版先單一金鑰，金鑰外洩時以輪替公鑰（key id）處理，舊識別碼全部失效，聲明中寫明。
- 不在 APK 內放 OPRF 金鑰：任何人都能從 APK 取出，等於沒有加鹽。若要離線使用，只能接受未加鹽識別碼。

實作狀態（2026-11-06）：

- OPRF：原生 `oprf` 功能（`zkpdf` 會一併開啟）以 TACEO `taceo-oprf-core` 0.6.3（MIT／Apache-2.0）實作單一金鑰 OPRF 與 Chaum-Pedersen 證明：`oprf_public_key`（含電路輸出的 `oprf_pk_hash`）、`oprf_evaluate`（伺服器端）、`oprf_blind`、`oprf_finalize`（錢包端，核對證明後產生電路的 `oprf_proof` 與輸出）。已實測：zkPassport 的 compare_age 電路以本專案的證明與輸出（`nullifier_secret`）執行成功，改動證明或輸出即失敗；`oprf_pk_hash` 的算法對上 zkPassport 自己的金鑰雜湊常數。
- 錢包：`ZkPassportProver.Job.oprf` 有值時，揭露電路證明前把私密 nullifier 盲化送到服務端，回答須對設定的公鑰通過證明，輸出填入 `nullifier_secret`；`ZkPassportOprfClient` 讀 diw-wallet-server 的 `/oprf/v1/key` 並以伺服器權杖呼叫 `/oprf/v1/evaluate`。查驗端以 `ZkPassportConfig.oprfKeyHash` 指定接受的金鑰雜湊：App 每次查驗時從自己服務端的 `/info`（`features` 含 `oprf`）讀取 `oprf.pk.hash`；沒有服務端或服務端未提供 OPRF 時不接受任何加鹽識別碼（錯誤 `oprf_key`）。
- 伺服器端點與金鑰 secret 在 diw-wallet-server（`oprf` 功能）。第一版的授權是伺服器權杖加每個位址的次數上限；FaceMatch 授權等 Play Integrity 金鑰（需使用者在 Play Console 產生）後加入，在此之前的識別碼標示「未經人臉比對」。

**互通性**：上述證明只有本專案的查驗端（Z2、diw-wallet-server 的查驗網頁）接受；zkPassport 的 SDK 會因 app id 或 OPRF 公鑰雜湊不符而拒絕【確認：`public-input-checker.ts`】。畫面與聲明都要寫明。

### 5.6 FaceMatch 各平台電路的差異與本專案的替代電路（2026-11-13）

使用者要求比較 zkPassport 各平台的 FaceMatch 電路，並實作替代檢查或無檢查的版本。電路在 `native/circuits-zkpassport`，2026-11-14 接進錢包的持有端與查驗端（本節最後的「接進錢包」）。

**官方電路證明的是什麼**【確認：`circuits` repo 修訂 `2c5673d`（0.22.0）的 `src/noir/bin/facematch`、`src/noir/lib/facematch`】

人臉比對本身不在電路裡。電路證明「某個經平台證明的 App，以裝置金鑰簽了一份聲明（比對模式與 DG2 雜湊）」，並把這份聲明綁到同一本證件（`comm_in`）與同一個 scope 的 nullifier。所以它的保證全部來自平台對 App 與裝置的證明。兩個平台共用的部分：效期檢查、`nullify`、client data（DER 的 `ZKPassportAppAttest`，電路只讀模式與 DG2 雜湊）、參數承諾 Poseidon2(類型, 根金鑰葉, environment, app id 雜湊, 完整性公鑰雜湊, 模式)。

| | iOS（1 個電路） | Android（78 個電路） |
| --- | --- | --- |
| 根金鑰 | Apple App Attest 根（P-384） | Google 硬體金鑰證明根：RSA-4096（舊）或 P-384（新） |
| 憑證鏈 | 固定：根、1 個中繼（P-384）、credential | 1 到 3 個中繼，每個可為 P-256／SHA-256、P-384／SHA-256、P-384／SHA-384，所以依形狀展開 |
| App 身分 | credential 憑證擴充欄位裡的 app id（Apple 簽發） | 金鑰證明擴充欄位 `attestationApplicationId` 的套件名稱（作業系統填報，在 softwareEnforced） |
| 聲明如何綁定 | 憑證的 nonce 擴充欄位等於 SHA-256(authData ‖ client data 雜湊)：每次比對都是一次新的 App Attest 證明 | 金鑰庫金鑰對 client data 簽章（P-256）：金鑰可重複使用 |
| 正式或開發環境 | authData 的 AAGUID（`appattest` 或 `appattestdevelop`） | Play Integrity 權杖：`PLAY_RECOGNIZED` 且裝置達 `MEETS_DEVICE_INTEGRITY` 為正式，否則開發 |
| 額外的服務 | 無 | Play Integrity 權杖（App 專屬驗證金鑰的簽章、套件名稱、nonce 等於 SHA-256(client data 雜湊 ‖ 簽章)） |
| 完整性公鑰雜湊 | 固定為 0 | Play Integrity 驗證公鑰的雜湊 |

Android 電路沒有檢查的項目（都交給 Play Integrity 的判定）：金鑰證明的安全等級、金鑰來源（`constants.nr` 有 `TODO: Only accept GENERATED`，未接上）、開機狀態（rootOfTrust）、`attestationChallenge`、`attestationApplicationId` 裡的簽署憑證雜湊、權杖的時間戳與 `certificateSha256Digest`、Play Protect 判定（程式碼中註解掉）。這是觀察，不是漏洞：這些在它的設計裡由 Google 伺服器端的判定涵蓋。

換句話說，Android 電路去掉 Play Integrity 之後，形狀就是 iOS 電路（憑證鏈、憑證裡的 App 身分、對聲明的綁定），但少了能代表「裝置與 App 沒被改過」的依據。替代檢查版就是把這個依據改從金鑰證明本身讀出來。

**替代檢查版：`diw_facematch_keyattest_*`（只用 Android 金鑰證明）**

憑證鏈、client data 簽章、模式與 DG2 雜湊的檢查與官方 Android 電路相同，拿掉 Play Integrity 權杖，改讀 credential 憑證的金鑰證明擴充欄位（`src/lib/diw_facematch/src/keyattest.nr`）：

- 必須成立，否則無法證明：`attestationSecurityLevel` 與 `keyMintSecurityLevel` 都是 TEE 或 StrongBox；金鑰來源 `origin`（硬體清單）是 GENERATED。
- 讀出後放進承諾：`rootOfTrust`（只認硬體清單裡的）決定 environment：已鎖定且開機狀態 Verified 為 1（與官方的 production 同值）；已鎖定且 SelfSigned（使用者自己安裝金鑰的系統，例如 GrapheneOS）為 2；其餘為 0。
- App 身分：套件名稱（沿用官方的讀法）與簽署憑證的 SHA-256 雜湊。後者放在官方放 Play Integrity 公鑰雜湊的位置，所以查驗端能確認是哪一把簽章金鑰簽的 App，這比官方只核對套件名稱多一項。
- 清單逐項依標籤位置走訪，`attestationChallenge`（證明者可任意填）整段跳過，所以塞在 challenge 裡的假 rootOfTrust 不會被讀到（有測試）。

不需要 Google Play 服務、Play Console 金鑰或任何伺服器，所以現在就能在實機測試。形狀與官方相同，共 78 種，由 `tools/keyattest.py` 從單一範本產生。

**無檢查版：`diw_facematch_self`（自我聲明）**

沒有任何平台證明。電路只檢查效期與模式、做 `nullify`，並把承諾固定為「無根金鑰、environment 0、無簽署者」加上錢包自稱的 app id。它本身不增加任何保證：只是讓「錢包聲稱做過人臉比對」這句話與其他證明綁在同一本證件、同一個 scope，並讓查驗端能明確分辨這是自我聲明。原本考慮保留一個未經證明的金鑰簽章，但那個簽章任何人都能產生，只會增加證明時間，所以不放。供沒有硬體金鑰證明的裝置使用（模擬器、沒有 TEE 金鑰證明的手機）；錢包仍然要真的做過比對才會產生這種證明，所以沒有相機比對畫面的桌面版不提供。

**公開介面與查驗**

兩種電路的公開輸入輸出與官方 FaceMatch 完全相同（`comm_in`、`current_date`、`service_scope`、`service_subscope`；參數承諾、nullifier 類型、nullifier、OPRF 公鑰雜湊），參數承諾也用官方的公式，所以能與官方的其他子證明串接（fast 模式逐一驗證子證明）。查驗端以驗證金鑰雜湊分辨是哪一種電路：這些電路不在 zkPassport 的電路註冊表裡，要另列本專案自己的清單，zkPassport 的查驗端一律不接受。查驗結果建議分三級顯示，由查驗方選擇接受到哪一級：

| 等級 | 電路 | 查驗端核對 |
| --- | --- | --- |
| 平台完整性（5.5） | 官方 Android 電路，本專案的值 | Google 根、environment、本專案 app id、本專案 Play Integrity 公鑰 |
| 金鑰證明 | `diw_facematch_keyattest_*` | Google 根、environment（1，或依政策接受 2）、本專案 app id、本專案簽署憑證雜湊 |
| 自我聲明 | `diw_facematch_self` | 只確認承諾是「無證明」；顯示為未經證明 |

**限制（要寫進畫面與聲明）**

- 金鑰證明版無法發現已外洩或已撤銷的證明金鑰。Google 的撤銷清單以憑證序號查詢，而憑證鏈是電路的私密輸入，查驗端看不到；公開憑證鏈又會讓不同服務能認出同一台裝置。以外洩金鑰偽造開機狀態的裝置（常見於已 root 並偽裝的手機）能通過金鑰證明版，Play Integrity 有機會擋下。所以它的保證低於 5.5，不能互相取代。
- 套件名稱與簽署憑證雜湊由作業系統填報，只有 environment 為 1 或 2 時才有意義；environment 為 0 時等同自我聲明。
- 與官方電路相同：不檢查憑證效期、不檢查聲明的新鮮度（同一份已簽的 client data 可以重複使用）。
- 桌面沒有對等的機制：TPM 或 Secure Enclave 只能證明金鑰在硬體裡，不能證明是哪個程式在用。macOS 原生 App 能否使用 App Attest 未查證；本專案的桌面版是 JVM 程式，不適用。桌面只能用自我聲明版，或日後改由配對的手機代做人臉比對（未設計）。

**實作狀態與量測（2026-11-13）**

- 原始碼在 `native/circuits-zkpassport`（nargo 1.0.0、bb 6.0.0，與官方電路相同），依賴的官方程式庫原樣收在 `native/vendor/zkpassport-circuits`（Apache-2.0）。
- 測試：程式庫 8 項、自我聲明版 4 項（`nargo test`）。金鑰證明版以合成憑證鏈（新產生的金鑰、虛構的 App、官方測試用的樣本證件）執行，ECDSA 根與 RSA 根各一種形狀，各 13 項：四種開機狀態各自得到預期的承諾；軟體證明、軟體金鑰、匯入的金鑰、rootOfTrust 只在軟體清單、他人的 client data 簽章、被改過的憑證、模式不符、DG2 不符都無法證明；challenge 裡的假 rootOfTrust 不被採用。合成鏈的根不是 Google 的根：電路只承諾根金鑰，由查驗端比對。
- 規模（雲端 x86_64、4 執行緒，bb 6.0.0 UltraHonk，證明後皆驗證通過）：

| 電路 | 閘數 | 證明時間 |
| --- | --- | --- |
| 自我聲明版 | 9,604 | 0.3 秒 |
| 金鑰證明版，P-384 根、1 個中繼（P-384／SHA-384） | 927,292 | 17.6 秒 |
| 金鑰證明版，RSA 根、2 個中繼（P-256／SHA-256、P-384／SHA-384） | 849,214 | 9.9 秒 |
| 金鑰證明版，P-384 根、3 個中繼（皆 P-384／SHA-384），最大的形狀 | 1,639,456 | 未量測（只編譯） |
| 官方 Android 電路，P-384 根、1 個中繼（P-384／SHA-384），供對照 | 1,177,595 | 未量測 |

- 單一中繼的形狀在 2^20 閘以內，官方同形狀超過（需要 2^21 的 SRS）；三個中繼的形狀仍會超過 2^20。
- 未驗證：真實裝置的憑證鏈（合成的擴充欄位依 Android 文件的結構產生，實機的欄位順序與長度可能不同）；手機上的證明時間；程式庫修訂 `2c5673d` 的承諾與線上 0.22.0 電路是否一致，要與真實子證明串接時才能確認。

**接進錢包（2026-11-14）**

請求與回應：

- 查驗方在 zkPassport 的查詢裡加 `"facematch": {"mode": "regular" | "strict", "diw": ["keyattest", "self"]}`。`mode` 是 zkPassport 自己的欄位；`diw` 是本專案的擴充，列出查驗方願意接受的本專案證明種類，zkPassport 的 App 不認得這個鍵【未實測它是否忽略】。沒有 `diw` 的請求只接受 zkPassport 官方 App 的證明，本錢包只能拒絕。
- 持有端的 driver（`native/vendor/zkpassport`，不改）不認得 `facematch`，所以錢包把這一項從交給 driver 的查詢拿掉，等 driver 完成其他子證明後，以同一個鹽、scope 與日期另外產生 FaceMatch 證明（`ZkPassportProver.faceMatch`），它的 `comm_in` 因此等於證明組的承諾；私密 nullifier 不公開（nullifier 輸出為 0）。證明訊息與官方格式相同，另帶 `vkey`（驗證金鑰）與 `committedInputs.facematch`（`mode`、`environment`、`appId`，金鑰證明版另有 `rootKeyLeaf`、`signerDigest`），查詢結果加上 `facematch: {mode, passed: true}`。
- 電路執行前先由電路算出驗證金鑰並核對雜湊在釘選清單內（`native/circuits-zkpassport/circuits.json`，79 項，建置時內嵌在原生函式庫）；證明產生後先在本機驗證一次才送出。

人臉比對（Android，`AndroidFaceMatch`）：

- 以 Multipaz `multipaz-facenet` 0.102.0 的流程比對：BlazeFace 找臉、ArcFace 四點對齊、MobileFaceNet（Qualcomm AI Hub 的模型，隨 App 放在 `assets/facenet`）算 128 維特徵、MiniFASNetV2 做單張的被動活體判定。Multipaz 的 Android 偵測與模型類別是 internal，錢包把同一段流程放在 `FacePipeline`（改寫自 `AndroidFaceDetector`、`AndroidFaceNetInterpreter`，模型相同），相機 session 是 `AveragedFaceSession`（`FaceNetSessionBase` 的子類別，姿勢引導、活體、連續兩次通過與逾時都沿用 Multipaz）：每次比對用最近連續 5 幀正臉特徵的平均，不用單幀；中間有一幀不是單一正臉就重新累積。相機畫面是 Multipaz 的 `FaceMatcherPromptDialog`，參考照片是晶片讀出的 DG2（JPEG 或 JPEG 2000）。比對通過的條件是平均特徵與 DG2 的餘弦相似度達 0.47 且被動活體分數達 0.5（活體分數是 Multipaz 的預設值；相似度門檻由 Multipaz 預設的 0.63 改為校準值，見下方）。
- 選用模型 FaceNet-512（facenet-pytorch 的 VGGFace2 權重，MIT；`features/facenet` 隨選模組，Google Play 版在 zkPassport 設定安裝，GitHub 的完整 APK 內含）：設定「人臉比對模型」開啟後改用它（`WalletSettings.zkPassportFaceNet`），160 像素輸入、512 維特徵、門檻 0.74，同樣取 5 幀平均；沒有安裝時比對失敗並回報 `facematch_model`，不會默默改回內建模型。兩個模型的分數尺度不同，門檻各自校準。
- 2026-11-27 實機回報：MobileFaceNet 在 0.47 已能通過，但戴眼鏡時失敗，而持有者不戴眼鏡看不清提示（包括轉頭檢查）。門檻不放寬，改為讓持有者摘下眼鏡也能操作：設定「朗讀人臉比對的指示」（`WalletSettings.zkPassportFaceVoice`，預設關閉）以 Android 的 `TextToSpeech` 唸出開場說明與每個新出現的提示（`FaceVoice`，同一提示停留時每 5 秒重複一次，結果唸完後才關閉引擎），唸的只有 App 固定的提示文字，語言依 App 的語言（`face_voice_locale`）；manifest 為此在 `<queries>` 宣告 `TTS_SERVICE`。人臉比對與轉頭檢查的畫面另以較大的字型顯示（`WalletPromptDialogs`：Multipaz 的 `FaceMatcherPromptDialog`、`FaceMatcherLivenessPromptDialog` 包在放大 `headlineSmall`、`titleMedium`、`bodyLarge` 的 `MaterialTheme` 裡，其他對話框不變）。
- `regular`：一次相機比對。`strict`：比對通過後再做一次轉頭檢查（正面、左、右，左右順序隨機），那一次拍到的正面照也要與 DG2 相符。
- 比對在同意之後、向請求方回覆接受之前進行；沒有通過、取消或讀不到照片時不回覆接受，請求方收不到任何證明。相機影像、特徵與分數只在記憶體，不保存、不傳送、不寫入紀錄。
- 2026-11-21 實機回報（台灣護照）：比對畫面的提示是英文，且不論戴不戴眼鏡都比對失敗（zkPassport 官方 App 也失敗），紀錄卻寫「已取消」。原因與處理：Multipaz FaceNet 0.102.0 的提示文字寫死在 session 裡（`FaceNetSessionBase`、`FaceNetLivenessSessionBase`），錢包以包裝的 session 逐字換成 App 的語言（`FaceMatchText`）；比對失敗時 Multipaz 的畫面兩秒後自行關閉，對錢包來說與持有者按關閉相同，現在依 session 狀態區分，並回報原因：不符（附最高相似度與門檻）、活體檢查、逾時、護照照片找不到人臉。JPEG 2000 的護照照片改由錢包自己的解碼器（hayro-jpeg2000，即文件詳情顯示照片所用）轉成 PNG 再交給 Multipaz，不再走 Multipaz 的 jj2000 備援解碼。門檻與模型不變；比對失敗的真正原因（照片與現在的樣貌、門檻或解碼）要看重測顯示的相似度才能判斷。相機權限的提示仍是 Multipaz 內建的英文（它只有簡體中文翻譯）。
- 2026-11-26 門檻校準：重測回報最高相似度 0.46（門檻 0.63）。以 `tools/facematch-eval` 照 App 的流程在 LFW 上量測（4871 張、約 1186 萬組他人配對）：MobileFaceNet 在 0.63 的誤接受率約千萬分之 7.6，但同一人只有 59.8% 通過。使用者要求誤接受率達十萬分之一的安全程度，在這個標準下 MobileFaceNet 的門檻是 0.47（同一人 90.0% 通過），FaceNet-512 是 0.74（64.6%）：FaceNet-512 在每一種誤接受率下的通過率都較低，因為對齊方式是 ArcFace 的裁切，正是 MobileFaceNet 的訓練方式，FaceNet 則以保留邊緣的 MTCNN 裁切訓練。所以預設 MobileFaceNet、門檻 0.47，FaceNet-512 只做選用的備用模型。逐幀比對時冒用者每一幀都有一次機會；以同一工具模擬十幀的工作階段（臉部特徵點約 1 像素、亮度 10% 與雜訊的擾動），0.47 時逐幀的誤接受為十萬分之 1.24，5 幀平均為 1.13，單張對單張為 1.05，同一人的通過率三者相近（約 90%）。模擬的畫面差異比真實相機小、張數也少，實際差距應更大，要以實機資料再量。LFW 是同類照片，晶片照片對自拍的同一人分數會較低（0.46 與 0.47 只差一點），門檻之後可依實機資料以同一工具重新校準。
- Multipaz 明說這個模組不保證比對準確度與防偽能力；被動活體擋得住的是翻拍照片與螢幕，擋不住的攻擊（高品質面具、注入相機畫面）不在保證範圍。這項限制寫在專門聲明裡。

金鑰證明與種類的選擇：

- 請求接受 `keyattest` 時，錢包把比對結果寫成 zkPassport 的 `ZKPassportAppAttest`（App 版本、模式、DG2 雜湊、特徵雜湊、分數與門檻），在 Android Keystore 新產生一把 P-256 金鑰（帶金鑰證明，challenge 為聲明的 32 位元組雜湊）簽署，用完即刪。錢包先讀憑證的金鑰證明擴充欄位（`KeyAttestationInfo`，與電路相同的讀法）：兩個安全等級都是 TEE 或 StrongBox、套件名稱是本 App、有簽署憑證雜湊，才採用；否則視為沒有金鑰證明。
- 沒有可用的金鑰證明時，請求也接受 `self` 就改用自我聲明版；只接受 `keyattest` 則失敗並說明。兩者都接受時優先用金鑰證明版。
- 金鑰證明版的 78 個電路共約 528 MB，不隨 App 散布：錢包依這台裝置憑證鏈的形狀只下載用到的那一個（50 KB 到 12 MB），來源是本 repo 的 release `zkpassport-facematch-v1`。檔案是資料（ACIR 電路描述），不是可執行程式碼；下載後由電路算出驗證金鑰並核對釘選的雜湊，不符就丟棄。自我聲明版（72 KB）內嵌在原生函式庫。
- 以遠端證明主機產生時，工作內容多帶 `facematch`（聲明、憑證鏈、簽章）；主機要支援才會回傳 FaceMatch 證明，否則錢包以 `facematch_remote` 結束，不送出缺這一項的證明組。diw-wallet-server 的證明主機尚未支援。

查驗端：

- 原生查驗核心（`native/zkpassport-verify/src/facematch.rs`）依電路名稱分辨種類，從承諾的輸入重算參數承諾並比對證明的公開值，再套用查驗方的政策：`accept`（接受的種類，官方一律接受）、`apps`（金鑰證明版接受的 App：套件名稱加簽署憑證雜湊）、`allowSelfSigned`（接受 environment 2）、`roots`（測試裝置的額外根）。證明的模式必須等於請求的模式。
- 錯誤代碼：`facematch_level:<種類>`、`facematch_root`、`facematch_app`、`facematch_environment`、`query:facematch`、`parameters:*`。
- 查驗畫面可選模式、是否接受金鑰證明版（列出接受的 App，可一鍵加入本 App 自己的套件名稱與簽署憑證雜湊，清單存在設定）、是否接受 environment 2、是否接受自我聲明版。結果列出種類、模式、App 與 environment；自我聲明版與 environment 不是 1 的金鑰證明版一律標示為需留意，不會是「通過」。

驗證金鑰與編譯器（2026-11-15）：

- 以 GCC 13 編譯的 Barretenberg（先前 Linux 桌面版與本機建置的做法）對含 secp256r1 ECDSA 黑盒的電路算出的驗證金鑰，與上游 bb 指令、clang 編譯的版本及 zkPassport 線上清單都不同；最小的單一 P-256 驗章電路就能重現。官方 Android FaceMatch 電路與本專案金鑰證明版都用這個黑盒；其他抽查的官方電路（iOS FaceMatch、DSC 與 ID 資料簽章、資料完整性、制裁清單）一致。原因沒有追到程式碼層級；上游只以 clang 建置。
- 因此 Linux 的 Barretenberg 與橋接程式改用 clang 編譯（`native/zkpdf-prover/tools/build_bb.py`、`native/build.sh`），`circuits.json` 的金鑰雜湊以上游 bb 指令重算。Android（NDK clang）、Windows（llvm-mingw clang）與 macOS（Apple clang）本來就用 clang。Linux ARM64 改為 clang 交叉編譯後尚未重新驗證。

已驗證與未驗證：

- 已驗證（雲端 x86_64）：自我聲明版（約 1 秒）與金鑰證明版（P-384 根、1 個中繼；clang 版後端重新釘選金鑰後，整個測試含算出金鑰、核對清單、證明與自我驗證約 59 秒）由錢包的證明器實際產生，承諾等於查驗核心重算的值；查驗核心對三種種類與各項政策的測試；App 流程測試（比對在接受之前、金鑰證明優先、退回自我聲明、各種失敗）。
- 未驗證：Android 實機上的相機比對、金鑰證明的實際憑證鏈能否對上 78 種形狀、手機上的證明時間與記憶體；完整證明組（真實護照的子證明加 FaceMatch）端到端；zkPassport 官方 App 產生的 FaceMatch 證明在本錢包查驗端的結果。79 個電路都能以現有 CRS（2^21）算出驗證金鑰，最大的形狀也在範圍內。

### 5.7 兩支本錢包之間經服務端轉送（2026-11-21 使用者要求）

本錢包的擴充，不改 zkPassport 的標準協定：請求連結的標準參數（`d`、`t`、`c`、`s`、`p`、`m`、`v`、`dt`、`dev`）照 SDK 原樣排在前面，擴充參數接在後面，zkPassport 官方 App 照舊只走 bridge。

- 查驗端：使用者有服務端時（`ServerModel.relaysForVerifier` 的第一個），在它的 `/zktls/relay/{room}` 開一個房間，連結附上 `diw_relay`（relay 的 ws 或 wss 位址）與 `diw_room`（16 位元組亂數，base64url）。查驗端同時在 bridge 與房間等待，誰先收到持有者的 handshake 就用誰，另一條不再處理。
- 持有端：連結有 `diw_relay` 時先進房間送 handshake，15 秒內收到查驗端加密的 `hello` 才改走 relay，否則回到 bridge。「只用自己的服務端」政策下，不是自己服務端的 relay 一律略過。
- 訊息與 bridge 相同（secp256k1 ECDH、AES-GCM、zlib 分塊的 JSON-RPC），以二進位訊框經 relay 轉送；relay 只看到密文。持有端切到其他 App 或換網路時連線會斷，兩端在 5 分鐘內重新進入同一個房間並從原處繼續；超過時間才視為中斷。
- 來源：relay 只依房間代碼配對，連上 relay 只證明伺服器是誰，不證明房間另一端代表連結的網域，所以 relay 來源一律不算已確認。同意畫面以「轉送請求：無法由連線確認查驗方網域」標示並顯示 relay 的來源供參考，接受前一律要強提示確認，與附近的方式相同。
- 只在兩支本錢包之間：每個證明另外附上驗證金鑰 `vkey`，查驗端的原生檢查先以 manifest 的雜湊核對金鑰才使用（`native/zkpassport-verify` 的 `vkey:<電路>` 檢查），所以來源不需信任；經 bridge 送出的訊息不加這個欄位。
- 驗證：`ZkPassportDiwTransportTest`（標準連結不含擴充、擴充參數讀回、經 relay 完整交換、`vkey` 只出現在擴充路徑）；標準路徑沿用 `ZkPassportResponderTest`。

### 5.7.1 證明驗算交給另一台（2026-12-27 使用者要求）

查驗端把工作分成兩段，讓沒有 Barretenberg 的主機也能查驗：

- 敘述檢查（`zkpassport_plan`、`zkpdf_policy`，原生功能 `zkcheck`，相容版也有）：請求的綁定、電路登錄、驗證金鑰雜湊、公開輸入、CSCA 與日期，全部在本機完成。
- UltraHonk 驗算（`ultrahonk_verify`）：只回答一個證明在一把金鑰下是否有效。本機沒有 Barretenberg 時由 `ZkProofChecker` 交給呼叫端指定的對象；錢包 App 不設定它，只有服務端的網頁查驗端使用（伺服器 DESIGN 3.6）。

敘述檢查沒通過就不送出證明。沒有人驗算時結果是「未驗算」（`proof_unchecked`），不判定通過，也不當成證明無效；結果的 `checkedBy` 記下由誰驗算。

### 5.8 離線查驗：區域網路與藍牙，電路與註冊表快取（2026-11-21 使用者要求）

使用者要求：離線查驗不經服務端，靠快取的電路，走藍牙或區域網路。

傳輸（兩支本錢包之間，擴充參數）：

- 查驗端在請求期間於本機所有區網位址監聽（`BondsLanLink.serve`，與 Bonds 區網相同的規則：純 http、私有 IPv4、最多 4 個位址、隨機路徑），Android 另以 Bonds BLE central 掃描一次性的服務 UUID（藍牙權限剛被請求、尚未回覆時連結照樣附上 UUID，使用者允許後才開始掃描；拒絕或藍牙關閉時只剩其他方式）。連結附上 `diw_lan`（以逗號分隔的位址）與 `diw_ble`（UUID）。有附近的方式時 QR 立即顯示，不必等 bridge 連上；bridge 與 relay 都放棄時，只要附近還在等待就不判定失敗。
- 持有端的順序：relay、附近、bridge。附近先探測區網位址（任何 HTTP 回覆都算到得了，每個 3 秒），都不行再看藍牙是否可用；選定後同意畫面標示「近距離請求：無法由連線確認查驗方網域」，接受前一律要強提示確認，因為沒有來源可比對。
- 一次交換：持有端把要送的 bridge 訊框（先 handshake，再 `accept`、各個 `proof`、`done`，或 `reject`、`error`）全部收齊，包成 `{"t":"diw-zkpassport-nearby","v":1,"frames":[...]}` 一次送出（區網 POST，或 BLE 的 Bonds 分段），上限 1 MB（BLE 連結的上限）。查驗端逐框交給同一個 bridge 協定物件解密，回 `{"received":true}` 後在背景驗證；同一份再送一次照樣回收到，不是這個請求的內容回 `error`。區網送不出去時改走藍牙。內容以請求的金鑰端到端加密，網路與無線電只看到密文。
- 設定的「接受附近本錢包的回應」（預設開啟）關閉時，查驗端不監聽區網也不掃描藍牙。

快取（查驗與回應都能離線）：

- 註冊表紀錄：`ZkPassportRegistry` 在節點回覆有效時記下 `isRootValid` 的結果與時間（`valid-<鏈>-<註冊表>-<根>.txt`），以及 `latestRoot`（`latest-<鏈>-<註冊表>.txt`）。節點連不上時，曾經驗證有效的根才以紀錄為準並回報紀錄時間；從未驗證過的根仍是 `registry_unreachable`。查驗結果的 `registryAsOf` 記最舊的那筆紀錄時間，結果卡改為「需留意」並寫「離線查驗：註冊表狀態為這台裝置在 ○○ 的紀錄」。
- 電路與檔案：manifest 依版本、驗證金鑰依雜湊、憑證包依根、電路包依網址快取（原有）。兩支本錢包之間證明附上 `vkey`，所以查驗端離線時不必先有電路包。
- 預先下載（設定的 zkPassport「離線查驗」）：查驗端讀取持有端會用的版本（鏈上最新且可證明的版本，與內建版本，5.9）的 manifest 並確認電路根、第 4 號註冊表的最新根、最新憑證根與其有效性、憑證包（測試環境另含 Sepolia）；持有端對每本已保存的護照以涵蓋本錢包請求所有條件的查詢（各揭露欄位、年齡、國籍與發證國的包含及排除、綁定資料）跑一次 zkPassport 的 driver，只取得並核對它規劃的電路，不產生證明（`ZkPassportProver.prepare`）。設定頁顯示註冊表狀態日期、檔案數與大小，可刪除。
- 限制：憑證樹根會更新。持有端以它記錄的最新根產生證明，查驗端離線時只認得自己記錄過有效的根，兩邊記錄的日期差太多時會停在 `registry_unreachable`，需要其中一方連上網路。官方 zkPassport App 不會使用這些方式。
- 驗證：`ZkPassportDiwTransportTest`（附近一次交換、拒絕、重送、註冊表紀錄與離線回退）。未驗證：兩支 Android 實機的區網與藍牙交換、預先下載後的實際離線證明與查驗。

### 5.9 電路版本的動態支援（2026-12-10 使用者要求）

使用者要求：zkPassport 發佈新電路版本時，不必等本錢包發新版就能使用。

做法：

- 版本來源是鏈上的電路註冊表（根註冊表第 2 號），不是 zkPassport 的網站。持有端讀 `latestRoot(2)`，以 `https://circuits2.zkpassport.id/<mainnet|testnet>/by-root/<根>/manifest.json` 取得該根的 manifest，原生 `zkpassport_circuit_root` 重算的樹根必須等於鏈上的根，才採用 manifest 裡的版本（`ZkPassportRegistry.latestCircuitVersion`）。之後的流程與固定版本相同：每個電路的驗證金鑰在本機導出並對 manifest 葉核對，不在註冊表內的電路不會執行。
- 採用條件：版本格式為 `主.次.修訂`、不低於 0.22.0（bb v6，`ZkPassport.provable`），且這個 App 版本沒有記錄過它失敗。不符合，或註冊表、manifest 讀不到時，用內建的 `ZkPassport.CIRCUIT_VERSION`（目前 0.23.0，本版已核對的最新版本）。
- 退回：以動態版本證明失敗（不含取消、裝置缺元件、OPRF、憑證包與撤銷這類與版本無關的錯誤）時，改用內建版本重試一次；重試成功就把該版本記在 `unsupported-<鏈>-<內建版本>.txt`，這個 App 版本不再嘗試，更新 App 後會重新嘗試。新版本的 manifest、電路根狀態或電路下載不到時（例如離線，只快取了內建版本的電路）也以內建版本重試，但不記為不支援。重試也失敗時回報重試的錯誤。離線預先下載（5.8）在動態版本與內建版本不同時兩個版本的電路都準備，讓離線時的退回也有電路可用；新版本準備失敗（與版本有關的錯誤或下載不到）時只準備內建版本；查驗端保存 manifest 的步驟也一樣，新版本的 manifest 下載不到或核對不過時繼續保存內建版本，只有內建版本失敗才中止。
- 範圍與限制：動態支援只涵蓋電路輸入格式不變的新版本。zkPassport 的 driver 與輸入產生程式（vendored 的 `zkpassport-core`）是編譯進 App 的，新版若改了電路介面（例如 0.23.0 的 FaceMatch 撤銷樹、`data_check_integrity` 的回傳），仍要更新 App；這時退回機制讓回應照常以內建版本完成。新版本若改了證明後端（例如再換 Barretenberg 大版本），驗證金鑰核對會失敗（`circuit_backend`）並退回。
- 查驗端本來就依證明所附的版本取 manifest、以鏈上註冊表判定，不需另外處理；FaceMatch 參數承諾依證明的版本選五或六個參數（5.5）。
- 伺服器代為證明：錢包不再送 `circuit_version`，伺服器以同一套規則自行選版本；舊版伺服器沒收到時用它內建的版本。
- 驗證：`ZkPassportBridgeTest.latestCircuitVersionFollowsTheRegistryRoot`、`circuitVersionsCompareNumerically`；原生 `facematch_from_0_23_commits_to_the_revocation_root`、`the_empty_revocation_tree_is_the_sdks` 與 `platform_inputs_follow_zkpassports_android_circuits` 的 0.23.0 部分。未實測：以 0.23.0 電路在手機上實際證明與查驗。

## 6. 對外服務與法律聲明

依使用者 2026-11-05 的要求，與 TWDIW、Microsoft Verified ID 類似、依賴特定營運方服務的支援，需要專門的法律聲明與確認頁，不同意即停用。zkPassport 屬於此類：

| 服務 | 用途 | 看得到什麼 | 不用時的替代 |
|---|---|---|---|
| bridge `wss://bridge.zkpassport.id` | Z2、Z3 傳送 | IP、時間、bridge ID、密文大小；密文本身看不到 | 自架相容 bridge（`packages/bridge`，Apache-2.0，可放 diw-wallet-server）只能用在雙方都是本錢包的情況，官方 App 與網站固定用官方 bridge |
| 電路 CDN、憑證包、制裁清單 | 下載電路、憑證包 | IP、下載的電路與憑證樹根（可推得證件國家與簽章演算法） | IPFS 閘道（憑證包有 CID）；本專案鏡像並以雜湊核對 |
| Ethereum RPC | 讀註冊表根 | RPC 提供者看得到查詢的合約 | 使用者自訂 RPC 或自己的節點 |
| 查驗 API | 本機驗證失敗時退回 | 整份證明與查詢結果 | 預設關閉 |
| 雲端證明器 | `compressed` 模式 | 子證明（不是證件原始資料）【推論】 | 預設不做 |
| 本專案 OPRF 端點（diw-wallet-server） | 本專案的加鹽識別碼（5.5） | IP、時間、盲化查詢與授權用的證明；看不到 nullifier 與證件資料 | 不用時只能用未加鹽識別碼 |
| Google Play Integrity、本專案的權杖解密端點 | 本專案的 FaceMatch（5.5） | Google 看得到裝置完整性查詢；本專案伺服器看得到完整性結果，看不到人臉與證件資料 | 沒有 Google Play 服務時改用不經任何服務的替代電路（5.6） |

聲明要寫明：zkPassport 不是本專案的服務、上述各項的資料流向、本專案的 FaceMatch 與加鹽識別碼只被本專案的查驗端接受、zkPassport 服務條款允許營運方隨時變更或停止服務（Terms 第 11、17 節）、以及未加鹽唯一識別碼可被發證國推算。聲明頁與停用開關由「法律聲明與初始化頁面」那串統一設計；Z1 不依賴 zkPassport，不受此停用影響。

## 7. 安全與隱私審查重點

- **bridge 的固定 nonce**：同一工作階段所有訊息共用一個 GCM nonce，金鑰也沒有經過 KDF。看得到密文的一方（bridge 營運者或網路上的人）可以由兩則密文推得明文的 XOR，並可能偽造訊息【確認：`zkpassport-bridge/src/lib.rs`；推論：GCM nonce 重用的已知後果】。本錢包為了互通只能照做，但要：每次請求用新的 ECDH 金鑰對、不在 bridge 上傳送任何未經 ZK 處理的個資、查驗端只信任驗證通過的證明而不信任 `done` 的明文結果。已決定經 GitHub 私密漏洞回報向 zkPassport 回報（第 8 節）。
- **網域未經驗證**：網址的 `d` 由建立請求的人填寫，惡意網站可以填別人的網域，取得綁定該網域的證明後轉送給真正的網站使用。持有端要比對 bridge 回報的建立者 origin 與 `d`，不一致時強提示；查驗端（Z2）以自己控制的網域建立請求。
- **唯一識別碼的可連結性**：未加鹽識別碼對同一服務固定，且發證國可推算；同意畫面要寫明。
- **DG2 相片與完整 DG1** 不得寫入紀錄、log 或當機報告（沿用 p4-zkp.md 第 10 節的私密輸入規則）。
- **測試證件**：ZKR 模擬護照與 Sepolia 註冊表只在測試環境，與正式結果在畫面上區分。
- **電路來源**：只接受 manifest 內、雜湊相符、且 manifest 根等於鏈上電路註冊表根的電路；這也是信任 zkPassport 營運方的地方，聲明中要寫明。

## 8. 決定（2026-11-05）

| # | 事項 | 決定 |
|---|---|---|
| 1 | 範圍 | Z1 到 Z4 全做，Z3（本錢包直接回應 zkPassport 請求）最後完成 |
| 2 | 時程 | P4 完成後開始，作為 P4 的延伸工作包；Z1 不依賴 ZK |
| 3 | 查驗 API 退回 | 預設關閉，使用者可在設定開啟 |
| 4 | Ethereum RPC | 內建一個公開 RPC，允許自訂 |
| 5 | NFC 實作 | Kotlin 自行實作 BAC／PACE；JMRTD（LGPL-3.0）只作測試對照 |
| 6 | bridge nonce 問題 | 向 zkPassport 回報，經 GitHub 私密漏洞回報（`zkpassport-packages` 的 Security 頁），由使用者送出 |
| 7 | OPRF 與 FaceMatch | 仍要完成，改用本專案的值，私密值以 secret 保存（5.5） |
| 8 | bb 版本 | 升級到 v6.0.0，全專案只留一套（4.2），在 P4 收尾前（M4b 正式範圍凍結前）由 P4 完成 |

順序：（P4 內完成 bb 升級）Z1、Z2、Z4、5.5、Z3。

## 9. 參考

- zkPassport 文件：https://docs.zkpassport.id（原始檔 https://github.com/zkpassport/zkpassport-docs）
- 電路：https://github.com/zkpassport/circuits
- SDK、registry、bridge、Rust 移植：https://github.com/zkpassport/zkpassport-packages
- noir_rs：https://github.com/zkpassport/noir_rs
- 支援國家地圖：https://registry.zkpassport.id/map
- 服務條款：https://zkpassport.id/terms
- ICAO Doc 9303（第 10、11、12 部分）：https://www.icao.int/publications/pages/publication.aspx?docnum=9303
- ICAO PKD 主清單：https://www.icao.int/Security/FAL/PKD/Pages/icao-master-list.aspx
- ISO/IEC 23220 Photo ID：Multipaz `multipaz-doctypes/.../PhotoID.kt`
