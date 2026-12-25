# 自簽發內容的去中心化互信：研究

> 撰寫日期：2026-12-24。性質：紀錄（研究）。依據錢包 main `f120725` 與服務端 main `652057b` 的程式與文件。
> 2026-12-24 使用者決定：社群互信先不做，本文只保留研究結果；之後若要實作，先回答第 9 節的問題。現況以 [STATUS.md](../STATUS.md) 為準。

使用者問題：所有自簽發內容能否支援 OpenPGP 或相似的互信機制，讓使用者不經中心化結構達成互信；或由同一服務端的使用者投票，最後由服務端憑證再簽發（兩層簽章）。

## 0. 結論摘要

1. **兩種都可行，而且錢包已經有一半的基礎。** OpenPGP 的「介紹人」（一層認證升 T2）、自簽發憑證改用持有人 OpenPGP／X.509 金鑰簽署（`iss` 為 `openpgp4fpr:` 或 `urn:diw-wallet:issuer:x509:`）、服務端的 OpenID Federation 與本專案 OPRF（zkPassport 加鹽唯一識別碼）都已在 main。
2. **互信能提升的是「這把金鑰屬於這個人」，不是「內容是真的」。** 衍生憑證的內容真實性仍來自證據（機關簽章、zkPDF、zkTLS、護照被動驗證），背書者沒看過原始文件時，投票不能證明內容。所以建議把背書範圍限定在「身分綁定」，內容另由現有證據判定。
3. **最省工的兩層簽章：服務端以 OpenPGP 認證或小型 X.509 CA 簽持有人的金鑰。** 查驗端把服務端金鑰設為 OpenPGP 介紹人，或把服務端根憑證加入信任，現有判定就會給 T2，查驗端幾乎不用改。投票與防灌票（一人一票）是新增的部分。
4. **防灌票可用專案已有的 zkPassport＋本專案 OPRF。** 每個人對同一服務端只有一個加鹽唯一識別碼，服務端不知道是誰，也能保證一人一票。
5. **任何社群背書都不超過 T2，也不會是 T1。** 這符合「非官方最高 T2」的既有規則，需要新增一個標籤（例如 `COMMUNITY_ENDORSED`／`WEB_OF_TRUST`）讓查驗端知道 T2 從何而來。
6. **主要風險是隱私：** 背書圖會公開「誰認識誰」。錢包情境應預設背書只隨出示一起給查驗方，不上傳公開金鑰伺服器。

## 1. 要互信的是什麼

| 層次 | 問題 | 現在的來源 | 互信能不能補 |
|---|---|---|---|
| 身分綁定 | 這把簽發金鑰是不是這個人的 | 錢包金鑰 T3；持有人 X.509 連到錨點 T2；OpenPGP 自己的卡或已核對 T2、介紹人一層 T2 | 可以，這是本研究的主體 |
| 內容真實 | 憑證裡的欄位是不是真的 | 文件簽章、zkPDF、zkTLS、護照被動驗證、MyData | 只有背書者實際核對過原始文件才有意義，而且可被機器驗證的證據永遠比投票強 |
| 持有綁定 | 出示的人是不是持有人 | `cnf`＋KB-JWT、裝置金鑰 | 不需要 |

錢包內的自簽發內容（依 [design/self-issued-keys.md](../design/self-issued-keys.md)）：

| 內容 | 目前簽署者 | 目前等級 | 互信適用性 |
|---|---|---|---|
| 文件衍生、護照衍生、彙整身分憑證（SD-JWT VC） | 錢包 did:key，或持有人 X.509／OpenPGP | T3；持有人金鑰最高 T2 | 高：加上背書可把錢包 did:key 也升到 T2 |
| 網頁紀錄（zkTLS 無收據時） | 同上 | 同上 | 高 |
| Photo ID（mdoc） | 錢包自簽 X.509，或持有人 EC P-256 X.509 | T3／T2 | 中：mdoc 必須是 X.509 鏈，只能走 X.509 CA 型的兩層簽章 |
| OpenPGP 卡的自簽 X.509 憑證 | 卡片 | T3 | 高：服務端 CA 再簽即可 T2 |
| 查驗方身分（線上請求、讀卡機） | 錢包 did:key 或 X.509 | 依鏈 | 中：與持有人同一套機制 |
| Bonds 身分證卡、vc+moica | 固定 BONDS_SELF_ISSUED did:key | 依 Bonds | 不適用：格式固定，不能改 |
| C2PA／CAWG 自簽 | 錢包或持有人金鑰 | 依鏈 | 中：CAWG 的 X.509 身分可走 CA 型 |

## 2. 現有可直接延伸的程式

- `OpenPgpTrust` 與介紹人（[design/openpgp.md](../design/openpgp.md) 第 9 節）：已核對或自己的卡的金鑰可當介紹人，它對「未核對」金鑰的有效認證讓該金鑰升 T2，只算一層、不傳遞，並處理撤銷、過期、認證撤銷。**服務端的 OpenPGP 金鑰被查驗端設成介紹人後，服務端的認證就是現成的兩層簽章。**
- `SelfIssuedSignature`：持有人以 OpenPGP 簽的自簽發憑證，header `openpgp` 附持有人公開金鑰。這個欄位可以同時夾帶介紹人的認證（第三方認證封包），查驗端就不必去公開金鑰伺服器找。
- `TrustRole.DOCUMENT` 的 X.509 判定：持有人 X.509 鏈連到查驗端信任的根即 T2。服務端若有小型 CA，查驗端加入其根即可。
- `FederationResolver` 已解析 Trust Mark 與 `trust_mark_issuers`；服務端 `federation` 功能可當上下級。適合「服務端彼此互信」，不適合個人（見 4.4）。
- 服務端 `oprf`：本專案單一金鑰 OPRF，zkPassport 電路輸出對此服務端唯一的識別碼，服務端只看到盲化點。可直接當一人一票的閘門。

## 3. 方案 A：OpenPGP Web of Trust（完全去中心化）

### 3.1 機制

- **認證（certification，簽章類型 0x10 到 0x13）**：A 以主金鑰簽 B 的「使用者 ID＋公開金鑰」，表示 A 核對過 B 的身分；0x10 到 0x13 表示核對程度（未說明、沒核對、粗略、仔細），實務上多數工具不區分。
- **信任簽章（trust signature 子封包，depth 與 amount）**：A 不只認證 B，還授權 B 當介紹人。depth 為可往下傳的層數，amount 0 到 255（傳統 60 為部分信任、120 為完全信任），可加正規表示式限定只對某些使用者 ID 有效（例如只對 `@example.org`）。
- **GnuPG 傳統模型**：使用者對每把金鑰設 owner trust；一把金鑰有 1 個完全信任或 3 個部分信任的介紹人認證就算有效，最多 5 層（`completes-needed`、`marginals-needed`、`max-cert-depth`）。另有 TOFU 與 tofu+pgp 模式。
- **Sequoia 的 Web of Trust 草案（draft-nhw-web-of-trust-00，2026-07，個人草案，尚未提交）**：把信任當成流量網路。路徑的量是路上最小的 amount，多條路徑以最大流相加，總和達 120 為完全驗證、1 到 119 為部分驗證；信任根由使用者自己設定（無全域根）；以逆向的修改版 Dijkstra 找路徑、Ford-Fulkerson 求最大流；正規表示式只需對最終目標的使用者 ID 符合；認證必須在參考時間有效，撤銷依「外洩」或「退休／被取代」分別處理。`sq` 會自建本機信任根與「影子 CA」（例如「從 keys.openpgp.org 下載」），用來記錄來源並限制可信上限。
- **OpenPGP CA（Sequoia）**：組織以一把 CA 金鑰對成員金鑰做認證、成員回簽 CA 金鑰，並以帶正規表示式的信任簽章把信任限定在組織網域；組織之間可用 bridge 互相授權。這就是「服務端再簽發」在 OpenPGP 世界的現成模式。

### 3.2 散佈問題

2019 年 SKS 金鑰伺服器遭「憑證灌爆」攻擊（任何人都能把大量第三方認證附到別人的金鑰上），之後 keys.openpgp.org 一律拿掉第三方認證。補救用的 1PA3PC（持有人核可第三方認證，簽章類型 0x16、子封包 37）只是個人草案，未進 RFC 9580，2025-03 已過期；抗濫用金鑰庫草案也已過期。所以**不能指望公開金鑰伺服器散佈背書**，可行管道：

1. 隨出示夾帶：自簽發憑證的 `openpgp` header 已附持有人公開金鑰，改為附「持有人核可的」認證（概念同 1PA3PC，但只在本錢包內使用）。
2. 持有人自己的 WKD（有網域的人）。
3. 面對面交換（QR／NFC，類似 Bonds 雙機），也就是傳統的金鑰簽署聚會。
4. 服務端代管（第 5 節），但這又回到半中心化。

### 3.3 評估

| 面向 | 評估 |
|---|---|
| 去中心化 | 最徹底：信任根由每個查驗者自己決定 |
| 標準化 | OpenPGP 本身是 RFC 9580；WoT 計算沒有正式標準（Sequoia 草案仍為個人草案） |
| 相容 | GnuPG／Sequoia 可獨立驗證簽章；但 `alg: OpenPGP` 的 JWS 只有本錢包與 core 服務端能驗 |
| 使用門檻 | 高：需要使用者理解「核對指紋」與「介紹人」；只有 OpenPGP 卡使用者能簽（錢包不保存 OpenPGP 私鑰） |
| 隱私 | 差：認證公開「A 認識 B」且永久存在 |
| 撤銷傳遞 | 慢：撤銷需要對方取得新版公開金鑰 |
| 元件 | Bouncy Castle `bcpg` 能驗所有封包，但沒有 WoT 計算；`sequoia-wot` 有完整演算法，但為 Rust 且採 LGPL 授權（需確認條款是否能與本專案 Apache-2.0 發行與原生建置相容）。依「密碼學優先用維護中的專案」原則，簽章驗證仍交給 bcpg，只有圖演算法需自寫（不是密碼學元件） |

## 4. 方案 B：以憑證表達的背書（DID／VC 型）

讓沒有 OpenPGP 卡的使用者（錢包 did:key、X.509）也能互相背書。

### 4.1 背書憑證

背書者以自己的金鑰簽一張「背書憑證」（SD-JWT VC 或 W3C VC）：

- 主體：被背書金鑰的識別（`openpgp4fpr:`、`urn:diw-wallet:issuer:x509:sha256:`、did:key）。
- 核對方式：當面核對證件、視訊、長期認識、以機器可驗證證據核對（例如看過對方的護照被動驗證結果）。對應 OpenPGP 0x10 到 0x13 的語意，但寫明。
- 範圍：只背書身分綁定，或也背書某張衍生憑證（以其雜湊指定）。
- 可傳遞層數與量（對應 trust signature 的 depth、amount）、有效期間、狀態清單（可撤銷）。

計算沿用方案 A 的同一套圖演算法（節點是金鑰，邊是背書），OpenPGP 認證與背書憑證可以混在同一張圖。

### 4.2 相近的既有做法

- **KERI／ACDC（Trust over IP）**：以金鑰事件紀錄（含預先輪替）作為自我認證識別碼，見證人與觀察者提供去中心化的重複性檢查；ACDC 以「edge」把憑證串成鏈，GLEIF vLEI 用它做組織身分。優點是金鑰輪替與鏈式背書都有規格；缺點是生態系小、要另起見證人網路、與 SD-JWT VC／mdoc 不相容。
- **Keyoxide（Ariadne 身分證明）**：以 OpenPGP 或 ASP 金鑰宣告「我擁有這些帳號／網域」，查驗端到各帳號找回連結。適合作為「綁定網路身分」的補充證據，不是人與人互信。
- **EBSI 的受信發證者註冊與授權鏈（Verifiable Accreditation）**：上層授權下層發證，結構與兩層簽章相同，但根是歐盟機關，不是去中心化。
- **Matrix 交叉簽署、Signal 安全碼、Keybase sigchain**：都是「自己的裝置或聯絡人互相核對」，對應 OpenPGP「已核對指紋」，可借用其 QR 雙向核對的互動設計。

### 4.3 評估

背書憑證是本專案自訂的類型，屬非標準內容，必須與標準路徑隔離、可選。好處是可以用 SD-JWT 選擇性揭露（例如只揭露「有 3 位當面核對者」而不揭露是誰），隱私比 OpenPGP 認證好。

### 4.4 為什麼 OpenID Federation 不適合個人

OpenID Federation 1.0（2026-02 Final）的 Entity ID 必須是含主機名稱的 https URL，個人使用者通常沒有，Trust Mark 也是發給 Entity 的。所以 Federation 適合**服務端與服務端之間**互信（例如多個 diw-wallet-server 組成聯盟，彼此的再簽發可以互認），不適合當個人背書的載體。

## 5. 方案 C：同服務端使用者投票，服務端再簽發（兩層簽章）

### 5.1 流程

1. **申請**：持有人把要被背書的金鑰（或一張自簽發憑證的雜湊與必要的揭露）送到服務端，附自己的簽章。
2. **投票**：同服務端的其他使用者審閱後以自己的金鑰簽一張票（同意、反對、核對方式），票本身就是方案 B 的背書憑證。
3. **一人一票**：每張票附 zkPassport 加鹽唯一識別碼的證明（本專案 OPRF，範圍為此服務端），服務端只知道「這是一個不同的真人」，不知道是誰；同一識別碼只能投一次。沒有護照的人可改用 Bonds 身分證卡或自然人憑證的零知識年齡／身分證明，但那是政府根，屬「借用中心化的唯一性、不揭露身分」。
4. **門檻**：在投票期內達到 k 票同意、反對未超過 j 票，服務端才簽第二層；k、j、投票期由服務端設定並公布在 `/info`。
5. **第二層簽章**（依內容選格式，見 5.2）。
6. **透明紀錄**：服務端把每一次再簽發（含票的雜湊）附加到只能追加的 Merkle 紀錄，錢包取得時一併取得納入證明；任何人可監看服務端有沒有偷偷簽發。設計可參考憑證透明（Certificate Transparency）與 IETF KEYTRANS 工作組的 Key Transparency 架構草案（2026-12 為第 13 版）。
7. **撤銷**：投票者可撤回、持有人可申請撤銷、服務端以狀態清單（Token Status List，錢包已支援）公布。

### 5.2 第二層的格式選擇

| 格式 | 作法 | 查驗端要改的 | 相容性 | 建議 |
|---|---|---|---|---|
| OpenPGP 認證 | 服務端 OpenPGP 金鑰對持有人金鑰做認證（可加正規表示式只對該服務端的使用者 ID 有效），即 OpenPGP CA 模式 | 不用：把服務端金鑰設為介紹人，現有一層介紹人規則給 T2 | GnuPG／Sequoia 也能用 | 推薦（OpenPGP 使用者） |
| X.509 小型 CA | 服務端簽一張持有人金鑰的終端憑證（主體為假名或金鑰指紋，EKU 文件簽署，短效期），中間憑證加 nameConstraints | 不用：把服務端根加入信任，`DOCUMENT` 角色給 T2 | 最廣：PAdES、CAdES、SD-JWT x5c、Photo ID（mdoc）、CAWG 都能用 | 推薦（通用） |
| SD-JWT 多重簽章 | RFC 9901 第 8 節的 JWS JSON Serialization（可選支援）允許 General 格式帶多個簽章：持有人與服務端共同簽同一張憑證；RFC 7515 規定多重簽章哪些必須通過由應用決定 | 要改：查驗端需理解第二個簽章與規則 | 低：多數 SD-JWT VC 查驗端只處理 Compact 格式 | 不建議作為主要方式 |
| 附帶的再簽發憑證 | 服務端另發一張憑證，內容是原憑證的雜湊與投票結果（類似 ACDC 的 edge） | 要改：查驗端需把兩張串起來 | 只有本錢包 | 可作為投票細節的佐證 |
| OpenID Federation Trust Mark | 服務端當 Trust Mark Issuer | 已能解析 | 只適用有 https Entity ID 的主體 | 只用於服務端之間 |

### 5.3 不用單一服務端金鑰：門檻簽章

若連服務端也不想信任，可以讓一組投票委員以 FROST（RFC 9591，兩輪 Schnorr 門檻簽章）共同產生簽章：m 位委員中任 t 位同意才簽得出來，產出的 Ed25519 簽章與一般 Ed25519 簽章無法區分，任何 Ed25519 查驗端都能驗。代價是需要分散式金鑰產生、委員要同時在線、Ed25519 在 X.509 文件簽章與 mdoc 的支援比 P-256 少，而且要找維護中的實作（例如 ZcashFoundation 的 frost 系列 Rust crate）。適合當後期選項。

### 5.4 風險

- **灌票與串通**：一人一票只能擋假帳號，擋不了真人串通。對策：高門檻、反對票否決、投票者也需被背書（票的權重依投票者自己的等級）、透明紀錄讓外界事後追查。
- **投票者看不到真相**：投票者通常無法核對內容，只能核對身分（例如視訊時對照）。對策：投票只背書身分綁定；內容另靠證據。若憑證已有可機器驗證的證據（zkPDF、被動驗證），投票沒有加值，應不開放投票。
- **隱私**：投票者會看到申請內容。對策：只送金鑰與最小揭露，SD-JWT 選擇性揭露；票本身可只公開雜湊。
- **服務端權力**：服務端仍能拒簽或偷簽。透明紀錄可發現偷簽，拒簽只能換服務端；多服務端以 Federation 互認可降低依賴。
- **法律效力**：服務端的再簽發是技術上的信任，不是電子簽章法下的憑證機構所簽發；能否作為法律上的電子簽章需另行判斷，介面要寫清楚。
- **營運負擔**：1 GB VPS 跑 OPRF 沒問題，但 zkPassport 證明驗證與投票資料保存需評估；投票資料需去個資與保存期限。

## 6. 信任等級對應（建議）

都不超過 T2，新增標籤說明來源；T1 只保留給官方清單。

| 情況 | 等級 | 標籤 |
|---|---|---|
| 錢包金鑰自簽、無背書 | T3（不變） | `SELF_ISSUED` |
| 查驗者自己的信任根經完整路徑背書（量達 120，或現行的一層介紹人） | T2 | `SELF_ISSUED`、`USER_ANCHOR`、新增 `WEB_OF_TRUST` |
| 部分背書（量 1 到 119） | T3 | 同上，並顯示背書量與背書者 |
| 服務端再簽發，查驗者信任該服務端根或介紹人金鑰 | T2 | `SELF_ISSUED`、新增 `COMMUNITY_ENDORSED`（顯示服務端、票數、透明紀錄是否已核對） |
| 服務端再簽發，查驗者不信任該服務端 | T3 | 同上，只作資訊 |
| 背書者或服務端金鑰已撤銷、透明紀錄不一致 | T4 | `UNKNOWN_ANCHOR` 或新的不一致標籤 |

## 7. 與既有決定的相容性

- 非標準須可選、與標準隔離：背書憑證、投票、`WEB_OF_TRUST` 計算都屬可選模組，標準 SD-JWT VC／mdoc 查驗路徑不變。OpenPGP 認證與 X.509 CA 是標準格式。
- 密碼學元件優先用維護中的專案：簽章驗證用 Bouncy Castle（`bcpg`、`bcpkix`）；門檻簽章若做需用維護中的 FROST 實作；只有圖演算法與投票規則自寫。
- 低信任操作強提示後允許、查到的金鑰不自動可信：維持；背書只能把未核對升級，不能把「不信任」翻成可信。
- 不另建依賴檢查 workflow：本研究沒有新增依賴；若日後引入 Sequoia 或 FROST，納入現有 CI 檢查。
- 授權：Sequoia 系列為 LGPL，引入前需確認是否可接受（先前已因 LGPL 不用 libfuse）。

## 8. 建議路線（若日後要做）

| 步驟 | 內容 | 工作量 | 依賴 |
|---|---|---|---|
| R1 | 文件化並在介面引導「把服務端或朋友的 OpenPGP 金鑰設為介紹人」，自簽發憑證的 `openpgp` header 夾帶持有人核可的第三方認證，查驗端以介紹人規則判定；新增 `WEB_OF_TRUST` 標籤 | 小 | 現有程式 |
| R2 | 服務端「再簽發」功能（新 `features` 項目）：小型 X.509 CA＋OpenPGP 認證，申請、投票（zkPassport＋OPRF 一人一票）、門檻、Token Status List 撤銷、透明紀錄；錢包端申請、投票、顯示 `COMMUNITY_ENDORSED` | 大 | 服務端 `oprf`、錢包 zkPassport |
| R3 | 多層 WoT 計算（Sequoia 草案的最大流演算法，以 bcpg 驗簽、自寫圖演算法）與背書憑證（讓 did:key 使用者也能互相背書、選擇性揭露背書者） | 中到大 | R1 |
| R4 | 多服務端以 OpenID Federation 互認再簽發；或以 FROST 委員會取代單一服務端金鑰 | 大 | R2 |

## 9. 需要使用者決定的問題

1. 背書範圍：只背書「金鑰屬於某人」，還是也允許對某張衍生憑證的內容投票？（建議只背書身分綁定）
2. 一人一票的門檻：只接受 zkPassport＋OPRF，還是也接受 Bonds 身分證卡、自然人憑證的零知識證明？
3. 多層傳遞：維持現行「只算一層」，還是改成 Sequoia 式可設定層數與量的計算？
4. 第二層格式：X.509 小型 CA、OpenPGP 認證，或兩者都做？
5. 是否接受 LGPL 的 Sequoia 元件，或一律自寫圖演算法？

## 參考

- RFC 9580 OpenPGP：https://www.rfc-editor.org/rfc/rfc9580
- Sequoia OpenPGP Web of Trust 草案（draft-nhw-web-of-trust-00）：https://sequoia-pgp.gitlab.io/sequoia-wot/
- Sequoia 影子 CA：https://book.sequoia-pgp.org/bckgrnd_shadow_cas.html
- OpenPGP CA 介紹：https://sequoia-pgp.org/blog/2021/05/12/202105-hello-openpgp-ca/
- 1PA3PC 草案（已過期）：https://datatracker.ietf.org/doc/html/draft-dkg-openpgp-1pa3pc-02
- 抗濫用金鑰庫草案（已過期）：https://www.ietf.org/archive/id/draft-dkg-openpgp-abuse-resistant-keystore-06.html
- RFC 9901 SD-JWT（第 8 節 JWS JSON Serialization）：https://www.rfc-editor.org/rfc/rfc9901.html
- RFC 7515 JWS（多重簽章由應用決定）：https://www.rfc-editor.org/rfc/rfc7515
- OpenID Federation 1.0（Trust Mark）：https://openid.net/specs/openid-federation-1_0.html
- IETF Key Transparency 架構草案：https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-architecture/
- RFC 9591 FROST：https://www.rfc-editor.org/rfc/rfc9591
- 專案內：[design/openpgp.md](../design/openpgp.md)、[design/self-issued-keys.md](../design/self-issued-keys.md)、[TrustTier.kt](../../core/src/commonMain/kotlin/diw/wallet/core/trust/TrustTier.kt)；服務端 [docs/DESIGN.md](https://github.com/mctea01/diw-wallet-server/blob/main/docs/DESIGN.md) 3.8 OPRF
