# 自簽發憑證改用持有人自己的金鑰簽署

性質：規格。2026-12-19 使用者要求：所有由錢包自簽發的選項，都接受持有人用自己的 OpenPGP、X.509 等憑證代替錢包金鑰簽署，錢包的查驗端要能驗證並標出合適的信任等級。

## 1. 範圍

錢包以自己的金鑰簽發、而且可以改由持有人金鑰簽署的憑證：

| 項目 | 原本的簽署者 | 可改用 | 入口 |
|---|---|---|---|
| 文件衍生憑證（`urn:diw-wallet:vct:document-derived:1`）、電子護照衍生憑證（`TravelDocumentFields.VCT`）、彙整身分憑證（`IdentityBundle.VCT`） | `HolderIdentities.DOCUMENT_ISSUER` did:key，ES256 | X.509、OpenPGP | 製作衍生憑證畫面「4. 簽發者金鑰」；彙整身分憑證畫面「5. 簽發者金鑰」；桌面證明匯入（「匯入證明」先問簽發者） |
| 網頁紀錄（zkTLS 沒有查驗方收據時的 `web-record`） | 同上，附錢包金鑰的金鑰證明 | X.509、OpenPGP | zkTLS 同意畫面勾選「保存結果」後、自行查詢畫面 |
| Photo ID（ISO/IEC 23220 mdoc） | 同一把金鑰，自簽的 Photo ID 憑證 | X.509（EC P-256） | 「製作 Photo ID」先問簽發者 |

不適用（理由寫在這裡，不做開關）：

- Bonds 身分證卡與 vc+moica：格式固定 issuerJWS 為 BONDS_SELF_ISSUED did:key，Bonds 錢包與查驗端只接受這種形式；卡片本身已由持有人的自然人憑證（實體卡或行動自然人憑證）簽署。
- 文件簽署的「錢包金鑰」：簽署畫面本來就能選任何持有人金鑰（自然人憑證卡、PIV、OpenPGP 卡、PKCS#11、系統金鑰、CSC、PKCS#12）。
- 查驗方身分：線上請求已可選 X.509 金鑰（`SIGN_X509`）並附 OpenPGP 證明；ISO 18013-5 讀卡機驗證用的是查驗方 did:key 的自簽讀卡機憑證，屬於另一個工作。
- CAWG 身分彙整（identity claims aggregation）：規格上簽署者就是彙整者（錢包）；持有人自己的 X.509 身分另有 `cawg.x509.cose`，已支援。
- SIOPv2 id_token：規格要求 `sub` 為金鑰指紋或 DID，本來就是持有人自己的金鑰。

## 2. 格式

三種簽署者都是 IETF SD-JWT VC 的 issuer-signed JWT，payload 與原本相同（`cnf` 仍綁錢包安全區的憑證金鑰，出示時的 KB-JWT 不變），只有 `iss` 與 header 不同。共用實作在 `core/document/derived/SelfIssuedSignature.kt`，簽署者是 `verifier/declaration/JwsSigner`（與查驗方身分共用）。

| 簽署者 | `iss` | header | 簽章值 |
|---|---|---|---|
| 錢包金鑰 | did:key | `alg` ES256、`kid` 驗證方法 | ES256 r‖s |
| X.509 | `urn:diw-wallet:issuer:x509:sha256:` + base64url(SHA-256(終端憑證 DER)) | `alg` RS256 或 ES256、`x5c`（終端憑證開頭，經 `TrustRegistry.chainToSend` 補中繼憑證） | RS256（PKCS#1 v1.5）或 ES256 r‖s |
| OpenPGP | `openpgp4fpr:` + 簽章金鑰的 v4 指紋（大寫十六進位） | `alg` `OpenPGP`、`kid` 指紋、`openpgp` 持有人公開金鑰（base64，清單裡的憑證；只有卡片金鑰時為卡片金鑰封包） | 對 JWS 簽署輸入（ASCII 的 `header.payload`）的 OpenPGP v4 分離式簽章（binary document），二進位封包以 base64url 放在簽章欄位 |

選擇理由：

- X.509 用標準 JOSE 的 x5c，其他 SD-JWT VC 查驗端也能驗簽章；`iss` 不用憑證的 SAN，因為個人憑證（例如自然人憑證）通常沒有 URI 或 DNS 名稱，改用終端憑證指紋，查驗時核對 `iss` 就是 x5c 的終端憑證。SM2 金鑰不能用（JOSE 沒有定義），ML-DSA 與 P-384、P-521 只用於 C2PA。
- OpenPGP 沒有 JOSE 演算法。若以卡片金鑰直接做 JWS（RS256、ES256、EdDSA），Ed25519 必須把整段簽署輸入送進卡片（JOSE 的 EdDSA 不先雜湊），簽署輸入常有數 KB（證據含時戳 token），超過卡片的指令長度；改用 OpenPGP 分離式簽章，雜湊在卡外計算，RSA、NIST P-256、Ed25519 卡片都能用，而且任何人都能以 GnuPG 或 Sequoia 驗證：把 JWS 的 `header.payload` 存成檔案、簽章欄位 base64url 解碼成 `.sig`，再 `gpg --verify x.sig x`。代價是 `alg` 不在 JOSE 註冊表，只有本錢包與使用 core 的服務端能驗。
- Photo ID 是 mdoc，ISO/IEC 18013-5 只接受 ECDSA 與 EdDSA 且簽發者必須是 X.509 憑證鏈，所以只接受 EC P-256 的 X.509 金鑰；OpenPGP 卡（P-256 金鑰）可經簽署畫面的「OpenPGP 卡」以 X.509 形式（持卡人憑證或卡片自簽憑證）使用。

私鑰不經過錢包：X.509 金鑰一律經 `DocumentSigner`（卡片、PKCS#11、Android KeyChain 與 Windows／macOS 憑證庫、CSC、PKCS#12 只在記憶體開啟），OpenPGP 只用卡片（`OpenPgpTapSigner.signDetached`）。PIN 只用於這次簽署、不保存；沒有寫入日誌或匯出私鑰的路徑。錢包不在 App 內保存或匯入 OpenPGP 私鑰（見 [openpgp.md](openpgp.md)），也沒有接 OpenKeychain（需要另加 openpgp-api 依賴與 Android 專屬流程，之後可再加）。

## 3. 信任等級

內容仍是持有人自己的陳述，所以這類憑證不會顯示為官方，最高 T2，標籤一律含 `SELF_ISSUED`（`SelfIssuedSignature.decision`）：

| 簽署者 | 判定 |
|---|---|
| 錢包金鑰 | T3（不變），環境 USER |
| X.509 | 憑證鏈以 `TrustRole.DOCUMENT`（文件簽署者：GPKI、AATL、EUTL、系統與使用者匯入的根憑證）判定：連到信任根為 T2（T1 也降為 T2），沒有連到為 T3，用途或演算法違規為 T4 |
| OpenPGP | 以查驗端的 OpenPGP 清單判定（`DocumentInspector` 的 OpenPGP 檢查）：自己的卡或已核對為 T2，未核對或清單沒有、只靠憑證附的公開金鑰為 T3，不信任或撤銷為 T4 |

簽發時錢包以同樣的規則記錄在 `IssuanceRecord`（`tier`、`labels`、`anchorName`、`credentialIssuer` 為上表的 `iss`）；T4 的金鑰拒絕簽發，因為每個查驗端都會拒絕。簽好之後錢包先以查驗端同一個 `SelfIssuedSignature.check` 檢查一次再保存，記錄的等級取自這個檢查，所以 OpenPGP 金鑰已撤銷或過期時不會存成 T2。信任來源改變時 `StatusMonitor` 以同一規則重新判定這類憑證：以自己 X.509 簽的在任何信任來源變動時重判，以自己 OpenPGP 簽的在 OpenPGP 清單或信任變動時重判（`FilesModel.reinspectOpenPgp`），簽章已不通過（例如金鑰改為不信任）時降為 T4；錢包金鑰簽的仍維持 T3。

## 4. 查驗

`PresentationVerifier`（錢包的線上查驗端與使用 core 的服務端）：

- 自簽發類型（`DerivedCredentials.isDerived` 與 `web-record`）由持有人金鑰簽署時，不走 Multipaz 的標準路徑（它只接受 x5c 的 EC 金鑰，也不知道這是持有人自簽），改由 `SelfIssuedSignature.check` 驗：X.509 核對 `iss` 是 x5c 終端憑證並以其公鑰驗 JWS；OpenPGP 核對 `iss` 與 `kid` 是同一個指紋，以清單（或 header 附的公開金鑰，視為未核對）驗分離式簽章，簽章金鑰指紋必須等於 `iss`。之後照舊驗 KB-JWT、類型、要求的欄位、有效期間與證據。
- 不是自簽發類型的憑證不能用 `OpenPGP` 或持有人 x5c 走這條路，一律失敗。
- Photo ID：發行端憑證鏈沒有以 ISSUER 角色連到信任錨時，錢包自己的 Photo ID 憑證（`TravelDocumentPhotoId.walletCertificate`）為 T3，其他憑證鏈以 DOCUMENT 角色依上表判定；近距離查驗（`ReaderModel`）相同。
- 網頁紀錄以前會因為 DID 不受信任而在「簽發者信任」失敗，現在與其他自簽發憑證一樣判定（錢包金鑰 T3）。
- Bonds 雙機出示的「任何證件」（`BondsOfflineVerifier`，k=a）也用 `SelfIssuedSignature.check` 驗持有人金鑰的簽章，結果放在 `BondsVerifiedPresentation.issuerTrust`，接收端顯示這個等級（最高 T2）。
- 「持有人金鑰」只指 OpenPGP，或 x5c 且 `iss` 為 `urn:diw-wallet:issuer:x509:` 開頭；發行者自己用 x5c 簽的憑證仍走原本的發行者路徑。

## 5. 服務端

`diw-wallet-server` 以 submodule 使用 core 的 `PresentationVerifier`，更新 submodule 後即可驗這兩種簽署，不需要改程式：X.509 以服務端的信任錨（DOCUMENT 角色）判定；OpenPGP 沒有清單時一律為 T3（只靠憑證附的公開金鑰）。若服務端要把特定 OpenPGP 金鑰視為已核對，需在建立 `PresentationVerifier` 時給 `documentTrust` 一個回傳那些金鑰的 `openPgpKeys()`。服務端的查驗結果頁若有依簽發者 DID 顯示的文字，`iss` 現在也可能是 `urn:diw-wallet:issuer:x509:...` 或 `openpgp4fpr:...`。

## 6. 測試

`test-servers` 的 `SelfIssuedKeysTest`：RS256 與 ES256 的 X.509 簽發與查驗（有錨點 T2、沒有 T3、不可簽章的憑證 T4、改 payload 與換憑證都失敗、非自簽發類型拒絕）、OpenPGP 卡模擬（Ed25519、RSA、P-256）簽發與查驗（已核對 T2、只靠附的公開金鑰 T3、不信任失敗、指紋不符失敗）、網頁紀錄、錢包金鑰不變、Photo ID 的 P-256 簽署與 RSA 拒絕；`Oid4vpE2eTest.photoIdSignedWithHoldersOwnCertificate` 以 OpenID4VP 出示持有人憑證簽的 Photo ID。
