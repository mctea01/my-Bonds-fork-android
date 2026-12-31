# C2PA 簽署、CAWG 身分與 AI 來源宣告

狀態：規格（2026-12-03）。目前完成度見 [STATUS.md](../STATUS.md) 第 3.3 節。

本文記錄錢包怎麼在使用者的檔案加上 C2PA 內容憑證與 CAWG 身分聲明、怎麼驗證 CAWG 身分，以及怎麼讀取檔案對 AI 生成與浮水印的宣告（含 Google SynthID）。讀取 C2PA manifest 與 claim 簽章的部分見 [AGENTS.md](../../AGENTS.md) 的 C2PA 段落。

參考規格：C2PA 2.5（2026-10；驗證規則與新宣告見第 1.1 節，容器依 2.5 附錄 A（字型除外）；直播媒體依第 15 章；claim v2、`c2pa.hash.data`、`c2pa.hash.boxes`、`c2pa.hash.bmff.v2`／`v3`、`c2pa.hash.collection.data`、附錄 A 的各容器、`c2pa.actions.v2`、`c2pa.ingredient.v3`）、CAWG Identity Assertion 1.3（`cawg.identity`、`cawg.x509.cose`、`cawg.identity_claims_aggregation`）、CAWG Training and Data Mining 1.1（`cawg.training-mining`）、IPTC Digital Source Type 詞彙、C2PA 軟綁定演算法清單。

## 1. 簽署（`C2paWriter`）

- 容器（`C2paContainers`，C2PA 2.5 附錄 A；2.2 已有的容器存放位置與 c2pa-rs 相同）：

  | 格式 | 存放位置 | 硬綁定 |
  |---|---|---|
  | JPEG | APP11 JPEG XT 盒，超過 64 KB 自動分段 | 資料雜湊（可選方塊雜湊） |
  | PNG | `caBX` 區塊，放在 IHDR 之後 | 資料雜湊（可選方塊雜湊） |
  | WebP、WAV、AVI | RIFF 的 `C2PA` 區塊（WebP 簡易格式先補 `VP8X`） | 資料雜湊 |
  | GIF | 應用程式延伸區塊 `C2PA_GIF`，放在標頭與全域色盤之後，版本升為 89a | 資料雜湊（可選方塊雜湊） |
  | TIFF、DNG | 標籤 0xCD41；單頁放在 IFD0，多頁另加只有這個標籤的最後一個 IFD | 資料雜湊 |
  | SVG | 根元素後的 `<metadata><c2pa:manifest>`（Base64） | 資料雜湊 |
  | MP3、FLAC | ID3v2 的 GEOB 框（`application/c2pa`），FLAC 放在 `fLaC` 前的 ID3 | 資料雜湊 |
  | JPEG XL | 容器格式的 `jumb` 盒（裸碼流先包成容器） | 方塊雜湊（可選資料雜湊） |
  | MP4、MOV、HEIF、HEIC、AVIF 等 BMFF | `ftyp` 之後的 C2PA `uuid` 盒；`stco`、`co64`、`iloc`、`tfhd`、`tfra`、`saio` 的位移一併調整 | `c2pa.hash.bmff.v3` |
  | PDF | 增量更新：內嵌檔案串流，型錄 `/AF` 的檔案規格（`/AFRelationship /C2PA_Manifest`）與 EmbeddedFiles 名稱樹 | 資料雜湊，排除串流內容 |
  | ZIP、OOXML、ODF、EPUB | `META-INF/content_credential.c2pa`，不壓縮，放在中央目錄之前 | `c2pa.hash.collection.data` |
  | HTML | `<head>` 內唯一的 `<script type="application/c2pa">`（Base64），插在 `<head>` 之後（沒有時依序為 `<html>`、doctype 之後）；`<link rel="c2pa-manifest">` 是外部 store | 資料雜湊，排除整個 script 元素；標籤名稱與屬性只以 HTML 定義的 ASCII 空白（tab、LF、FF、CR、空白）分隔，`</script` 之後須是這些字元、`/` 或 `>` 才結束元素 |
  | TTML | `/tt/head/metadata/c2pa:manifest`（Base64），根元素宣告 `xmlns:c2pa`，沒有 head 或 metadata 時建立 | 資料雜湊，排除整個元素 |
  | 結構化文字（程式碼、Markdown、YAML、CSS、WebVTT 等） | 以該格式註解語法包住的 `-----BEGIN C2PA MANIFEST-----` 區塊：有 YAML／TOML front matter 時為其中的多行區塊，有 shebang 或前兩行有編碼宣告（Python PEP 263、Ruby）時放在檔尾、XML 宣告的下一行、WebVTT 的 NOTE 區塊、PHP 第一行只有 `<?php` 時的下一行（否則外部清單，標籤前的文字會被輸出），其餘放在檔首 | 資料雜湊，排除區塊所在的行（在檔尾時從前一個換行起）；驗證時這些行除了區塊只能有註解開頭與對應的結尾（`/*` 配 `*/`、`<!--` 配 `-->`，front matter 內不得有其他字），否則只把分隔符號之間當作區塊，排除範圍對不上而判為不符，避免註解外的內容落在排除範圍；註解開頭必須是該檔案類型（依檔名的媒體類型，沒有時依 XML 宣告或 WebVTT 標頭）的語法，裸區塊只能在 front matter 內，無法得知類型時同樣只把分隔符號之間當作區塊（例如 Python 檔的 `#` 改成 `;` 會讓該行變成程式碼）；UTF-8 BOM 留在檔首，帶 BOM 的 WebVTT 仍把 NOTE 區塊放在標頭區塊之後 |
  | 非結構化文字（text/plain） | 檔尾的 U+FEFF 加變體選擇字元包裝（`C2PATXT\0`、版本、長度、JUMBF、補齊），長度只由 store 大小決定 | 資料雜湊，排除包裝；雜湊輸入為移除包裝後的 NFC UTF-8 |
  | 只附加文字（log、JSON Lines） | 每次簽署在檔尾加一行檢查點（`-----BEGIN C2PA CHECKPOINT----- data:… -----END C2PA CHECKPOINT-----`，JSON Lines 為 `{"c2pa:checkpoint":"data:…"}`），沒有結尾換行時先補 | `c2pa.hash.segment`：上一個檢查點之後到這一行之前的區段，以 `predecessorSentinel` 記錄上一行的位置與雜湊 |
  | MIDI | 指定音軌（format 1 為最後一軌，其他為第一軌）在 `FF 2F` 前的 `FF 7F` 事件（ID `00 43 32`），重算 MTrk 長度 | 資料雜湊，排除 store 位元組 |
  | Ogg | 自己的邏輯位元流，第一個封包為 `\0c2pa` 加 store；它的 BOS 頁放在最前，其餘頁接在原有 BOS 頁之後 | 方塊雜湊：每個邏輯位元流一個方塊（`Stream-<serial>`，store 的為 `C2PA`），頁可不連續 |
  | Parquet | 檔尾 Thrift footer 的 `key_value_metadata` 加 `c2pa:manifest`（Base64），其他項目保留；加密 footer（`PARE`）改外部清單 | 資料雜湊，排除 Base64 值 |
  | ONNX | ModelProto 檔尾加一個 `metadata_props`（欄位 14）`c2pa:manifest` | 資料雜湊，排除 Base64 值 |
  | SafeTensors | 標頭 `__metadata__["c2pa:manifest"]`（Base64），以空白補齊讓資料仍 8 位元組對齊 | 資料雜湊，排除 Base64 值；長度欄位與 JSON 不符為 `assertion.dataHash.malformed` |
  | BlockFact（.facti、.facta、.factv） | 檔尾的 `C2PA` 擴充區塊，更新區塊數 | 資料雜湊，排除區塊內容 |
  | WARC（含逐筆 gzip 與整檔 gzip） | 最後一筆 `WARC-Type: c2pa-provenance`、`Content-Type: application/c2pa` 的記錄，ID 由檔案雜湊導出；gzip 檔以 stored 的 gzip 成員附加 | `c2pa.hash.collection.data`：每筆記錄（解壓後從版本行到結尾兩個 CRLF）一項，URI 為不含角括號的 `WARC-Record-ID` |

  文字容器以內容辨識有 manifest 的檔案，沒有 manifest 時依檔名的媒體類型（`C2paContainers.mediaTypeFor`）選容器；沒有註解語法的格式（CSV、JSON 等）、含單獨 CR 換行或不是 UTF-8 的文字改用外部清單。HTML、結構化文字與檢查點指向 URI 的外部 store 不下載，檢查報告加註。只附加文字已有檢查點時，新簽署一律記為 `c2pa.opened`，以上一個檢查點的 manifest 為成分，且不能簽更新 manifest。這些容器簽完都會讀回並檢查硬綁定。

  其他檔案與無法嵌入的檔案（加密 PDF、交叉參照損壞的 PDF、DocMDP 認證 PDF、ZIP64、分卷或中央目錄後還有資料的 ZIP 等）產生外部清單（`檔名.c2pa`，C2PA sidecar），原檔不變，App 會說明原因。PDF 採增量更新，既有的核准簽章仍有效（檢查結果會顯示簽章後有增量更新）。
- 已有 manifest 的檔案：舊 manifest 保留在同一個 store，新 manifest 以 `c2pa.opened` 加 `parentOf` 成分指向它，成分的 `validationResults` 記錄錢包對舊 manifest 的檢查結果。
- 宣告：`c2pa.actions.v2`（`c2pa.created` 帶 IPTC 數位來源類型，或 `c2pa.opened`）、可選的 `cawg.training-mining`（允許或不允許 AI 訓練與資料探勘）、依上表的硬綁定。方塊雜湊寫最小形式（store 之前的方塊一組、`C2PA` 本身、之後的方塊一組）；BMFF 雜湊用標準排除（`/uuid` 的 C2PA 盒、`/ftyp`、`/mfra`），v3 在每個頂層盒前加入 8 位元組位移；集合雜湊列出每個項目的 URI、雜湊與大小，加上中央目錄雜湊。
- claim 簽章：COSE_Sign1，EC P-256 用 ES256、P-384 用 ES384、P-521 用 ES512，RSA 一律用 PS256（C2PA 不接受 PKCS#1 v1.5）；簽署選項勾選 ESP 時 EC 改用 ESP256／384／512（RFC 9864，完全指定的 ECDSA），ML-DSA-44／65／87 金鑰用同名演算法（RFC 9964）。可加 `sigTst2` 時戳，時戳涵蓋 `["CounterSignature", protected, h'', bstr(signature)]`（與 c2pa-rs 相同）。
- 空間預留：先以同樣大小的佔位硬綁定排版，算出排除範圍與各雜湊，再把 CAWG 身分聲明與 claim 簽章填回同樣大小（CAWG 的 `pad1`／`pad2`、COSE 的 `pad` 標頭），所以最終檔案的雜湊不必重算；完成後確認 manifest 以外的內容與排版時相同。
- 資料雜湊的排除範圍必須與各容器的 manifest 位置完全相同（c2pa-rs 的要求）：RIFF 是區塊標頭加內容、不含奇數長度的補齊位元組；GIF 是整個延伸區塊；TIFF 是標籤指向的資料；SVG 是 Base64 文字；ID3 是 GEOB 的資料；PDF 是串流內容。排除範圍以外還有其他範圍時，驗證結果另列 `*.additionalExclusionsPresent`。

### 驗證硬綁定（`C2paBindings`）

- 作用中的 manifest 只能有一個硬綁定（`assertion.multipleHardBindings`，2.5 的代碼），且必須在簽署的 claim 中（`claim.hardBindings.missing`）。
- `c2pa.hash.boxes`（`C2paBoxHash`）：JPEG 標記區段、PNG 區塊、GIF 區塊、JPEG XL 盒依規格命名，store 為 `C2PA`，結尾多出的位元組為 `c2pa.after`；必須依序列出檔案的每個方塊。
- `c2pa.hash.bmff`（`C2paBmff`）：v1、v2、v3 與排除條件（xpath、長度、版本、旗標、資料、子集）依 c2pa-rs 解讀，但 `exact=false` 的旗標以規格為先（box 必須設定排除條件指定的每個位元），雜湊不符時才改用 c2pa-rs 的解讀（box 不得設定排除條件以外的位元）重算，靠回退相符時另加說明（2026-11-28 使用者決定：標準優先、支援非標準回退）；Merkle 樹：分段 MP4（`moof` 到下一個 `moof`）必須有 `purpose` 為 `merkle` 的輔助 uuid 盒（CBOR `uniqueId`、`localId`、`location`、`hashes` 加零補齊），逐一以證明路徑驗證；初始化區段單獨驗證時另加說明，`initHash` 對只有初始化區段的檔案雜湊整個檔案。非分段檔案先依規格以 `mdat` 內容（略過 16 位元組標頭，整段或固定／可變區塊）為葉節點，`localId` 為 `mdat` 的序號；不符時再以 c2pa-rs 的解讀（`localId` 為 `track_ID`，葉節點為該軌每個 chunk 的樣本，依 `stsz`／`stz2`、`stsc`、`stco`／`co64` 取出，即以媒體時間劃分）重算，靠回退相符時另加說明；回退時 moov 的每條軌道都必須有自己的 Merkle 樹，且軌道的 chunk 數等於 `count`。`count` 大於 `hashes` 數量卻沒有輔助盒時為 `assertion.bmffHash.malformed`。
- PDF：以空白密碼可開啟的加密 PDF 也讀取（與 c2pa-rs 相同），store 為解密後的串流，排除範圍是加密後的串流內容；簽署時加密 PDF 改用外部清單。JUMBF URI 寫成 `self#jumbf=c2pa/...`（沒有開頭斜線）時視為絕對路徑，與 c2pa-rs 相同。
- `c2pa.hash.segment`（只附加文字）：作用中的檢查點必須是最後一行且區段延伸到它之前（之後還有內容為 `assertion.segmentHash.partialCoverage`）；沿 `predecessorSentinel` 往前逐一核對每個區段的雜湊、區段彼此相接且第一段從檔首開始、上一行的位置與雜湊，失敗為 `mismatch`、`partialCoverage` 或 `predecessorMismatch`；上一個檢查點的 store 在外部時不下載，結果為 `assertion.segmentHash.notChecked` 加資訊 `manifest.inaccessible`（它之前的內容未驗證，簽章不算涵蓋全檔）。只接受內嵌（data URI）形式，帶 `sentinelLength` 為 `malformed`。
- WARC 的集合雜湊：記錄與項目必須一一對應，記錄 ID 重複、缺少記錄、多出的記錄或雜湊不符都是 `assertion.collectionHash.mismatch`；讀取也接受 c2pa-rs 的 `c2paprovenance` 記錄型別。
- `c2pa.hash.collection.data`：只檢查 ZIP 與 WARC 內的集合（中央目錄雜湊接受 c2pa-rs 的範圍、完整範圍與 CRC 歸零三種算法），其他檔案的集合列為未檢查。ZIP 內有兩個同名項目（或宣告列出重複的 URI）時判定為 `assertion.collectionHash.malformed`，簽署時改用外部清單。SVG 以每個位元組一個字元處理，不論宣告的編碼都逐位元組保留內容。

### 更新 manifest、壓縮與多部分資產（C2PA 11.2.3、11.2.4、18.9）

- 更新 manifest（`c2um`）：不得有硬綁定、多部分資產與縮圖宣告，動作只限 `c2pa.edited.metadata`、`c2pa.opened`、`c2pa.published`、`c2pa.redacted`，必須恰有一個 `parentOf` 成分（v3 用 `activeManifest` 加 `claimSignature`，v1／v2 用 `c2pa_manifest`），違反時為 `manifest.update.wrongParents`／`manifest.update.invalid`。綁定沿 `parentOf` 鏈找到第一個標準 manifest 驗證（每段都比對雜湊，迴圈或缺漏為 `claim.hardBindings.missing`）；資料雜湊依 15.12.1.1 調整：store 的排除範圍改用目前 store 的長度，之後的排除範圍平移長度差。
- BMFF 的更新：原 store 盒的 `box_purpose` 由 `manifest` 改為 `original`（同長度），更新 manifest 放在檔尾 `purpose` 為 `update` 的 uuid 盒（只含更新 manifest，可接零補齊）；之後再簽標準 manifest 時兩者合回單一 `manifest` store；最後一個 box 的長度欄位為 0（延伸到檔尾）時無法附加，簽署時拒絕並請改簽標準 manifest。其他容器把更新 manifest 加進原 store，store 必須留在原位置。ZIP 集合雜湊與 TIFF／PDF 的資料雜湊無法沿用原綁定，簽署時拒絕並說明。更新 manifest 不帶 CAWG 身分聲明（身分聲明必須參照自己 manifest 的硬綁定）。
- 壓縮 manifest（`c2cm`）：`brob` 內容為整個 manifest 超級盒的 Brotli 位元組，同一個 store 的解壓總量上限 64 MiB，解壓內容不再解壓（壓縮 manifest 內又是壓縮 manifest 時判定無效），內層標籤必須相同且為 `c2ma`／`c2um`，失敗為 `manifest.compressed.invalid`；hashed URI 以儲存的壓縮盒計算（11.1.3.2）。解碼用 `core/.../util/brotli`（google/brotli 官方 Kotlin 解碼器改為共用程式，MIT，所有平台相同；測試以 `org.brotli:dec` 比對），編碼用錢包自寫的 `BrotliEncoder`（LZ77 雜湊鏈、單一區塊型別）。資料雜湊不得搭配壓縮，所以只壓縮 box hash、BMFF hash 與更新 manifest；App 勾選壓縮時 JPEG、PNG、GIF 改用 box hash，無法壓縮時提示。整個 store 只有一個且壞掉的壓縮 manifest 時視為沒有 store。
- 多部分資產雜湊（`c2pa.hash.multi-asset`，不是硬綁定）：只在標準綁定失敗時檢查，每部分以 `byteOffset`＋`length` 或 `bmffBox` 指定位置，以 hashed URI 指向 `<硬綁定標籤>.part[__N]`；部分必須連續、涵蓋整個檔案（`bmffBox` 部分以整個 box 計算涵蓋，雜湊只算 payload）、位移為相對位置，可選部分缺少時另列 `missingPart`。簽署時主影像後還有其他影像或影片的 JPEG（CIPA MPF 的 `MPEntry`、Ultra HDR 增益圖、Motion Photo）自動加上，第 0 部分用原硬綁定標籤加 `.part`，其餘為 `c2pa.hash.data.part__N`；XMP 有 `GCamera:MotionPhoto`、`GCamera:MicroVideo` 或 `Camera:MotionPhoto` 時最後一張 MPF 影像之後的影片為可選部分。APP11 插在 APP2 之前，MPF 位移不變。

### 簽署金鑰

所有 `DocumentSigner` 都可簽：自然人憑證卡、PIV、PKCS#11、PKCS#12、系統金鑰、錢包金鑰、CSC。RSA 金鑰要支援 PSS：

| 來源 | PSS 做法 |
|---|---|
| PKCS#12、系統金鑰、PKCS#11 | JCA 的 `RSASSA-PSS`（參數 SHA-256、MGF1-SHA-256、鹽 32 位元組），或 Android 的 `SHA256withRSA/PSS` |
| 自然人憑證卡（GPKI） | 卡片只做 RSA 原始運算，錢包自己做 EMSA-PSS 編碼（`RsaPss`）後送卡 |
| PIV | 同上，以 PIV 的一般驗證指令做原始 RSA |
| CSC | `signAlgo` 1.2.840.113549.1.1.10 加 `signAlgoParams`（DER 的 RSASSA-PSS 參數） |

每個簽章都以憑證公鑰檢查，卡片或服務用錯金鑰會在寫入前發現。

P-384、P-521 與 ML-DSA 金鑰（目前只有 PKCS#12 與系統金鑰會有）只能簽 C2PA：`DocumentSigner.signCose` 直接產生 COSE 簽章（ECDSA 為原始 r||s），其他格式（PDF、CMS、XML 等）以 `core_key_c2pa_only` 拒絕，金鑰清單也標示「只能簽 C2PA」。簽章依序試金鑰本身的 provider、系統預設與 BouncyCastle，簽完以 BouncyCastle 驗章。

### CAWG 身分聲明

- `sig_type` 為 `cawg.x509.cose`，`signer_payload` 列出 `c2pa.hash.data`、動作、成分與訓練宣告的 hashed URI，角色預設 `cawg.creator`。
- 身分金鑰可以與 claim 簽署金鑰相同（例如自然人憑證卡同時簽兩者），也可分開（錢包金鑰簽 claim、卡片簽身分）。
- `signer_payload` 依 CAWG 1.3 第 8.2 節以 RFC 8949 核心決定性編碼簽署（預設）。c2pa-rs 0.9x 驗證時改以自己的欄位順序（`referenced_assertions`、`sig_type`、`role`）重新編碼，所以決定性編碼的身分聲明在 c2pa-rs（含 contentcredentials.org 的檢查頁）會顯示 `cawg.x509.signature.mismatch`。簽署選項的「互通」區可改用 c2pa-rs 順序；這不是標準編碼，只為相容而提供。錢包驗證時兩種編碼都接受。
- 身分憑證須符合 CAWG 的 X.509 信任模型：EKU `id-kp-documentSigning`（1.3.6.1.5.5.7.3.36），或 2027-03-31 前的過渡規則（`id-kp-emailProtection` 加 S/MIME 個人或組織驗證政策 2.23.140.1.5.{2,3,4}.{2,3}）。自然人憑證沒有這些用途，簽出的身分只會是「格式正確」，畫面在簽署前提示。

### 錢包發行的身分彙整（`CawgAggregation`）

錢包可以自己當 CAWG 1.3 第 9.1 節的身分彙整服務（identity claims aggregator），在 manifest 加一個 `sig_type` 為 `cawg.identity_claims_aggregation` 的身分聲明：

- 憑證：W3C VC 2.0，`@context` 為 `https://www.w3.org/ns/credentials/v2` 與 `https://cawg.io/identity/1.1/ica/context/`，`type` 為 `VerifiableCredential`、`IdentityClaimsAggregationCredential`，`issuer` 為錢包的 did:jwk，`validFrom` 為簽署時間（整秒）。`credentialSubject.verifiedIdentities` 列出錢包驗證過的身分，`c2paAsset` 為 `signer_payload` 的 JSON 形式（位元組字串為標準 base64，欄位名稱照規格）。
- 保護方式：VC-JOSE-COSE 3.3.1，帶標籤 18 的 COSE_Sign1，受保護標頭 `{1: alg, 3: "application/vc", 4: kid}`（kid 為 `<did>#0`），憑證 JSON 直接放在 payload。
- 發行者 DID：金鑰公開 JWK 加上 `alg` 的 JCS 形式做成 did:jwk。加 `alg` 也讓 Ed25519 的 JSON 剛好 93 位元組，base64url 不需補 `=`；c2pa-rs 以要求補位的解碼器讀 did:jwk，長度不對會無法解析（c2pa-rs 樣本的 DID 同樣帶 `alg`）。
- 金鑰：預設是裝置安全硬體中的 P-256（ES256，持有者身分 `identity-aggregator`）。c2pa-rs 目前只驗 EdDSA 且只支援 OKP 金鑰，簽署選項可改用軟體安全區的 Ed25519（以 App PIN 保護，身分 `identity-aggregator-eddsa`）；兩者都是規格允許的演算法。
- 可列入的身分：錢包持有、發行者為 T1 或 T2、不是錢包自己發的、共用狀態政策（`StatusPolicy`，依憑證風險）不拒絕的憑證（撤銷一律排除，暫停或未查詢依風險排除）。類型可選 `cawg.document_verification`（身分文件，需有姓名；姓名只取持有人本身的欄位：SD-JWT VC 的頂層、mdoc 的元素、W3C 的 `credentialSubject` 直屬欄位，不取 `vc.name` 等憑證本身的名稱或其他物件內的名稱；取整個姓名欄位，否則以姓與名組成，中日韓文字不加空格）或 `cawg.affiliation`（所屬組織）。`provider.id` 是發行者識別（URL 或 DID），`provider.name` 是信任錨點名稱，`verifiedAt` 是錢包收到並驗證該憑證的時間。
- 與 X.509 身分並存時，X.509 為 `cawg.identity`、身分彙整為 `cawg.identity__1`，兩者引用相同的宣告。身分彙整的大小在簽章前就能算出（簽章固定 64 位元組），先保留空間，簽完再以 `pad1`／`pad2` 補齊。
- 簽署前檢查第 9.1.2.4 節的欄位規則，不符合就不簽。
- 自己的 DID 不在任何信任清單，驗證端（包括錢包自己）會顯示 `cawg.ica.untrusted_issuer` 與「格式正確」，信任這個 DID 後才是可信。

### 1.1 C2PA 2.5 的驗證規則與新宣告（`C2paValidation`）

2026-12-03 依 C2PA 2.5（2.3、2.4 的新增一併）補上，不需金鑰、不連網；外部資料只在使用者要求時下載（1.3 節）。

- 宣告清單（14.10.4.1）：claim 的 hashed URI 必須指向同一份 manifest（`assertion.outsideManifest`）；後續 claim 的 `redacted_assertions` 遮蔽的宣告不比對雜湊（`assertion.redacted` 資訊；只採信作用中 manifest 與其成分鏈上、claim 簽章有效的 claim，且只能遮蔽它自己成分鏈上較早的 manifest，成分以 hashed URI 比對 manifest 雜湊，較早或未簽章的 claim 無法遮蔽較後面的宣告），但遮蔽動作宣告（`assertion.action.redacted`）或硬綁定（`assertion.hardBinding.redacted`）為失敗；claim 遮蔽自己的宣告為 `assertion.selfRedacted`；store 有 claim 沒列的宣告為 `assertion.undeclared`；`c2pa.` 宣告的 CBOR／JSON 不合格為 `assertion.cbor.invalid`／`assertion.json.invalid`；雜湊演算法只接受 sha256、sha384、sha512（`algorithm.unsupported`）；宣告中繼資料 `processStart` 晚於 `processEnd` 為 `assertion.metadata.malformed`。
- 標準 manifest（14.10.1.2）：沒有硬綁定為 `claim.hardBindings.missing`，非作用中 manifest 有多個硬綁定為 `assertion.multipleHardBindings`，多個 `parentOf` 成分為 `manifest.multipleParents`；claim v2 必須有動作宣告（`claim.actions.missing`），`c2pa.created`／`c2pa.opened` 在第一個 created 與 gathered 動作宣告中合計恰好一次。
- 動作（14.10.4.2.4）：`actions` 欄位、`when` 不得與 `whenStart`／`whenEnd` 並存且 `whenStart` 不晚於 `whenEnd`（時間可為 RFC 3339 字串、tag 0 或 `{value, timeStampType}`）、`c2pa.created`／`c2pa.opened` 只能是第一個動作宣告的第一個動作、`c2pa.opened`／`placed`／`removed`／`deleted`／`transcoded`／`repackaged` 的成分參照（關係、所在 manifest、雜湊，或遮蔽的成分；v2 claim 中 opened／placed 的成分與動作宣告不在同一清單時為資訊 `ingredientLocationMismatch`）、`c2pa.redacted` 的 `redacted` 指到被遮蔽的宣告、`relatedAssertions` 非空且只指向本 manifest 的非成分、非動作宣告、`c2pa.watermarked(.bound)` 必須有 `c2pa.soft-binding`。v1 claim 也套用（規格的寫法），c2pa-rs 的 v1 樣本通過。
- 參照（14.10.4.3）：`c2pa.` 宣告內帶雜湊的 `self#jumbf=` hashed URI（`icon`、`relatedAssertions`、成分縮圖等）逐一比對，找不到為 `hashedURI.missing`、不符或缺雜湊為 `hashedURI.mismatch`；演算法取最近一層的 `alg`，否則 claim 的。成分的 `activeManifest`、`c2pa_manifest`、`claimSignature` 與 `validationResults` 不在此檢查。
- 新宣告只檢查結構：`c2pa.cloud-data`（label、size、location；不得放硬綁定、動作與成分）、`c2pa.external-reference`（location 的 url，alg 與 hash 同時有或同時沒有，不得指向動作、成分、硬綁定等）、`c2pa.linked-resource-integrity`（必須在 created_assertions，`externalResources` 或 `relativeResources` 加 `alg`，相對 URI 解碼後不得有 `..` 段；每個資源回報資訊 `skipped` 並帶 `resourceUrl`）、`c2pa.time-stamp`（非空 CBOR map）、`c2pa.alternative-content-representation` 的 Exif 原始保存影像（索引或內嵌二擇一、多部分資產索引範圍、內嵌雜湊）。
- 顯示：動作的 `whenStart`／`whenEnd`、`softwareAgentIndex`、`reason`、`relatedAssertions` 與已淘汰的動作（`c2pa.removed` 等）；`allActionsIncluded`；`claim_generator_info.specVersion`；`c2pa.ai-disclosure`（模型類型、名稱、識別碼、人工監督程度、科學領域，也列入 AI 來源宣告並視為 AI 宣告）、`c2pa.environmental-sustainability`、`c2pa.repository-receipt`、外部參照、連結資源與雲端資料。
- claim 簽章演算法（12.3.1）：另接受 ESP256／384／512（RFC 9864，必須是 P-256／384／521）與 ML-DSA-44／65／87（RFC 9964，參數組必須相同）；PSS 的 RSA 金鑰至少 2048 位元；不在清單為 `algorithm.unsupported`，金鑰與演算法不符時簽章不驗證。ES256／384／512 與曲線的配對規格允許不檢查，維持接受。
- 時戳（14.8）：`timeStamp.mismatch`、`timeStamp.untrusted`、同一標頭多個時戳（`timeStamp.malformed`）改為資訊碼，不使 manifest 無效。
- 判定：`C2paStatus.failsIntegrity`（非成功、非資訊、非 `notChecked`、非簽署憑證信任）的任何代碼都使簽章完整性失敗，畫面顯示「無效」。
- 簽署：`c2pa.actions.v2` 寫入 `allActionsIncluded: true`（2.5 必填），`claim_generator_info` 寫入 `specVersion: "2.5.0"`。

### 1.2 直播媒體（`C2paLive`，C2PA 2.5 第 15 章）

2026-12-03 補上 BMFF／CMAF 直播串流的讀取、驗證與簽署；Enhanced RTMP 是傳輸協定，不是檔案，不支援。參考 c2pa-rs PR #2631 的寫法，規格與 c2pa-rs 不同時依「標準優先、支援非標準回退」。

- 串流結構：初始化區段（`ftyp`、`moov`，不得有 `mdat`，否則 `livevideo.init.invalid`）的 C2PA `uuid` 盒以 `c2pa.hash.bmff.v3` 涵蓋 `moov`；之後的媒體區段（`styp`、`moof`、`mdat`）。`C2paLive.split` 把一個檔案切成初始化區段與各媒體區段（有 `styp` 時以 `styp` 為界，並把緊鄰在它前面的 `emsg`、`prft`、C2PA 盒留在同一段：c2pa-rs 把 `emsg` 放在 `styp` 前；沒有 `styp` 時以 `mdat` 結尾為界）；`assemble` 把分開的檔案依 `mfhd` 序號排好（只能有一個初始化區段）。只有媒體區段帶 manifest 或可驗證區段資訊才走直播路徑，一般分段 MP4 不受影響。
- 逐段 manifest（15.4）：每段一個 manifest，硬綁定是不含 Merkle 樹的 `c2pa.hash.bmff.v3`，加 `c2pa.livevideo.segment`（`sequenceNumber`、`streamId`、`continuityMethod: "c2pa.manifestId"`、`previousManifestId`）。序號必須遞增、`streamId` 一致，`previousManifestId` 必須是前一段的 manifest（前一段本身失敗時仍以它的 manifest 為準）；第一個驗證的區段可以指向不在檔案中的 manifest（中途加入的串流，只加資訊）。區段的 manifest 必須以不含 Merkle 樹的 `c2pa.hash.bmff.v3` 綁定；沒有直播區段宣告也沒有 VSI 的區段為 `livevideo.assertion.invalid`（15.4.1 要求每段都有，否則無從確認它屬於這個串流與順序）。
- 可驗證區段資訊（VSI，15.5）：`emsg` v0（`urn:c2pa:verifiable-segment-info`、value `fseg`、presentation_time_delta 0）內的 COSE_Sign1_Tagged，受保護標頭 `alg` 與 `iat`、未受保護標頭 `kid`，payload 為 `{sequenceNumber, bmffHash, manifestId, ?manifestUri}`。以 `c2pa.session-keys`（16.7.3）中的 session key 驗章：key 必須來自有效、簽署憑證仍有效的 manifest，`signerBinding` 是 session key 對簽署者終端憑證（detached payload，簽 `bstr(cert)`）的 COSE_Sign1，`minSequenceNumber`、`createdAt` 加 `validityPeriod` 都要符合；時間取 `iat`，沒有時取 `prft`，再沒有取驗證時間。`bmffHash` 以排除 VSI `emsg` 的方式計算。
- 兩者並用（BOTH）時，各段 manifest 的 BMFF 雜湊排除 VSI `emsg`，VSI 的 `manifestId` 必須是該段自己的 manifest。
- 規格與 c2pa-rs 的差異：規格內文的 `emsg` 排除資料位移寫 0，但 0 是盒子大小，永遠不會等於 scheme 字串；c2pa-rs 用 12（`scheme_id_uri` 的位置）。寫入用 12，讀取時 0 視為 12 並加資訊。c2pa-rs 把 `iat` 寫成文字標籤 `"iat"`，另接受 RFC 9597 的 CWT 標頭（15 → {6: iat}）。VSI 的序號錯誤依規格用 `livevideo.segment.invalid`（c2pa-rs 用 `assertion.invalid`）。
- 結果：`DocumentReport.c2pa.live`（`C2paLiveInfo`）列出串流 ID、使用的方式、session key 數量與每個部分（初始化區段與各段）的狀態代碼（`livevideo.assertion.invalid`、`continuityMethod.invalid`、`init.invalid`、`manifest.invalid`、`segment.invalid`、`sessionkey.invalid`）；主要的簽章資訊取自初始化區段，任何一段失敗時簽章判定為完整性失敗；各部分的簽署憑證中信任最低或已失效者決定整份的信任與憑證有效性（並列出該簽署者），各部分以不同憑證簽署時加註。
- 簽署（`C2paLive.sign`）：初始化區段簽一般 manifest（CAWG 身分與時戳只放在這裡），VSI 時另加 `c2pa.session-keys`；session key 是每次新產生的 P-256（ES256）臨時金鑰，`kid` 為 COSE 金鑰 SHA-256 的前 16 位元組，預設有效 24 小時。VSI 先以最終大小的佔位 `emsg` 插在第一個 `moof` 前，算好雜湊後原地寫回，大小不變。每段的 manifest 不加身分與時戳。用了 `tfhd` base_data_offset 或有 `mfra` 的串流拒絕簽署（插入盒子後絕對位移會失效）；再次簽署會先移除舊的 VSI `emsg`。App 的簽署選項對 MP4、M4V、M4A、M4S、MOV、CMFV、CMFA 提供「直播串流」（關、逐段 manifest、VSI、兩者），結果另存為一個串接的檔案；一次匯入多個區段檔時自動合成一個串流檔。

### 1.3 外部資料的下載與比對（`C2paExternal`、`C2paSecureFetch`，C2PA 2.5 14.10.5）

規格 16.6.7 建議驗證時不要下載雲端資料，14.10.5.1 也說下載是可選的，所以一般檢查不連網，只列出可下載的參照數；使用者在檔案的「外部資料」區塊按「下載並比對」後，這個檔案之後每次檢查都會下載（`StoredFile.fetchExternal`），可隨時停止。

- 下載對象：已驗證通過（沒有完整性失敗）的 manifest 中，`c2pa.cloud-data` 的 location、有雜湊的 `c2pa.external-reference`、`c2pa.linked-resource-integrity` 的 `externalResources`，以及其他 `c2pa.`／`cawg.` 宣告裡帶雜湊的外部 URL（hashed_ext_uri，例如成分的 `data`）。每個檔案最多 32 次下載，超過的連結資源列為 `skipped`。
- 比對（14.10.5.2）：依序比大小（`size`，雲端資料沒有時用宣告的 `size`）、媒體類型（`Content-Type` 去掉參數後與 `dc:format` 比，雲端資料預設 `application/jumbf`）、演算法（hashed_ext_uri 必須有 `alg`，14.4.3）與雜湊。JUMBF 資料（宣告為 `application/jumbf`、`application/c2pa`，或沒宣告而內容正好是一個 JUMBF 盒）依 9.4.2.3 只雜湊盒子內容（不含標頭），其他資料雜湊整個內容；標準方式不符時另試另一種，符合時仍算 match 但說明寫明是非標準算法。雲端資料下載後盒子標籤必須等於宣告的 `label`（不符為 `assertion.cloud-data.labelMismatch`，claim 無效），並依 14.10.5.1 當成內嵌宣告再檢查（CBOR／JSON、中繼資料時間、hashed URI、時戳與替代內容規則），失敗也使 claim 無效。
- 狀態代碼：雲端資料、外部參照與其他 hashed_ext_uri 成功為 `assertion.hashedURI.match`，大小、類型或雜湊不符為 `assertion.hashedURI.mismatch`（外部參照的雜湊不符為 `assertion.external-reference.hashMismatch`，標籤不符為 `labelMismatch`），下載不到為資訊 `assertion.inaccessible`；連結資源為 `match`，或資訊 `inaccessible`、`sizeMismatch`、`formatMismatch`、`hashMismatch`，取代原本的 `skipped`。每個結果都帶 `resourceUrl`。除了上述使 claim 無效的兩種，下載結果不改變 manifest 的判定（14.10.5.1）。
- 下載的安全措施（14.10.5.3，自己的 HTTP/1.1 客戶端以便逐項控制）：只接受 https、拒絕 userinfo；不送 Cookie、Authorization 與客戶端憑證；解析出的每個位址先過位址政策（拒絕迴路、鏈路本地、私有、ULA、CGNAT、文件與測試用、多點傳送、保留位址，以及 IPv4 對應、NAT64、6to4 位址內嵌的這類 IPv4），直接連到通過的位址並確認連上的就是它才送出請求；TLS 帶 SNI 並核對憑證的主機名稱；最多 5 次轉址、不轉到 http，轉址目標同樣檢查；去除 chunked 與 gzip、deflate、br 內容編碼（最多兩層）；以 `size` 為解碼後上限（沒有時 64 MB；宣告超過 64 MB 的不下載，列為無法取得，避免由檔案決定記憶體用量），另有編碼前上限，Content-Length 不預先配置記憶體，整個操作一個 30 秒期限。直播串流各部分 manifest 的外部資料與 `manifestUri` 共用同一份 32 次的下載額度。不經代理，主機名稱交給系統解析。
- 直播 `manifestUri`（15.5.5）：VSI 的 `kid` 找不到 session key 且帶 `manifestUri` 時，同一個 URI 只下載一次，以同樣的程序比對（成功 `assertion.hashedURI.match`、下載不到資訊 `manifest.inaccessible`、不符 `assertion.hashedURI.mismatch`），讀成 manifest store 後以初始化區段為資產做一般驗證，有效時載入它的 session key，並成為之後區段 `manifestId` 對照的 manifest。沒要求下載時，報告列出需要的 URI（`C2paLiveInfo.manifestUris`），App 提示可下載。

## 2. CAWG 驗證（`CawgIdentities`）

依 CAWG 1.3 第 8 章，狀態代碼照規格原文，`url` 為身分聲明的標籤。

- 共同：CBOR 結構（`cawg.identity.cbor.invalid`）、補齊必須全為 0（`pad.invalid`）、參照的宣告存在且雜湊相符、不重複、必須包含 claim 的硬綁定（`hard_binding_missing`、`hard_binding_incorrect`）。
- `cawg.x509.cose`：演算法、`x5chain`、簽章（嘗試內嵌 payload、儲存的編碼、決定性編碼與 c2pa-rs 順序）、身分自己的 `sigTst2` 或 claim 的時戳、憑證鏈以 `TrustRole.DOCUMENT` 判定、OCSP、有效期間、CAWG 信任模型。
- `cawg.identity_claims_aggregation`：COSE 內容類型 `application/vc`、W3C VC 結構、發行者 DID 的 `assertionMethod` 金鑰（DID 文件內嵌的驗證方法也接受）、發行者以 `DidTrust` 判定（`TrustRole.ISSUER`）、時戳、`validFrom`／`validUntil`、`credentialStatus` 撤銷、`c2paAsset` 與 `signer_payload` 相符、`verifiedIdentities` 的欄位。
- `c2paAsset` 比對：同樣的 hashed URI（url 與雜湊、順序）、`sig_type`、`role`。Adobe 的彙整服務會多帶 `alg`；c2pa-rs 的測試樣本把雜湊寫成 base64 文字的位元組陣列，這兩種都接受。
- 只有信任失敗（`cawg.x509.credential.untrusted`、`cawg.ica.untrusted_issuer`）或憑證不符 CAWG 信任模型時，結果是 `cawg.identity.well-formed`（畫面為「警告」）；全部通過才是 `cawg.identity.trusted`。
- c2pa-rs 的 `success.jpg` 樣本中 `cawg.crypto_wallet` 項目沒有 `address`，CAWG 規定必須有，錢包會判 `cawg.ica.verified_identities.invalid`（c2pa-rs 不檢查這一項）。

## 3. AI 來源宣告與 SynthID（`AiProvenanceReader`）

- 讀取 C2PA 動作的 `digitalSourceType`、`c2pa.soft-binding` 宣告與標籤，以及 XMP 的 `Iptc4xmpExt:DigitalSourceType`、`photoshop:Credit`、`xmp:CreatorTool`。每筆宣告記錄來源（C2PA 或 XMP）、所屬 manifest、claim 簽章是否驗證通過（XMP 不簽章）。
- `trainedAlgorithmicMedia`、`compositeWithTrainedAlgorithmicMedia` 為 AI 生成；`algorithmicMedia` 等為演算法合成。
- 軟綁定演算法以內建的 C2PA 清單辨識（`SoftBindingAlgorithms`，由 `tools/c2pa/update_softbinding.py` 產生，CC-BY-4.0）。清單目前沒有 SynthID。
- SynthID：Google 沒有公開的偵測 API 或離線偵測器，官方查驗頁 https://synthid.com/ 需要登入並有每日次數限制。錢包只讀宣告：檔案提到 SynthID（軟綁定演算法、宣告標籤、XMP），或宣告由 Google 的生成工具（Gemini、Imagen、Veo、Made with Google AI 等）以 AI 生成時，提示「可能含 SynthID 浮水印」，並提供按鈕開啟官方查驗頁讓使用者自行上傳。畫面一律標示「只讀宣告，未偵測浮水印」。

## 4. 測試

`test-servers` 的 `C2paValidationTest`：以手工組成的 store 驗 C2PA 2.5 規則（缺動作、開始動作位置、時間範圍、opened 的成分與清單位置、浮水印動作缺軟綁定、relatedAssertions、未宣告、CBOR 不合格、中繼資料時間、時戳宣告、外部參照、連結資源的 skipped／notCreated／`..`／缺 alg），AI 揭露與永續資料的讀取，ML-DSA-44 claim 簽章驗證通過，ESP256 搭 P-384 金鑰不通過，後續簽章有效的 claim 可遮蔽成分的宣告、簽章無效或較早的 claim 不能遮蔽。

`test-servers` 的 `C2paExternalTest`：找出各種外部參照；雲端資料、外部參照、連結資源與成分資料的比對（相符、下載不到、類型不符、大小不符與超過 `size` 不讀完、雜湊不符、外部參照的 `hashMismatch`、雲端資料預設類型、標籤不符使 claim 無效、超過下載次數列為 skipped、非標準雜湊方式）；只從通過的 manifest 下載並取代 `skipped`；位址政策；本機 HTTPS 伺服器上的下載（Content-Length、chunked、gzip、轉址、轉址迴圈、轉到 http、http 與 userinfo、超過上限與 gzip 炸彈、未經允許的迴路位址、憑證不符主機名稱）。`C2paLiveTest` 另驗 `manifestUri`：沒要求時列出 URI 且區段失敗，要求時下載一次後全部通過，內容不符與下載不到的代碼。

`test-servers` 的 `C2paContainers25Test`：C2PA 2.5 新增容器的簽驗往返、竄改、移除 store 與再次簽署（HTML、TTML、Python、Markdown front matter（CRLF）、JavaScript、CSS、WebVTT、純文字、MIDI format 0 與 1、兩條交錯位元流的 Ogg 與每頁 CRC、Parquet（保留其他 metadata、加密 footer 改外部清單）、ONNX、SafeTensors（對齊、保留 `__metadata__`、長度欄位不符）、BlockFact、WARC（未壓縮、逐筆 gzip、整檔 gzip、新增記錄、重複 ID 改外部清單））；只附加文字以規格測試向量（`alpha\nbravo\n` 的區段雜湊）、第二個檢查點的 `predecessorSentinel`、CRLF、JSON Lines、檔尾追加、改動第一段與檢查點行；非結構化文字的雜湊是 NFC 形式且包裝長度符合 3 + (13 + M) × 4 + 6；HTML 的 `<link>` 外部 store 加註；檢查畫面讀出 HTML、log、WARC 的 claim 簽章與綁定。

`test-servers` 的 `C2paLiveTest`：以合成的 CMAF 串流（初始化區段加三段）驗逐段 manifest、VSI 與兩者的簽驗往返；整個檔案、單一區段與分開檔案合成；竄改一段（只有該段失敗）、移除一段（下一段 `segment.invalid`）、調換順序（`assertion.invalid`）、VSI 的重播與無初始化區段、再次簽署取代 `emsg`；初始化區段含 `mdat`；以 c2pa-rs 的寫法（Ed25519 session key、`emsg` 在 `styp` 前、排除位移 12 與規格的 0）組成的串流通過，`signerBinding` 簽的是別張憑證時不採用該 key。

`test-servers` 的 `C2paSigningTest`：JPEG、PNG、WebP 與外部清單的簽驗往返；GIF、單頁與多頁 TIFF、WAV、AVI、MP3、FLAC、SVG、JPEG XL（裸碼流、容器、方塊雜湊與資料雜湊）、MP4、AVIF、PDF、ZIP、DOCX、ODT 與 JPEG／PNG／GIF 方塊雜湊的簽驗往返、再次簽署、竄改內容與移除 store；BMFF 移動 `mdat` 後 `stco` 仍指向同一份樣本；無法嵌入的 PDF 改為外部清單；c2pa-rs 為 `boxhash.jpg` 算出的方塊雜湊（`boxhash.json`，方塊名稱與雜湊都相同）與分段 MP4 Merkle 樹樣本（`dashinit.mp4`）；設定 `DIW_C2PA_FIXTURES` 指向 c2pa-rs 的 `sdk/tests/fixtures` 時另驗較大的樣本（`video1.mp4`、`legacy.mp4` 的 BMFF v2 雜湊，Adobe Express 簽出的 `express-signed.pdf`、更新 manifest 的 `update_manifest.jpg`，均通過）；MPF 與 Motion Photo 的多部分資產雜湊（移除可選影片仍通過、改動部分失敗）、JPEG／PNG／MP4 的更新 manifest（BMFF 的 `original`／`update` 與合回）與更新後竄改內容、壓縮 manifest 往返與壞掉的 `brob`、Brotli 編碼往返、依規格的 `mdat` Merkle 樹與 c2pa-rs 媒體時間回退；RSA 改用 PS256、c2pa-rs 順序與分開的身分金鑰、沒有 CAWG 用途的憑證、未知根憑證、再次簽署保留舊 manifest、改動像素、AI 宣告、XMP 的 Google AI 宣告、軟綁定清單，以及 c2pa-rs 與 Adobe 的身分彙整樣本；錢包發行的身分彙整：ES256 與 EdDSA 的簽驗往返（信任與未信任 DID）、與 X.509 身分並存、`@context`、`type`、受保護標頭與欄位和 c2pa-rs 的 `success.jpg` 相同、did:jwk 不需補位、簽署前的欄位檢查與竄改偵測。EdDSA 簽出的檔案另以獨立的 Python 程式（`cryptography` 的 Ed25519、以要求補位的 base64url 解碼 DID）驗章並核對 `c2paAsset`，通過；c2pa-rs 本身未能在這個環境執行。簽出的檔案以 c2pa-python 0.39（c2pa-rs 0.92）交叉檢查：claim 簽章、資料雜湊與 hashed URI 都通過，c2pa-rs 順序的身分聲明通過，決定性編碼的身分聲明如第 1 節所述不通過。

## 5. 未做

SynthID 的像素偵測；直播媒體的 Enhanced RTMP 傳輸；只附加文字以外部 URI 指向的檢查點（只讀內嵌形式，外部的不下載，之前的內容列為未檢查）；HTML `<link>` 等外部 manifest store 與連結資源的 `relativeResources`（沒有可靠的基準位置，維持 skipped）的下載；字型（C2PA 附錄 A 的 OpenType 方式尚無參考實作）；簽署 BMFF 的 Merkle 樹（只驗證）；更新 manifest 用於 ZIP 集合雜湊與 TIFF／PDF 資料雜湊。直播串流、C2PA 2.5 新增的容器、2.2 的新容器、更新 manifest、壓縮 manifest 與多部分資產雜湊與錢包發行的身分彙整簽出的檔案除 c2pa-rs 樣本外尚未以 c2pa-rs 交叉檢查（本次環境無法安裝 c2pa-python），列為實機項目。
