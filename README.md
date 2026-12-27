# DIW MY WALLET

跨平台的整合數位皮夾：在同一個 App 內持有與出示數位憑證、查驗他人的證件、保存並檢查簽章文件、以自然人憑證或遠端簽章服務簽署，並把文件轉成可出示的衍生憑證。

以標準協議為核心（OpenID4VCI / OpenID4VP 1.0、SD-JWT VC、ISO mdoc），並相容台灣數位憑證皮夾（TWDIW）、Bonds、Microsoft Entra Verified ID 與 EUDI 參考實作。底層使用 [Multipaz](https://github.com/openwallet-foundation/multipaz)，介面以 Compose Multiplatform 撰寫（繁體中文、簡體中文、英文、日文與韓文，可自行加入其他語言，見 [docs/guides/translation.md](docs/guides/translation.md)；淺色、深色與多種主題顏色，Android 12 以上可跟隨 Material You 桌布配色，電腦版可跟隨系統強調色），目前提供 Android 與 Windows、Linux 桌面版，macOS 可用 jar 執行。

> 狀態：開發中，版本線 0.5。標準核心、相容 Profile、文件與簽章、零知識證明、驗證者透明與主動查驗（P1 到 P5）都已在 main；iOS（P6）尚未開始，多數功能還沒有完整的實機驗收。各功能做到哪裡、還缺什麼，見 [專案現況](docs/STATUS.md)。正式與測試環境在同一個 App 內，測試環境的結果一律標示為不具效力。

## 畫面

| 證件 | 文件 | 文件內容 | 使用 |
|---|---|---|---|
| ![證件](docs/images/01-documents.png) | ![文件](docs/images/12-files.png) | ![文件內容](docs/images/14-file-detail.png) | ![使用](docs/images/02-use.png) |
| **出示同意** | **查驗** | **Bonds 身分證卡** | **信任錨點** |
| ![出示同意](docs/images/05-presentation-consent.png) | ![查驗](docs/images/09-verify.png) | ![身分證卡](docs/images/20-national-id.png) | ![信任錨點](docs/images/13-trust-anchors.png) |

畫面由 `app/src/desktopTest` 以測試資料離屏繪製（見[建置與測試](#建置與測試)），內容皆為虛構。

## 介面設計

介面依 EUDI Wallet 與 Bonds 的設計：所有證件在同一份清單，各發行端與 Profile 的功能併入共同的流程，不為個別發行端另開專區。

- **五個分頁**
  - **證件**：所有證件同一份清單，可分組、搜尋與篩選。
  - **文件**：保存、檢查、加時戳、簽署、產生衍生憑證，以及從來源網站取件。
  - **使用**：掃描出示、當面出示（感應出示、年齡證明）、數位憑證皮夾授權與加入證件。
  - **查驗**：App 作為查驗方。
  - **紀錄**：只記欄位名稱，不記內容。

  設定在右上齒輪，依用途分為安全與隱私、證件與出示、文件與簽章、信任、互通、開發者與測試、顯示、法律聲明與同意、關於九組，清單上直接顯示各組目前的設定。
- **信任一眼可辨**：發行端、查驗方與文件簽署者都標示信任等級。
  - **T1**：官方清單並經額外驗證。
  - **T2**：連到信任根，視為高可信。
  - **T3**：可驗證但沒有連到信任根，以及所有測試錨點。
  - **T4**：驗證失敗。

  測試環境另有紅色橫幅與浮水印。低信任的操作不會被禁止，列出風險並勾選承擔後即可繼續。
- **判定用顏色、符號與文字三者並用**：綠色為通過，橙色為需留意，紅色為不應接受；「部分」不會看起來像「通過」。
- **出示前說清楚**：同意畫面顯示查驗方身分、信任錨點、查驗方附上的註冊憑證（verifier_info）檢查結果、提供資料的對象、用途與知情同意書（TWDIW）、請求風險（依欄位敏感度與查驗方信任等級）與要交出的欄位。有多張證件符合時可「更改憑證」。證件被判定為不接受時不能出示。
- **QR Code 可從圖片讀取**：除了相機掃描，也可選擇截圖或照片讀取 QR Code；電腦版沒有相機時直接從圖片讀取。
- **不隱藏未完成的功能**：尚未提供的功能顯示為停用列並寫明原因，例如公文交換收發。
- **空狀態附直達動作**：結果以畫面或判定卡呈現，對話框只用於確認有後果的動作。

## 功能

### 數位憑證

- **領取**：OpenID4VCI 1.0 與 draft 11 至 13。支援：
  - pre-authorized code（含交易碼）與 authorization code（PKCE、PAR）；
  - DPoP、錢包證明、批次與延遲發證、回應加密；
  - 裝置金鑰演算法（ES256、ES384、ES512、EdDSA，以及後量子的 ML-DSA-44、ML-DSA-65、ML-DSA-87）：加入時在詳細資訊列出預設值並可改選，發行端允許批次發證時，同一張證件可以同時持有多種演算法；
  - 用戶端驗證依授權伺服器中繼資料選擇錢包證明（`attest_jwt_client_auth`）、`private_key_jwt` 或公開用戶端；正式錢包後端（Wallet Provider）可在「設定 > 互通」設定，須先向發證端註冊。
- **格式**：ISO mdoc、IETF SD-JWT VC、W3C VC（JWT、JSON-LD、Data Integrity、包在 SD-JWT 中的 W3C VC）。Data Integrity 含 bbs-2023：每次出示即時衍生、只揭露選定欄位，並支援匿名持有者綁定與假名。
- **Digital Credentials API**：瀏覽器與其他 App 可經系統選擇器要求出示，也可要求存入證件（OpenID4VCI）。
- **出示**：OpenID4VP 1.0（DCQL、transaction data 含 mdoc、DC API 的未簽章、簽章與多重簽章請求、加密的 request object）與舊版草案（Presentation Exchange、SIOPv2），以及 ISO/IEC 18013-5 近距離出示（NFC、QR Code 交握，BLE 或 NFC 傳輸）與 18013-7 Annex B、C。
- **查驗**：以自己的查驗方身分（錢包內的憑證為主，可另附 X.509 或 OpenPGP 卡證據，並自選揭露的欄位）發出線上 OpenID4VP 查驗（服務端轉送或區網直連）與近距離 QR + 藍牙查驗，請求附簽章的查驗方聲明；以 NFC、USB 讀卡機或電腦 PC/SC 讀卡機讀取 mdoc；離線挑戰查驗 Bonds 相容證件與文件衍生憑證；年齡證明、官方網站即時查驗與 zkPassport 護照查驗（見[零知識證明](#零知識證明)）。
- **狀態**：支援 IETF Token Status List、W3C Bitstring Status List、Status List 2021 與 Revocation List 2020，顯示規格原文的狀態。背景自動更新，依用途風險決定是否接受。
- **信任**：
  - X.509 信任錨點：政府憑證 GPKI、系統憑證庫、內建公開根憑證含中國大陸 CA 與國密 SM2（含 e簽寶公布的合作 CA，每月自動更新）、使用者匯入；中繼憑證（內建或匯入）只補足憑證鏈；
  - 文件簽章與時戳另可依 Adobe 核可信任清單（AATL）與歐盟信任清單（EUTL），清單在 App 內驗證後離線保存並每週更新；
  - mdoc 簽署清單：VICAL（發行端）與 RICAL（查驗方），須由使用者指定的清單發行者根憑證簽署，過期不再採用；
  - DID：did:key、did:jwk、did:web、did:ion；
  - OpenID Federation 1.0：查驗方與發證端都可經使用者加入的 Trust Anchor 解析信任鏈；
  - DIF Linked Domains、TWDIW 信任清單與 Arbitrum 鏈上錨定、使用者自行信任的 DID。
  - 自己匯入的根憑證、中繼憑證、mdoc 簽署清單與信任的 DID 集中在「設定 > 信任 > 自訂信任」，可隨時加入或移除。

### 文件與簽章

- **保存與檢查**：
  - 支援 PAdES、CAdES（.p7s / .p7m）、XAdES 與 XMLDSig、ASiC、電子公文線上簽核（.si）、OFD 與 SES 電子印章、RFC 3161 時戳、OpenCerts、國密 SM2、OpenPGP 簽章，以及圖片、影音、PDF、ZIP 與 Office 檔、網頁與文字、記錄檔、MIDI、Ogg、AI 模型與資料檔（Parquet、ONNX、SafeTensors）、BlockFact 與網頁封存（WARC）的 C2PA 內容憑證與 CAWG 身分聲明，以及 C2PA 2.5 直播串流（CMAF 區段的逐段 manifest 與可驗證區段資訊）；內容憑證放在網路上的外部資料只在你要求時下載並比對；
  - 圖片的 AI 生成與浮水印宣告（C2PA、IPTC 數位來源類型、軟綁定），提到 SynthID 或由 Google AI 生成時提供 Google 官方查驗頁（只讀宣告，不偵測浮水印）；
  - 每個簽章分別顯示完整性、憑證鏈信任、時戳與簽署後的變更；
  - 相同內容自動去重，同類的分年度文件可並存，並依項目整理。
- **時戳與撤銷資訊**：可選擇 TSA，保存時可自動加時戳；時戳機構與文件內簽署者的憑證鏈和撤銷資訊（OCSP 優先，取不到才用 CRL）一併保存，公文容器可一次取得全部檔案的撤銷資訊；時戳可移除後重新取得；開啟文件時依目前的信任錨點重新判定。
- **簽署**：
  - 方式：自然人憑證卡、PIV 卡、OpenPGP 卡（含 YubiKey；Android NFC、USB 或 PC/SC 讀卡機）、PKCS#11、PKCS#12、系統金鑰、錢包金鑰、行動自然人憑證（需要 SP 帳號）；
  - CSC v2 遠端簽章：內建 EUDI 測試服務，也可自行加入服務；
  - 格式：PDF 以 PAdES 增量簽署，XML 以 XAdES，OFD 在文件內加數位簽章（SM2 金鑰為 GB/T 35275 國密簽章，其他金鑰為 PKCS#7，可加時戳；沒有 SM2 憑證時可建立自簽 SM2 憑證）或蓋 SES 電子印章（GB/T 38540，用制章機構發的 .esl 印章檔，或為 SM2 金鑰自製圓形／方形印章，可選頁面與位置），其他檔案以 CAdES 或 ASiC-E，電子公文在線上簽核檔（.si）加簽核點；圖片與其他檔案可加 C2PA 內容憑證與 CAWG 身分聲明（JPEG、PNG、WebP、GIF、TIFF、SVG、JPEG XL、WAV、MP3、FLAC、AVI、MP4／MOV／HEIC／AVIF、PDF、ZIP 與 Office 檔，以及 HTML、TTML、程式碼與 Markdown、純文字、log 與 JSON Lines、MIDI、Ogg、Parquet、ONNX、SafeTensors、BlockFact、WARC 內嵌，其他檔案與無法內嵌的檔案為外部清單，可宣告 AI 生成與是否允許 AI 訓練；MP4、MOV 與 CMAF 可簽為直播串流）；
  - 保證層級：PAdES、CAdES、XAdES、ASiC-E 都可選 B-B、B-T（簽章時戳）、B-LT（再加憑證鏈與撤銷資訊，OCSP 優先）、B-LTA（再加保存時戳），簽完顯示實際達到的層級；
  - PDF 可選認證簽章（不允許變更、只允許填表、允許填表與註解）與頁面上的可見簽章，已簽署的 PDF 可「延長保存」補上長期驗證資料與文件時戳；
  - OpenPGP：以 OpenPGP 卡產生分離式簽章（.asc）、解開寄給自己的加密訊息，並可把檔案加密給清單中的收件人；
  - 簽署畫面可展開技術細節；簽出的檔案以 EU DSS 交叉驗證。
- **預覽與結構化解析**：
  - 可預覽 PDF（含加密 PDF）、OFD（以文件內嵌字型繪製，沒有內嵌時用系統字型；含 JBIG2 圖片、裁切區、漸層與圖樣，電子印章顯示在蓋章位置）、圖片、XML、文字與 .p7m 內含的內容；
  - 以結構化畫面呈現電子公文「函」與線上簽核、OpenCerts 證書、台灣入出國日期證明書、中國大陸出入境記錄、通行證關聯查詢結果、在學證明、中國大陸電子發票（OFD 的自訂標籤或文字層）與戶籍謄本（可切換住戶，本人優先）；
  - OpenCerts 證書可離線顯示：OpenCerts 範例顯示程式的樣式內建於 App，其他證書由錢包排版，內容不離開手機。
- **電子公文容器**：
  - .di 與交換表單、簽核檔、附件（含 .doc 與 TIFF 頁面影像）放在同一個容器；
  - 匯入的壓縮檔含簽核檔（.si）時，依簽核檔建立容器並放入它簽署的檔案，其餘檔案列出依據由使用者確認；
  - 容器內依簽核點分兩層，每個檔案列在第一個簽署它的簽核點下，並顯示檔案是否齊全、與簽核時是否相同、簽核點簽章與撤銷資訊；
  - 簽署公文時依文書及檔案管理電腦化作業規範在簽核檔加一個簽核點，涵蓋公文與附件，原檔不改動；驗證時列出不符規範之處，例如非 RSA-SHA256 或臨時憑證尚未補簽追認；
  - 刪除公文時可選擇一併刪除容器內的檔案。
- **電子護照**：以 NFC 讀取護照晶片（BAC、PACE、晶片驗證與主動驗證），以內建或匯入的 CSCA 做被動驗證；Android 可用相機掃描機讀區。讀出的資料可產生衍生憑證或 ISO 23220 Photo ID mdoc，也可作為彙整身分憑證的來源。
- **彙整身分憑證**：獨立的憑證，以你的個人資訊為基礎（與身分證自發卡相同），彙整已有憑證、已簽署檔案與未簽署檔案中指向你的欄位（不限臺灣證件，推薦有簽章背書的來源），每個欄位標示來源與信任等級。
- **匯出**：單一檔案可另存原檔，或連同時戳（.tsr）、憑證、OCSP 與 CRL 匯出成壓縮檔；公文容器匯出成壓縮檔，檔案保留原檔名，附證據與依簽核點整理的說明。Android 可直接分享到其他 App。
- **衍生憑證**：任何文件都可轉成 SD-JWT VC，欄位從文件內容解析，並附上三種證據：
  - 文件簽章檢查；
  - 時戳；
  - 自然人憑證簽章（與 Bonds vc+moica 相容）。

  衍生憑證、彙整身分憑證、網站查驗的本機紀錄與 Photo ID 預設由錢包金鑰簽發，也可改用你自己的 X.509 憑證（自然人憑證卡、PIV、PKCS#11、系統金鑰、遠端簽章、PKCS#12）或 OpenPGP 卡簽署，查驗方依你的憑證評定信任等級（最高 T2）。
- **取件入口**：MyData（下載後自動解壓、命名並解析）、MyDoc、教育部大專校院數位證書、戶政、地政、移民署、財政部稅務入口網。

### 零知識證明

證明只交出查驗方要的結論或欄位，信任等級沿用原本的發行端或網站，不因零知識證明而提高。

- **年齡證明（OpenAC，與 Bonds 相容）**：以 TWDIW 有生日欄位的卡片或 Bonds 身分證卡，證明出生日期不晚於查驗方給的日期，不交出生日。可回應 Bonds 網頁的年齡請求；查驗方可用本 App 經主機、藍牙、同一個區域網路或動態 QR 查驗，Bonds App 與本 App 可互相查驗。
- **官方網站即時查驗（zkTLS，TLSNotary）**：持有人用手機連到官方查詢頁（學信網學籍報告、移民署入出國日期證明書），查驗方只看到查詢結果與指定欄位，看不到持有人輸入的證號；查驗方可以是另一支手機（區域網路或中繼）或電腦版。查詢結果可存成網頁證明證件，之後再出示；不需要先有文件，已保存的證明文件則會自動帶入號碼。查驗頁以簽章的版型包發佈與更新。
- **mdoc 零知識出示（Longfellow）**：近距離與 Digital Credentials API 的 mdoc 請求明確要求時，以零知識證明出示指定欄位，不揭露 MSO 與簽章。
- **zkPDF**：證明已簽署 PDF 的指定頁寫著指定欄位，不交出整份文件（多頁文件的其他頁整頁不公開）；目前的版型是福州大學在學證明、國家移民管理局通行證關聯查詢結果與出入境記錄。在手機上產生很慢，建議在電腦版、自架主機（`tools/zk-prover-server`）或同一個內網的臨時證明器產生，結果仍由手機驗證。
- **zkPassport**：查驗他人以 zkPassport 產生的護照證明，也可用已讀取的電子護照回應 zkPassport 請求；證明可在手機、自己的服務端或同一個內網的臨時證明器產生。人臉比對（FaceMatch）在 Android 版以本專案自己的電路提供（硬體金鑰證明版與自我聲明版），只有本專案的查驗端接受；zkPassport 官方的人臉比對證明只查驗、不產生。
- **算力不足時由使用者選擇**：顯示估計時間，可仍在這台裝置產生、在電腦版或自己的主機產生，或不加零知識證據。

### 相容

由單一營運者集中提供的服務（數位憑證皮夾、Microsoft Verified ID、行動自然人憑證、MyData、zkPassport）各有專門聲明，首次使用前確認，不同意即停用該服務，其他功能不受影響；其餘相容處理常駐啟用。

- **數位憑證皮夾（TWDIW）**：新版應用簽章格式與舊版領卡相容、發行端卡面與身分保證等級（IAL）、出示時更改憑證與知情同意書、卡片目錄、授權服務（依平台的快速授權列表與試營運授權列表分組）、信任清單與 Arbitrum 錨定。新版應用金鑰可在建置時合法提供，未提供時產生測試配對；官方平台是否接受本 App 的應用簽章還沒有驗收。**注意**：由於數發部的系統更新而未公開實作細節，由數發部提供的憑證及驗證目前不支持使用；雖然有嘗試模擬部分內容，但不被系統接受，若有相關需求仍僅能使用官方 App。
- **Bonds**：
  - 輪播 QR 與藍牙離線出示，以及作為查驗方（本 App 之間另可走區域網路與動態 QR）；
  - 年齡證明（OpenAC）的出示與查驗；
  - 以自然人憑證簽署的身分證卡（NationalIDCredential，vc+moica）與線上出示；
  - 擴充來源 `a`，可出示任何綁定金鑰的證件。
- **Microsoft Entra Verified ID**：`openid-vc://` 發行與出示、Linked Domains、Identity Hub 狀態清單。
- **EUDI**：參考實作的發證、PID 出示，以及 CSC 遠端簽章的 `qes-approval` 授權。

各方言只在對方使用該方言時介入，程式碼與標準路徑隔離。

## 下載

- **[最新穩定版](https://github.com/mctea01/my-Bonds-fork-android/releases/latest)**：一般使用請裝這個。
- **[nightly](https://github.com/mctea01/my-Bonds-fork-android/releases/tag/nightly)**：main 每次更新後的自動建置，想試最新功能時使用，另附區網測試用的 debug 版。
- **[Google Play](https://play.google.com/store/apps/details?id=diw.wallet.app)**：Android 從 Play 安裝與自動更新。Play 版與 GitHub 的 APK 簽章相同、功能一致，兩者可以互相覆蓋更新，資料會保留。

每個 Release 頁最上方都有「下載哪個檔案」的對照表，依手機或電腦選一個檔案即可。支援 Android 10 以上（零知識證明需要 64 位元裝置）、Windows 10 以上、Linux x86_64（AppImage）；macOS（Apple 晶片）與其他系統可用 Java 21 執行 jar。Windows 與 Linux 另有不需要 Java 的實驗版原生執行檔（壓縮檔，解壓即可執行）。安裝步驟見[使用教程](docs/guides/user-guide.md#1-安裝)；版本號與發佈流程見 [docs/release.md](docs/release.md)。

### Google Play 測試

App 在 Google Play 已經進入正式版，所有人都可以取得，公開測試(beta)版本為nightly版本上傳

非常感謝封閉測試互助環 [test-soyokaze](https://groups.google.com/g/test-soyokaze)（`test-soyokaze@googlegroups.com`) 如果由我自行尋找測試人員，可能現在都人數不足，非常感謝其中協助測試的人員。

若您有意願發布應用於Google Play，非常建議您加入該群組，並發布測試

## 建置與測試

需求：JDK 21、Android SDK（App compileSdk 37.1，core 37）。

```bash
./gradlew :app:assembleDebug          # Android debug APK
./gradlew :app:assembleRelease        # Android release APK（R8）
./gradlew :app:bundleDebug            # Android debug AAB
./gradlew :app:bundleRelease          # Android release AAB（與 release APK 同一簽章設定）
./gradlew :app:run                    # 桌面版
./gradlew :test-servers:test          # 協議、互通、文件與方言測試
./gradlew :app:desktopTest            # App 流程測試
DIW_SCREENSHOTS=build/shots ./gradlew :app:desktopTest --tests '*uiScreenshots'   # 繪製主要畫面
```

- **Windows**：PowerShell 先執行 `chcp 65001`，並設定 `$env:JAVA_TOOL_OPTIONS="-Dfile.encoding=UTF-8"`。
- **桌面版的感應查驗**：使用 PC/SC 非接觸式讀卡機。
  - Windows 內建 PC/SC。
  - Linux 需安裝並啟動 `pcscd`。
  - 電腦只能讀取，不能以 NFC 出示。
- **零知識證明的原生函式庫**：需要 Rust 1.99.1（`native/rust-toolchain.toml` 的固定版本，rustup 會自動安裝；Android 另需 cargo-ndk 與 NDK 28.2.13676358），沒有工具鏈時照常建置但不含零知識證明。`DIW_ZK_NATIVE=require` 強制建置、`skip` 不建置、`prebuilt` 不建置但要求 `native/dist` 已有函式庫（CI 由獨立工作建置後以 Artifacts 傳入；本機預設仍從原始碼建置）；`DIW_ZK_FEATURES=openac,tlsn,zkpdf` 連結年齡證明、zkTLS 與 zkPDF／zkPassport 後端（`openac` 需 protoc 與 libclang，`zkpdf` 需 CMake 與 Ninja）。各平台的建置方式見 [native/README.md](native/README.md)。
- **行動自然人憑證簽章**：需要內政部核發的 SP 帳號。建議放在正式服務端（[diw-wallet-server](https://github.com/mctea01/diw-wallet-server) 的 `twfido` 功能），App 內不放 SP 金鑰，簽署畫面預設「正式服務端的 SP」；也可在編譯時以 `DIW_MOICA_SP_SERVICE_ID`、`DIW_MOICA_SP_AES_KEY`、`DIW_MOICA_SP_ENV` 環境變數或 Gradle 屬性內建，不會提交進 repo。

### 本機測試伺服器

`test-servers` 提供測試用的發證端、驗證端與 Wallet Provider，用來測試互通：

```bash
./gradlew :test-servers:run --args="8080 http://<區網 IP>:8080"
```

錢包的設定方式與領卡、出示的步驟見 [docs/guides/windows-local-test.md](docs/guides/windows-local-test.md)。

正式環境的服務端（中繼、zkTLS 查驗主機與網頁證明回執、年齡查驗主機、網頁查驗、行動自然人憑證簽署、zkPassport 證明器）在 [diw-wallet-server](https://github.com/mctea01/diw-wallet-server)，可部署到自己的主機、Cloud Run 或 Cloudflare Containers。錢包在「設定 > 零知識證明 > 正式服務端」填入網址與存取權杖，按「加入信任」比對簽章根憑證的 SHA-256 後，服務端簽的查驗請求與回執以使用者匯入（T2）顯示。「分享設定」以 QR Code 或 `diw-server://` 連結把服務端交給別人（指紋一起分享，權杖只在勾選時包含），服務端在使用者信任的 OpenID Federation 中時不必逐字比對指紋。兩支手機之間只需一方有服務端：查驗方可掃描出示方的服務端 QR Code，兩方都有時依「雙方都有服務端時」的選擇協商使用哪一台。

## 專案結構

| 路徑 | 內容 |
|---|---|
| `core` | 協議、信任與文件核心（Kotlin Multiplatform，JVM 與 Android），不依賴 UI |
| `app` | Compose Multiplatform App（Android、桌面） |
| `test-servers` | 測試伺服器與全部協議測試 |
| `native` | 零知識證明的 Rust 工作區（OpenAC、TLSNotary、Noir 電路與 zkPDF 證明器、zkPassport、BBS） |
| `features/bb5` | Android 隨選模組：舊 zkPassport 電路用的 Barretenberg 5 |
| `features/facenet` | Android 隨選模組：人臉比對的選用模型 FaceNet-512 |
| `templates` | 零知識證明版型包（zkTLS 查驗頁、zkPDF 版型） |
| `tools` | 開發工具：內建根憑證產生器（`trust-roots`）、EU DSS 交叉驗證（`dss-check`）、自架 zkPDF 證明主機（`zk-prover-server`）、字串與 JSON-LD context 工具等 |
| `distribution` | Google Play 商店資訊（各語言的標題與說明、版本資訊範本）與圖像 |
| `docs` | 現況、設計、研究、驗收與發佈文件 |

## 文件

- [使用教程](docs/guides/user-guide.md)：給一般使用者，說明安裝、加入與出示證件、文件與簽署、查驗他人、電子護照與電腦版的操作。App 內在「設定」第一列開啟。
- [專案現況](docs/STATUS.md)：單頁，各階段與功能的狀態、未完成項目與待實機驗證。
- [AGENTS.md](AGENTS.md)：開發規則、模組職責與實作要點。貢獻前請先閱讀。
- [docs/README.md](docs/README.md)：所有文件的索引，標明哪些是現行文件、設計規格或歷史紀錄。
- [發佈建置](docs/release.md)：發佈管道（穩定版與 nightly）、版本號、穩定版發佈 workflow 與簽章。
- 設計規格：[零知識證明](docs/design/p4-zkp.md)、[電子護照與 zkPassport](docs/design/zkpassport.md)、[bbs-2023](docs/design/bbs-2023.md)、[OpenPGP](docs/design/openpgp.md)、[多語系](docs/design/i18n.md)、[設定項目與規則](docs/design/settings.md)。

## 隱私

- **政策與聲明**：[隱私權政策](docs/legal/privacy-policy.md)、[用戶協議](docs/legal/terms-of-use.md)，以及數位憑證皮夾、Microsoft Verified ID、行動自然人憑證、MyData 與 zkPassport 的[專門聲明](docs/legal/README.md)。首次啟動時確認；中央營運的服務不同意即停用。
- **紀錄**：只保存欄位名稱，不保存內容。
- **密碼**：PIN 與文件密碼只存在這次執行的記憶體。
- **衍生憑證**：只揭露持有人選擇的欄位。
- **測試資料**：repo 內的測試文件都以測試 PKI 產生，或使用虛構資料，不包含真實個人資料。

## 授權

本專案以 [Apache License 2.0](LICENSE) 授權。隨 App 散布的第三方元件、開發工具、另外下載的證明資產與內建的第三方資料，見 [NOTICE](NOTICE)；App 的「設定 > 關於 > 第三方元件與授權」列出每個版本實際包含的元件與授權全文（產生方式見 [third-party/README.md](third-party/README.md)）。
