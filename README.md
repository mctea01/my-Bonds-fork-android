# DIW MY WALLET

跨平台的整合數位皮夾：在同一個 App 內持有與出示數位憑證、查驗他人的證件、保存並檢查簽章文件、以自然人憑證或遠端簽章服務簽署，並把文件轉成可出示的衍生憑證。

以標準協議為核心（OpenID4VCI / OpenID4VP 1.0、SD-JWT VC、ISO mdoc），並相容台灣數位憑證皮夾（TWDIW）、Bonds、Microsoft Entra Verified ID 與 EUDI 參考實作。底層使用 [Multipaz](https://github.com/openwallet-foundation/multipaz)，介面以 Compose Multiplatform 撰寫（繁體中文、簡體中文、英文、日文與韓文，可自行加入其他語言，見 [docs/guides/translation.md](docs/guides/translation.md)；淺色、深色與多種主題顏色，Android 12 以上可跟隨 Material You 桌布配色，電腦版可跟隨系統強調色），目前提供 Android 與 Windows、Linux 桌面版，macOS 可用 jar 執行。

> 開發中（0.x 版），多數功能還沒有完整的實機驗收。各功能做到哪裡、還缺什麼，見[專案現況](docs/STATUS.md)。正式與測試環境在同一個 App 內，測試環境的結果一律標示為不具效力。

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

  設定在右上齒輪，依用途分成十組，清單上直接顯示各組目前的設定。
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

- **數位憑證**：以 OpenID4VCI 與 OpenID4VP 1.0（與舊版草案）領取及出示 mdoc、SD-JWT VC 與 W3C VC，支援瀏覽器的 Digital Credentials API、近距離出示（NFC、QR Code、藍牙）、憑證狀態，以及後量子的 ML-DSA 金鑰。
- **查驗他人**：線上或近距離查驗，並以自己的查驗方身分說明是誰、為何查驗。
- **信任**：X.509 信任錨點（含 AATL、EUTL、中國大陸 CA）、mdoc 簽署清單、DID、OpenID Federation 1.0 與使用者自行信任的對象，可在設定中加入或移除。
- **文件與簽章**：檢查 PAdES、CAdES、XAdES、ASiC、OFD、電子公文、OpenPGP 與 C2PA 等簽章；以自然人憑證卡、PIV、OpenPGP 卡、憑證檔或遠端簽章服務簽署，可選到 B-LTA 的保證層級。
- **衍生憑證與電子護照**：把文件轉成可出示的憑證並附上來源證據；以 NFC 讀取電子護照。
- **零知識證明**：年齡證明、官方網站即時查驗（zkTLS）、mdoc、zkPDF 與 zkPassport，只交出查驗方要的結論或欄位；手機較慢時可在電腦、自己的服務端或臨時證明器產生。
- **相容**：數位憑證皮夾（TWDIW）、Bonds、Microsoft Entra Verified ID 與 EUDI 參考實作，與標準路徑隔離。**注意**：由於數發部的系統更新而未公開實作細節，由數發部提供的憑證及驗證目前不支持使用；雖然有嘗試模擬部分內容，但不被系統接受，若有相關需求仍僅能使用官方 App。

支援的格式、演算法與方式的完整清單見 [docs/features.md](docs/features.md)。由單一營運者集中提供的服務（數位憑證皮夾、Microsoft Verified ID、行動自然人憑證、MyData、zkPassport）首次使用前須同意專門聲明，不同意即停用該服務。

## 下載

- **[最新穩定版](https://github.com/mctea01/my-Bonds-fork-android/releases/latest)**：一般使用請裝這個。
- **[nightly](https://github.com/mctea01/my-Bonds-fork-android/releases/tag/nightly)**：main 每次更新後的自動建置，想試最新功能時使用，另附區網測試用的 debug 版。
- **[Google Play](https://play.google.com/store/apps/details?id=diw.wallet.app)**：Android 從 Play 安裝與自動更新。Play 版與 GitHub 的 APK 簽章相同、功能一致，兩者可以互相覆蓋更新，資料會保留。

每個 Release 頁最上方都有「下載哪個檔案」的對照表，依手機或電腦選一個檔案即可。支援 Android 10 以上（零知識證明需要 64 位元裝置）、Windows 10 以上、Linux x86_64（AppImage）；macOS（Apple 晶片）與其他系統可用 Java 21 執行 jar。iOS 版開發中，CI 產生未上架的 .ipa 供 iDroid 與側載測試，見 [docs/design/p6-ios.md](docs/design/p6-ios.md)。Windows 與 Linux 另有不需要 Java 的實驗版原生執行檔（壓縮檔，解壓即可執行）。安裝步驟見[使用教程](docs/guides/user-guide.md#1-安裝)；版本號與發佈流程見 [docs/release.md](docs/release.md)。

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
- **零知識證明的原生函式庫**：需要 Rust（版本固定在 `native/rust-toolchain.toml`，rustup 會自動安裝；Android 另需 cargo-ndk 與 NDK 28.2.13676358），沒有工具鏈時照常建置但不含零知識證明。`DIW_ZK_NATIVE=require` 強制建置、`skip` 不建置、`prebuilt` 不建置但要求 `native/dist` 已有函式庫（CI 由獨立工作建置後以 Artifacts 傳入；本機預設仍從原始碼建置）；`DIW_ZK_FEATURES=openac,tlsn,zkpdf` 連結年齡證明、zkTLS 與 zkPDF／zkPassport 後端（`openac` 需 protoc 與 libclang，`zkpdf` 需 CMake 與 Ninja）。各平台的建置方式見 [native/README.md](native/README.md)。
- **行動自然人憑證簽章**：需要內政部核發的 SP 帳號。建議放在正式服務端（[diw-wallet-server](https://github.com/mctea01/diw-wallet-server) 的 `twfido` 功能），App 內不放 SP 金鑰，簽署畫面預設「正式服務端的 SP」；也可在編譯時以 `DIW_MOICA_SP_SERVICE_ID`、`DIW_MOICA_SP_AES_KEY`、`DIW_MOICA_SP_ENV` 環境變數或 Gradle 屬性內建，不會提交進 repo。

### 本機測試伺服器

`test-servers` 提供測試用的發證端、驗證端與 Wallet Provider，用來測試互通：

```bash
./gradlew :test-servers:run --args="8080 http://<區網 IP>:8080"
```

錢包的設定方式與領卡、出示的步驟見 [docs/guides/windows-local-test.md](docs/guides/windows-local-test.md)。

### 正式服務端

需要公開主機的功能（中繼、網站查驗主機、網頁查驗、轉送信箱、證明器等）由 [diw-wallet-server](https://github.com/mctea01/diw-wallet-server) 提供，可部署到自己的主機、Cloud Run 或 Cloudflare Containers。沒有服務端時，其他功能照常使用。在錢包中加入、分享服務端與信任聯盟的步驟見[使用教程](docs/guides/user-guide.md#正式服務端與信任聯盟)。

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
- [功能與支援範圍](docs/features.md)：協定、格式、簽署方式與相容對象的完整清單。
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
