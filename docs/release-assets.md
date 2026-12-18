# 版型與電路的發佈

性質：現行。App 執行時下載的零知識證明資料（版型包、電路、金鑰、見證計算圖）放在哪個 GitHub Release、由誰建置、程式在哪裡釘選、什麼時候要重新發佈。App 本身的安裝檔見 [release.md](release.md)，各功能狀態見 [STATUS.md](STATUS.md)。

## 1. 兩種發佈

- 滾動發佈：內容會改，App 每次都讀最新的一份，以簽章與版本號判斷能不能裝。只有版型包是這一類。
- 凍結發佈：檔名與內容一經發佈就不再改變，App 以 `native/assets.json`（或 `circuits.json`）釘選每個檔案的大小與 SHA-256，下載後不符就拒絕。電路、金鑰與見證計算圖都是這一類。要換內容時開新的 tag（例如 `zkpdf-v2`），舊 tag 保留到不再有 App 版本或已發出的憑證需要它。

發佈的 workflow 只補上缺的檔案；同名但內容不同的檔案會讓執行失敗，不會覆蓋。

## 2. 本 repo 的 Release

| Tag | 內容 | 建置與發佈 | 釘選位置 | 何時重新執行 |
| --- | --- | --- | --- | --- |
| `zk-templates` | `zk-templates.jwt`：zkTLS 查驗頁與 zkPDF 版型的簽章版型包（`ZK_TEMPLATES_KEY`） | `zk-templates.yml`，`templates/` 在 main 有變更時自動執行，也可手動 | `ZkTemplatePack.MANUAL_URL`；App 同時讀 nightly 的同名檔，安裝版本較新的一份 | 自動 |
| `nightly` | 每次推到 main 的 App 建置，另附一份 `zk-templates.jwt` | `github-actions-ci.yml` | `ZkTemplatePack.RELEASE_URL` | 自動 |
| `zkpdf-v1-bb6` | zkPDF 電路：10 個 ACIR、10 個驗證金鑰、CRS 前段（共 22 個 gzip 與 `SHA256SUMS`） | `ZK assets`（target `zkpdf`），從 `native/circuits` 以釘選的 nargo 1.0.0-rc.3、bb 6.0.0 建置 | `native/assets.json`（`NOIR_ULTRAHONK`）、`native/circuits/VERSIONS` | 電路或工具鏈改變時（同時換 tag） |
| `zkpassport-facematch-v1` | 本專案的 78 個人臉比對金鑰證明電路與 `SHA256SUMS` | `ZK assets`（target `facematch`），從 `native/circuits-zkpassport` 以 nargo 1.0.0、bb 6.0.0 建置，金鑰雜湊須與 `circuits.json` 相同 | `ZkPassportRegistry.PROJECT_CIRCUITS`、`native/circuits-zkpassport/circuits.json` | 電路或工具鏈改變時（同時換 tag） |
| `openac-age-v2` | 年齡證明（OpenAC）的預設版本：zkID 6.0.0 的 R1CS、Spartan2 金鑰與見證計算圖（8 個檔案與 `SHA256SUMS`） | `ZK assets`（target `openac`），以 `native/openac-age/build-assets.sh` 從釘選的原始碼建置（circom 2.2.3），每個檔案須與 `native/openac-age/VERSIONS.json` 及 `assets.json` 相同 | `native/assets.json`（群組 `openac-age-v2`，編號以 `age-v2.` 開頭）、`native/openac-age/VERSIONS.json` | 電路或工具鏈改變時（同時換 tag） |
| `openac-age-v1` | 可選的 Bonds 相容版本（zkID 5.0.0）的鏡像：Bonds 的 R1CS 與金鑰，加上 `openac-age-graph-v1` 的見證計算圖（8 個檔案與 `SHA256SUMS`） | `ZK assets`（target `openac-v1`），不建置，從第一個來源下載並以 `assets.json` 核對後上傳 | `native/assets.json`（群組 `openac-age-v1`）的第二個網址，第一個來源無法下載時才用 | 上游換版或新增檔案時 |
| `openac-age-graph-v1` | Bonds 相容版本的見證計算圖 `jwt_2k.graph.gz`、`show.graph.gz` 與 `SHA256SUMS` | 已凍結；2026-12-17 由當時的 `ZK assets`（target `openac`）從 zkID 5.0.0 建置，位元組與 `native/openac-age-v1/VERSIONS.json` 相同 | `native/assets.json` 的第一個網址 | 不再重建 |

已停用：`zkpdf-v1`（bb 2.1.9 時期的 zkPDF 電路）。P4 在 2026-11-06 合併進 main 時已改用 bb 6.0.0，main 的任何版本都不讀它，可以刪除。

## 3. 外部來源

這些不是本專案發佈的，網址與雜湊同樣釘選在程式裡：

| 來源 | 內容 | 釘選位置 |
| --- | --- | --- |
| `https://github.com/bonds-tw/backupTW-iOS/releases/download/openac-age-v1/` | Bonds 的年齡證明 R1CS 與金鑰（第一個網址，鏡像在本 repo 的 `openac-age-v1`） | `native/assets.json` |
| `https://circuits2.zkpassport.id/` | zkPassport 官方電路（依鏈上電路註冊表的根動態選版本，內建 0.23.0） | `ZkPassportRegistry.MAINNET_CIRCUITS` |
| `https://certificates.zkpassport.id/` | zkPassport 的 CSCA 憑證包 | `ZkPassportRegistry.MAINNET_CERTIFICATES` |
| `https://crs.aztec.network/` | Barretenberg 的 BN254 CRS（只在建置時下載，App 從 `zkpdf-v1-bb6` 取得） | `native/circuits/tools/build_assets.py` |

## 4. 手動執行的 workflow

`ZK assets`（`.github/workflows/zk-assets.yml`）在 Actions 頁手動執行，`target` 選一種：

- `zkpdf`：建置並核對 zkPDF 電路，發佈到 `zkpdf-v1-bb6`。
- `facematch`：建置並核對人臉比對電路，發佈到 `zkpassport-facematch-v1`（約 2 到 4 小時）。
- `openac`：從原始碼建置年齡證明預設版本的全部 8 個檔案（2 個 R1CS、4 個金鑰、2 個見證計算圖），核對後發佈到 `openac-age-v2`。App 下載年齡證明檔案前必須先執行一次。
- `openac-v1`：把可選 Bonds 相容版本的 8 個檔案鏡像到 `openac-age-v1`，不建置。

年齡證明檔案的授權為 MIT（zkID 電路）與 GPL-3.0-or-later（編進電路的 circomlib 2.0.5），Release 說明寫明原始碼位置，與 NOTICE 一致。兩個版本的證明不能互相驗證：本錢包的請求帶 `z: 2`，持有端用 v2 回應、套件 `version` 為 2；Bonds 的請求沒有 `z`，持有端改用 v1（需先在零知識設定下載 Bonds 相容檔案）。

它取代原本分開的 `zkPDF assets`（`zkpdf-assets.yml`）與 `zkPassport FaceMatch assets`（`zkpassport-facematch-assets.yml`），兩者的建置與核對步驟原封不動搬入。workflow 檔只能由 repo 管理員提交，草稿與貼上步驟見 PR 說明。

## 5. 新增或修改

- 改 `native/assets.json` 時要同時把新的 SHA-256 寫進 `ZkAssetManifest.SHA256`，否則 App 會拒絕整份清單、所有零知識資產都不能用；`ReleaseAssetsTest.catalogMatchesItsPin` 會檢查。
- 新的 zkPDF 版型：只改 `templates/zkpdf/`，合併後自動發佈，App 不必更新（[templates/README.md](../templates/README.md)）。同一份文件的版面或欄位改變時加新版本（`/2`），舊版本留給查驗方核對已發出的憑證；持有端只會用每個版型的最新版本。
- 新的電路或金鑰：開新 tag，更新 `native/assets.json`（或 `circuits.json`）的網址與雜湊，同一個 PR 更新本頁的表格。`ReleaseAssetsTest` 檢查程式裡每個 GitHub Release 網址都列在本頁。
- Fork：網址都指向上游，雜湊已釘選；要自己發佈時把網址改成自己的 repo 再執行 `ZK assets`，見 [fork-setup.md](guides/fork-setup.md)。
