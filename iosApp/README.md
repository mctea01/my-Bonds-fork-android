# iosApp

iOS 宿主 App（P6）：SwiftUI 進入點 `iosApp/iOSApp.swift` 顯示 Kotlin 的 `MainViewController()`，並把開啟 App 的連結與檔案交給 `IosApp`。

- Xcode 專案由 [XcodeGen](https://github.com/yonaskolb/XcodeGen) 依 `project.yml` 產生（`xcodegen generate --spec iosApp/project.yml`），不進 repo。
- Kotlin framework `DiwShared` 由建置步驟 `./gradlew :app:embedAndSignAppleFrameworkForXcode` 產生。
- 同一個建置步驟先以 `native/ios-staticlib.sh` 建錢包的 Rust 程式庫 `libdiw_zk.a`（需 rustup），由 `OTHER_LDFLAGS` 連入；Kotlin/Native 綁定在 `zk-native-ios`，App 啟動時 `IosZkNative.shared.install()` 交給 core（目前提供 BBS）。
- 建置 `.ipa` 與模擬器版：在 repo 根目錄執行 `tools/ios-build.sh device` 或 `tools/ios-build.sh simulator`。
- App 圖示由 `python3 app/icons/generate_icons.py` 產生。

設計、尚未支援的功能與 iDroid 測試步驟見 [docs/design/p6-ios.md](../docs/design/p6-ios.md)。
