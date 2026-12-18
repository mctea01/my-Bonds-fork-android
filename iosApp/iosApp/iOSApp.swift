import SwiftUI
import UIKit
import DiwShared

/// Hosts the wallet's Compose interface and hands it the links and files iOS opens the app with.
@main
struct DiwWalletApp: App {
    @Environment(\.scenePhase) private var scenePhase

    init() {
        // The Rust library linked into the app (BBS for bbs-2023), through the Kotlin/Native bindings.
        IosZkNative.shared.install()
    }

    var body: some Scene {
        WindowGroup {
            WalletView()
                .ignoresSafeArea()
                .onOpenURL { url in
                    IosApp.shared.handleOpenUrl(url: url.absoluteString)
                }
        }
        .onChange(of: scenePhase) { phase in
            switch phase {
            case .active:
                IosApp.shared.onResume()
            case .background:
                IosApp.shared.onPause()
            default:
                break
            }
        }
    }
}

/// The Compose view controller of the shared Kotlin code.
struct WalletView: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> UIViewController {
        MainViewControllerKt.MainViewController()
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {
    }
}
