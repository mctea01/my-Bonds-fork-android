package diw.wallet.app.ios

import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.window.ComposeUIViewController
import diw.wallet.app.FileOrigin
import diw.wallet.app.WalletModel
import diw.wallet.app.res.Res
import diw.wallet.app.res.app_init_failed
import diw.wallet.app.res.main_file_unreadable
import diw.wallet.app.res.main_other_app
import diw.wallet.app.tr
import diw.wallet.app.ui.MrzScanRequest
import diw.wallet.app.ui.ScanRequest
import diw.wallet.app.ui.WalletApp
import diw.wallet.app.ui.WalletTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import platform.Foundation.NSURL
import platform.UIKit.UIViewController

/**
 * The wallet for the Swift host app (iosApp): one platform and model for the process, the Compose view controller,
 * links and files the system hands over, and the app moving to the background and back.
 */
object IosApp {
    val platform: IosPlatform by lazy { IosPlatform() }
    val model: WalletModel by lazy { WalletModel(platform) }
    private var started = false

    /** Opens the storage and keys once; the view controller can show before that is done. */
    fun start() {
        if (started) return
        started = true
        model.scope.launch {
            try {
                model.init()
            } catch (e: Exception) {
                model.message.value = tr(Res.string.app_init_failed, e.message)
            }
        }
    }

    /**
     * A link opened with the wallet (credential offers, presentation requests, the OID4VCI redirect) or a file another
     * app handed over ("Open in" or the share sheet), which goes to the document vault.
     */
    fun handleOpenUrl(url: String) {
        start()
        model.scope.launch {
            model.ready.first { it }
            val parsed = NSURL.URLWithString(url)
            if (parsed != null && parsed.isFileURL()) {
                val picked = withContext(Dispatchers.Default) { runCatching { IosFiles.read(parsed) }.getOrNull() }
                if (picked == null) model.message.value = tr(Res.string.main_file_unreadable)
                else model.files.import(picked, FileOrigin.IMPORTED, tr(Res.string.main_other_app))
                return@launch
            }
            model.handleUri(url)
        }
    }

    /** The camera scan on screen, if any: one at a time, closed when its result is in. */
    internal val scanRequest = MutableStateFlow<ScanRequest?>(null)
    internal val mrzRequest = MutableStateFlow<MrzScanRequest?>(null)

    suspend fun scan(request: ScanRequest): String? {
        scanRequest.value = request
        return try { request.result.await() } finally { scanRequest.value = null }
    }

    suspend fun scanMrz(): String? {
        val request = MrzScanRequest()
        mrzRequest.value = request
        return try { request.result.await() } finally { mrzRequest.value = null }
    }

    fun onPause() = model.onAppPaused()

    fun onResume() = model.onAppResumed()
}

/** The wallet's interface as a UIKit view controller, for the SwiftUI host. */
fun MainViewController(): UIViewController {
    IosApp.start()
    return ComposeUIViewController {
        WalletTheme(IosApp.model) {
            WalletApp(
                IosApp.model,
                scanQr = { IosApp.scan(ScanRequest(null)) },
                scanQrStream = { onCode -> IosApp.scan(ScanRequest(onCode)) },
                scanMrz = { IosApp.scanMrz() },
            )
            val scan by IosApp.scanRequest.collectAsState()
            scan?.let { IosQrScanDialog(it) { IosApp.model.qrFromImage() } }
            val mrz by IosApp.mrzRequest.collectAsState()
            mrz?.let { IosMrzScanDialog(it) }
        }
    }
}
