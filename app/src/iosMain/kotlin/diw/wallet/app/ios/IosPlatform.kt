package diw.wallet.app.ios

import androidx.compose.ui.graphics.ImageBitmap
import diw.wallet.app.KeyBackend
import diw.wallet.app.KeyProtection
import diw.wallet.app.PickedFile
import diw.wallet.app.PinOrPlatformUnlock
import diw.wallet.app.PlatformServices
import diw.wallet.app.decodeImageBytes
import diw.wallet.app.softwareBackend
import diw.wallet.core.document.sign.KtorSignedDataHttp
import diw.wallet.core.document.sign.SignedDataHttp
import diw.wallet.core.document.sign.SignedDataRoutes
import diw.wallet.core.document.sign.SocketCleartextHttp
import diw.wallet.core.storage.EncryptedStorage
import io.ktor.client.HttpClient
import io.ktor.client.engine.darwin.Darwin
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.useContents
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.multipaz.securearea.KeyUnlockDataProvider
import org.multipaz.securearea.SecureEnclaveCreateKeySettings
import org.multipaz.securearea.SecureEnclaveDefaultKeyUnlockDataProvider
import org.multipaz.securearea.SecureEnclaveSecureArea
import org.multipaz.securearea.SecureEnclaveUserAuthType
import org.multipaz.storage.Storage
import org.multipaz.storage.ios.IosStorage
import platform.CoreFoundation.CFDataRef
import platform.CoreGraphics.CGContextConcatCTM
import platform.CoreGraphics.CGContextDrawPDFPage
import platform.CoreGraphics.CGContextFillRect
import platform.CoreGraphics.CGContextScaleCTM
import platform.CoreGraphics.CGContextSetRGBFillColor
import platform.CoreGraphics.CGContextTranslateCTM
import platform.CoreGraphics.CGDataProviderCreateWithCFData
import platform.CoreGraphics.CGDataProviderRelease
import platform.CoreGraphics.CGPDFDocumentCreateWithProvider
import platform.CoreGraphics.CGPDFDocumentGetNumberOfPages
import platform.CoreGraphics.CGPDFDocumentGetPage
import platform.CoreGraphics.CGPDFDocumentIsEncrypted
import platform.CoreGraphics.CGPDFDocumentRelease
import platform.CoreGraphics.CGPDFPageGetBoxRect
import platform.CoreGraphics.CGPDFPageGetDrawingTransform
import platform.CoreGraphics.CGPDFPageGetRotationAngle
import platform.CoreGraphics.CGRectMake
import platform.CoreGraphics.CGSizeMake
import platform.CoreGraphics.kCGPDFCropBox
import platform.CoreFoundation.CFRelease
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSFileManager
import platform.Foundation.NSThread
import platform.darwin.dispatch_async
import platform.darwin.dispatch_get_main_queue
import platform.Foundation.NSApplicationSupportDirectory
import platform.Foundation.NSURL
import platform.Foundation.NSUserDomainMask
import platform.LocalAuthentication.LAContext
import platform.LocalAuthentication.LAPolicyDeviceOwnerAuthentication
import platform.UIKit.UIApplication
import platform.UIKit.UIDevice
import platform.UIKit.UIGraphicsImageRenderer
import platform.UIKit.UIGraphicsImageRendererFormat
import platform.UIKit.UIImagePNGRepresentation
import platform.UIKit.UIScreen

/**
 * iOS: storage in Application Support (not backed up) with values sealed by a keychain key, credential keys in the
 * Secure Enclave when it works on this device and otherwise in the App PIN software secure area, HTTP through
 * NSURLSession. The OID4VCI redirect and the other wallet links arrive as custom URL schemes (iosApp Info.plist).
 */
@OptIn(ExperimentalForeignApi::class)
class IosPlatform : PlatformServices {
    override val platformName: String =
        "${UIDevice.currentDevice.systemName} ${UIDevice.currentDevice.systemVersion} (${UIDevice.currentDevice.model})"

    override val languageStore = IosLanguageStore()
    override val appearanceStore = IosAppearanceStore()
    override val oid4vciRedirectUri = "diw-wallet://oid4vci/callback"

    /** Bonds BLE link through CoreBluetooth: the holder advertises while the app is in front, the verifier scans. */
    override val bondsLink: diw.wallet.app.BondsLinkPeripheral by lazy { IosBondsLink() }
    override val bondsLinkCentral: diw.wallet.app.BondsLinkCentral by lazy { IosBondsLinkCentral() }

    /** ISO/IEC 18013-5 over Bluetooth uses Multipaz's CoreBluetooth transports; this only checks that Bluetooth is usable. */
    override suspend fun proximityTransportUnavailableReason(): String? = IosBluetooth.centralReason()

    private val dataDir: NSURL by lazy {
        val base = NSFileManager.defaultManager.URLsForDirectory(NSApplicationSupportDirectory, NSUserDomainMask).first() as NSURL
        base.URLByAppendingPathComponent("DIW-MY-WALLET")!!.also { NSFileManager.defaultManager.createDirectoryAtURL(it, true, null, null) }
    }

    /** Whether the storage key is in the keychain; false where the build has no keychain access (iDroid). */
    var storageKeyInKeychain = true
        private set

    override suspend fun openStorage(): Storage = withContext(Dispatchers.Default) {
        val cipher = IosValueCipher(dataDir)
        // Reads or creates the key now, so a failure shows when the wallet opens rather than at the first write.
        cipher.decryptCheck()
        storageKeyInKeychain = cipher.inKeychain
        EncryptedStorage(IosStorage(dataDir.URLByAppendingPathComponent("diw-wallet-v1.db")!!, excludeFromBackup = true), cipher)
    }

    /** Null until probed: whether keys can be made in the Secure Enclave (no enclave in the simulator or in iDroid). */
    private var enclaveWorks: Boolean? = null

    override suspend fun keyBackends(storage: Storage, pinPrompt: suspend (String) -> String?): List<KeyBackend> {
        val software = softwareBackend(storage, pinPrompt)
        val enclave = runCatching { SecureEnclaveSecureArea.create(storage) }.getOrNull() ?: return listOf(software)
        val works = enclaveWorks ?: runCatching {
            val info = enclave.createKey(null, SecureEnclaveCreateKeySettings.Builder().build())
            enclave.deleteKey(info.alias)
        }.isSuccess.also { enclaveWorks = it }
        if (!works) return listOf(software)
        val hardware = KeyBackend(enclave, KeyProtection.TEE) { _, userAuth ->
            SecureEnclaveCreateKeySettings.Builder().apply {
                // Face ID, Touch ID or the device passcode for each use.
                if (userAuth) setUserAuthenticationRequired(true, setOf(SecureEnclaveUserAuthType.USER_PRESENCE))
            }.build()
        }
        // Without a passcode iOS cannot bind keys to the user; new credentials then use App PIN software keys first.
        return if (deviceSecure()) listOf(hardware, software) else listOf(software, hardware)
    }

    private fun deviceSecure(): Boolean = LAContext().canEvaluatePolicy(LAPolicyDeviceOwnerAuthentication, null)

    override fun keyUnlockProvider(pinPrompt: suspend () -> String?): KeyUnlockDataProvider =
        PinOrPlatformUnlock(pinPrompt, SecureEnclaveDefaultKeyUnlockDataProvider)

    override fun httpClient(): HttpClient = HttpClient(Darwin) { followRedirects = false }

    /**
     * Zero-knowledge proofs through the Rust library linked into the app: circuits and keys, scratch trees and the
     * OpenAC cache (it holds the birth date) live under one folder kept out of device backups.
     */
    /**
     * Age proofs, presentations and zkTLS over the local network: a plain socket server and client (ktor-network), with
     * the Wi-Fi and Personal Hotspot addresses from getifaddrs. iOS asks once for local network access on first use.
     */
    override val bondsLan: diw.wallet.core.profile.bonds.BondsLanLink by lazy {
        diw.wallet.core.profile.bonds.PortableBondsLanLink(::iosLanNics)
    }

    override val zk: diw.wallet.core.zk.ZkEnvironment? by lazy {
        val folder = dataDir.URLByAppendingPathComponent("zk")!!
        NSFileManager.defaultManager.createDirectoryAtURL(folder, true, null, null)
        folder.setResourceValue(true, platform.Foundation.NSURLIsExcludedFromBackupKey, null)
        diw.wallet.core.zk.native.NativeZkEnvironment(folder.path!!, httpClient(), { iosZkInfo(folder.path!!) }, bondsLan)
    }

    /**
     * App Transport Security refuses http in NSURLSession, but time-stamp authorities (the default DigiCert TSA),
     * OCSP responders, CRL distribution points and AIA links publish over http with signed replies: those URLs go
     * through a plain socket client, and every other request stays under ATS.
     */
    override fun signedDataHttp(http: HttpClient): SignedDataHttp = SignedDataRoutes(KtorSignedDataHttp(http), SocketCleartextHttp())

    /**
     * App Transport Security allows clear text only on the local network (NSAllowsLocalNetworking): IP addresses,
     * names without a dot and .local names.
     */
    override fun cleartextPermitted(host: String): Boolean {
        val h = host.trim('[', ']').lowercase()
        return h == "localhost" || '.' !in h || h.endsWith(".local") || h.all { it.isDigit() || it == '.' } || ':' in h
    }

    /** UIKit must be called on the main thread; flows such as offer acceptance call in from background scopes. */
    private fun onMain(block: () -> Unit) {
        if (NSThread.isMainThread) block() else dispatch_async(dispatch_get_main_queue()) { block() }
    }

    /** Source sites open in a WKWebView inside the app (PortalWebView.ios.kt), with downloads and autofill. */
    override val embeddedBrowser: Boolean get() = true

    override fun openBrowser(url: String) {
        val target = NSURL.URLWithString(url) ?: return
        onMain { UIApplication.sharedApplication.openURL(target, emptyMap<Any?, Any>(), null) }
    }

    override fun openExternal(url: String): Boolean {
        val target = NSURL.URLWithString(url) ?: return false
        onMain { UIApplication.sharedApplication.openURL(target, emptyMap<Any?, Any>(), null) }
        return true
    }

    override fun decodeImage(bytes: ByteArray): ImageBitmap? = decodeImageBytes(bytes)

    private var savedBrightness: Double? = null

    /** Runs on the main thread (UIKit), where [savedBrightness] is also read and written. */
    override fun keepScreenOn(on: Boolean) = onMain {
        val screen = UIScreen.mainScreen
        UIApplication.sharedApplication.idleTimerDisabled = on
        if (on) {
            if (savedBrightness == null) savedBrightness = screen.brightness
            screen.brightness = 1.0
        } else {
            savedBrightness?.let { screen.brightness = it }
            savedBrightness = null
        }
    }

    override suspend fun renderPdf(bytes: ByteArray, maxPages: Int, widthPx: Int): List<ImageBitmap> = withContext(Dispatchers.Main) {
        runCatching { renderPdfPages(bytes, maxPages, widthPx) }.getOrDefault(emptyList())
    }

    @OptIn(BetaInteropApi::class)
    private fun renderPdfPages(bytes: ByteArray, maxPages: Int, widthPx: Int): List<ImageBitmap> {
        val data = CFBridgingRetain(bytes.toNSData()) as CFDataRef?
        val provider = CGDataProviderCreateWithCFData(data)
        val doc = CGPDFDocumentCreateWithProvider(provider)
        CGDataProviderRelease(provider)
        data?.let { CFRelease(it) }
        if (doc == null) return emptyList()
        try {
            if (CGPDFDocumentIsEncrypted(doc)) return emptyList()
            val count = CGPDFDocumentGetNumberOfPages(doc).toInt()
            return (1..minOf(maxPages, count)).mapNotNull { n ->
                val page = CGPDFDocumentGetPage(doc, n.toULong()) ?: return@mapNotNull null
                val box = CGPDFPageGetBoxRect(page, kCGPDFCropBox)
                val (w, h) = box.useContents { size.width to size.height }
                if (w <= 0.0 || h <= 0.0) return@mapNotNull null
                // /Rotate turns the page; a quarter turn swaps width and height.
                val rotation = ((CGPDFPageGetRotationAngle(page) % 360) + 360) % 360
                val quarter = rotation == 90 || rotation == 270
                val pageW = if (quarter) h else w
                val pageH = if (quarter) w else h
                val scale = widthPx / pageW
                val outW = widthPx.toDouble()
                val outH = pageH * scale
                val format = UIGraphicsImageRendererFormat.defaultFormat().apply {
                    this.scale = 1.0
                    opaque = true
                }
                val image = UIGraphicsImageRenderer(size = CGSizeMake(outW, outH), format = format).imageWithActions { rc ->
                    val cg = rc?.CGContext ?: return@imageWithActions
                    CGContextSetRGBFillColor(cg, 1.0, 1.0, 1.0, 1.0)
                    CGContextFillRect(cg, CGRectMake(0.0, 0.0, outW, outH))
                    // PDF space has its origin at the bottom left; the drawing transform applies /Rotate and fits the
                    // crop box into the rotated page size, which is then scaled to the output.
                    CGContextTranslateCTM(cg, 0.0, outH)
                    CGContextScaleCTM(cg, scale, -scale)
                    CGContextConcatCTM(cg, CGPDFPageGetDrawingTransform(page, kCGPDFCropBox, CGRectMake(0.0, 0.0, pageW, pageH), 0, true))
                    CGContextDrawPDFPage(cg, page)
                }
                UIImagePNGRepresentation(image)?.toByteArray()?.let(::decodeImageBytes)
            }
        } finally {
            CGPDFDocumentRelease(doc)
        }
    }

    override suspend fun pickFile(): PickedFile? = IosFiles.pick(images = false, multiple = false).firstOrNull()

    override suspend fun pickImage(): PickedFile? = IosFiles.pick(images = true, multiple = false).firstOrNull()

    override suspend fun pickFiles(): List<PickedFile> = IosFiles.pick(images = false, multiple = true)

    override suspend fun saveFile(name: String, mediaType: String, bytes: ByteArray): Boolean = IosFiles.export(name, bytes)

    override val canShareFiles: Boolean get() = true

    override suspend fun shareFile(name: String, mediaType: String, bytes: ByteArray): Boolean = IosFiles.share(name, bytes)
}

/** Opens the key now; a wrong key or an unreadable keychain fails here. */
private suspend fun IosValueCipher.decryptCheck() {
    val probe = encrypt(byteArrayOf(1), byteArrayOf())
    check(decrypt(probe, byteArrayOf()).contentEquals(byteArrayOf(1)))
}

/**
 * iOS gives no figure for the memory an app may still use before the system stops it (os_proc_available_memory is not
 * in the Kotlin/Native platform libraries), so half the physical memory stands in for it.
 */
@OptIn(ExperimentalForeignApi::class)
private fun iosZkInfo(folder: String): diw.wallet.core.zk.ZkPlatformInfo {
    val mib = 1024L * 1024L
    val total = platform.Foundation.NSProcessInfo.processInfo.physicalMemory.toLong() / mib
    val free = (NSFileManager.defaultManager.attributesOfFileSystemForPath(folder, null)
        ?.get(platform.Foundation.NSFileSystemFreeSize) as? platform.Foundation.NSNumber)?.longLongValue ?: 0L
    return diw.wallet.core.zk.ZkPlatformInfo(abi = "arm64", totalRamMb = total, availableRamMb = total / 2, freeDiskMb = free / mib, isDesktop = false)
}
