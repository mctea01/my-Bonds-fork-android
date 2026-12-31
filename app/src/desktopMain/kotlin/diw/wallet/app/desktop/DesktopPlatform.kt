package diw.wallet.app.desktop

import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.app.tr
import com.sun.net.httpserver.HttpServer
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import diw.wallet.app.ExternalKeys
import diw.wallet.app.KeyBackend
import diw.wallet.app.NfcReaderList
import diw.wallet.app.PickedFile
import diw.wallet.app.PinOrPlatformUnlock
import diw.wallet.app.PlatformServices
import diw.wallet.app.softwareBackend
import diw.wallet.core.storage.EncryptedStorage
import diw.wallet.core.storage.ValueCipher
import diw.wallet.core.zk.ZkEnvironment
import diw.wallet.core.zk.ZkPlatformInfo
import diw.wallet.core.zk.native.JvmZkEnvironment
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.apache.pdfbox.Loader
import org.apache.pdfbox.rendering.ImageType
import org.apache.pdfbox.rendering.PDFRenderer
import org.multipaz.securearea.KeyUnlockDataProvider
import org.multipaz.storage.Storage
import org.multipaz.storage.jdbc.JdbcStorage
import java.awt.Desktop
import java.awt.EventQueue
import java.awt.FileDialog
import java.awt.Frame
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** AES-256-GCM with a key derived from the App PIN; output is iv(12) || ciphertext || tag. */
class PinValueCipher(private val key: SecretKey) : ValueCipher {
    private val random = SecureRandom()

    override suspend fun encrypt(plaintext: ByteArray, aad: ByteArray): ByteArray {
        val iv = ByteArray(12).also { random.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        c.updateAAD(aad)
        return iv + c.doFinal(plaintext)
    }

    override suspend fun decrypt(ciphertext: ByteArray, aad: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, ciphertext, 0, 12))
        c.updateAAD(aad)
        return c.doFinal(ciphertext, 12, ciphertext.size - 12)
    }

    companion object {
        private const val ITERATIONS = 600_000
        private val CHECK_AAD = "diw-wallet-pin-check".encodeToByteArray()

        /**
         * Derives the storage key with PBKDF2-HMAC-SHA256. The first call creates the salt and a check value;
         * later calls return null when the PIN does not open the check value.
         */
        suspend fun unlock(dir: File, pin: String): PinValueCipher? {
            dir.mkdirs()
            val saltFile = File(dir, "salt.bin")
            val checkFile = File(dir, "pin-check.bin")
            val salt = if (saltFile.exists()) saltFile.readBytes() else ByteArray(16).also { SecureRandom().nextBytes(it); saltFile.writeBytes(it) }
            val spec = PBEKeySpec(pin.toCharArray(), salt, ITERATIONS, 256)
            val raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            spec.clearPassword()
            val cipher = PinValueCipher(SecretKeySpec(raw, "AES"))
            if (!checkFile.exists()) {
                checkFile.writeBytes(cipher.encrypt(salt, CHECK_AAD))
                return cipher
            }
            return try {
                if (cipher.decrypt(checkFile.readBytes(), CHECK_AAD).contentEquals(salt)) cipher else null
            } catch (_: AEADBadTagException) {
                null
            }
        }

        fun isInitialized(dir: File) = File(dir, "pin-check.bin").exists()
    }
}

/**
 * Pure software platform for PC and Linux. Credential keys live in the Software Secure Area sealed by the App PIN,
 * storage values are encrypted with a PIN-derived key, and the OID4VCI redirect uses a loopback listener (RFC 8252).
 */
class DesktopPlatform(
    private val dataDir: File,
    private val cipher: ValueCipher,
    override val languageStore: diw.wallet.app.AppLanguageStore,
    override val appearanceStore: diw.wallet.app.AppearanceStore = DesktopAppearanceStore.shared,
    private val onRedirect: (String) -> Unit,
) : PlatformServices {
    override val platformName = "${System.getProperty("os.name")} ${System.getProperty("os.version")} (JVM ${System.getProperty("java.version")})"

    private val server: HttpServer = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0).apply {
        createContext("/oid4vci/callback") { ex ->
            val query = ex.requestURI.rawQuery
            onRedirect(oid4vciRedirectUri + if (query != null) "?$query" else "")
            val body = tr(Res.string.dp_auth_done_page).encodeToByteArray()
            ex.responseHeaders.add("Content-Type", "text/html; charset=utf-8")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        start()
    }

    override val oid4vciRedirectUri: String = "http://127.0.0.1:${server.address.port}/oid4vci/callback"

    override suspend fun openStorage(): Storage =
        EncryptedStorage(JdbcStorage("jdbc:sqlite:" + File(dataDir, "diw-wallet-v1.db").absolutePath), cipher)

    override suspend fun keyBackends(storage: Storage, pinPrompt: suspend (String) -> String?): List<KeyBackend> =
        listOf(softwareBackend(storage, pinPrompt))

    override fun keyUnlockProvider(pinPrompt: suspend () -> String?): KeyUnlockDataProvider = PinOrPlatformUnlock(pinPrompt, null)

    override fun httpClient(): HttpClient = HttpClient(Java) { followRedirects = false }

    override val bondsLan: diw.wallet.core.profile.bonds.BondsLanLink by lazy { diw.wallet.core.profile.bonds.SocketBondsLanLink() }

    /** Bluetooth through the native library: the computer is the GATT central (Bonds verifier, ISO/IEC 18013-5). */
    override val bondsLinkCentral: diw.wallet.app.BondsLinkCentral by lazy { DesktopBondsLinkCentral() }

    override suspend fun proximityTransportUnavailableReason(): String? = DesktopBluetooth.unavailableReason()

    override val proximityTransportFactory: org.multipaz.mdoc.transport.MdocTransportFactory by lazy { DesktopMdocTransportFactory() }

    override fun proximityBleSupported(method: org.multipaz.mdoc.connectionmethod.MdocConnectionMethod.Ble, role: org.multipaz.mdoc.role.MdocRole): Boolean =
        DesktopMdocTransportFactory.supports(method, role)

    override val zk: ZkEnvironment by lazy { JvmZkEnvironment(dataDir, httpClient()) { desktopZkInfo(dataDir) } }

    /** JPEG 2000 chip portraits need the native library, which is loaded (once) before decoding them. */
    override fun decodeImage(bytes: ByteArray): androidx.compose.ui.graphics.ImageBitmap? {
        if (diw.wallet.core.document.image.ImageKind.of(bytes) == diw.wallet.core.document.image.ImageKind.JPEG2000) {
            diw.wallet.core.zk.native.ZkNative.load(dataDir)
        }
        return diw.wallet.app.decodeImageBytes(bytes)
    }

    override fun openBrowser(url: String) {
        if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
            Desktop.getDesktop().browse(URI(url))
        } else {
            xdgOpen(url)
        }
    }

    override val fontFamilyResolver: androidx.compose.ui.text.font.FontFamily.Resolver by lazy {
        androidx.compose.ui.text.font.createFontFamilyResolver()
    }

    override suspend fun renderPdf(bytes: ByteArray, maxPages: Int, widthPx: Int): List<ImageBitmap> = withContext(Dispatchers.IO) {
        runCatching {
            Loader.loadPDF(bytes).use { doc ->
                val renderer = PDFRenderer(doc)
                (0 until minOf(maxPages, doc.numberOfPages)).map { i ->
                    val widthPt = doc.getPage(i).cropBox.width.coerceAtLeast(1f)
                    renderer.renderImage(i, widthPx / widthPt, ImageType.RGB).toComposeImageBitmap()
                }
            }
        }.getOrDefault(emptyList())
    }

    /** PC/SC readers poll for cards and cannot emulate one, so a computer reads wallets but does not present by NFC. */
    override fun nfcPresentationUnavailableReason(): String = tr(Res.string.dp_no_emulation)

    override suspend fun nfcReaders(): NfcReaderList = withContext(Dispatchers.IO) { PcscReaders.list() }

    override suspend fun pickFile(): PickedFile? = withContext(Dispatchers.IO) {
        val chosen = dialog(tr(Res.string.dp_import_document), FileDialog.LOAD, null) ?: return@withContext null
        if (chosen.length() > MAX_FILE_BYTES) throw IllegalStateException(tr(Res.string.file_over_64mb))
        PickedFile(chosen.name, chosen.readBytes())
    }

    override suspend fun pickImage(): PickedFile? = withContext(Dispatchers.IO) {
        val chosen = dialog(tr(Res.string.dp_choose_qr_image), FileDialog.LOAD, null) ?: return@withContext null
        if (chosen.length() > MAX_FILE_BYTES) throw IllegalStateException(tr(Res.string.file_over_64mb))
        PickedFile(chosen.name, chosen.readBytes())
    }

    override suspend fun pickFiles(): List<PickedFile> = withContext(Dispatchers.IO) {
        var chosen: List<File> = emptyList()
        EventQueue.invokeAndWait {
            val d = FileDialog(null as Frame?, tr(Res.string.dp_import_documents), FileDialog.LOAD)
            d.isMultipleMode = true
            d.isVisible = true
            chosen = d.files.toList()
        }
        chosen.map { f ->
            if (f.length() > MAX_FILE_BYTES) throw IllegalStateException(tr(Res.string.dp_file_over_64mb, f.name))
            PickedFile(f.name, f.readBytes())
        }
    }

    override suspend fun saveFile(name: String, mediaType: String, bytes: ByteArray): Boolean = withContext(Dispatchers.IO) {
        val chosen = dialog(tr(Res.string.dp_save_document), FileDialog.SAVE, name) ?: return@withContext false
        chosen.writeBytes(bytes)
        true
    }

    override fun openExternal(url: String): Boolean = runCatching { openBrowser(url) }.isSuccess

    override val externalKeys: ExternalKeys get() = DesktopKeys

    /** A native file dialog on the AWT event thread; null when cancelled. */
    private fun dialog(title: String, mode: Int, name: String?): File? {
        var result: File? = null
        EventQueue.invokeAndWait {
            val d = FileDialog(null as Frame?, title, mode)
            name?.let { d.file = it }
            d.isVisible = true
            if (d.file != null) result = File(d.directory, d.file)
        }
        return result
    }

    fun close() = server.stop(0)

    private companion object {
        const val MAX_FILE_BYTES = 64L * 1024 * 1024
    }
}

/** Platform names match the native library folders; memory comes from the JDK's operating system bean. */
internal fun desktopZkInfo(dataDir: File): ZkPlatformInfo {
    val os = System.getProperty("os.name").orEmpty().lowercase()
    val arch = System.getProperty("os.arch").orEmpty().lowercase()
    val x64 = arch == "amd64" || arch == "x86_64"
    val abi = when {
        os.contains("linux") && x64 -> "linux-x86_64"
        os.contains("linux") && (arch == "aarch64" || arch == "arm64") -> "linux-aarch64"
        os.contains("windows") && x64 -> "windows-x86_64"
        os.contains("mac") && (arch == "aarch64" || arch == "arm64") -> "macos-aarch64"
        else -> "$os-$arch"
    }
    // A runtime without jdk.management has no memory figures; the architecture alone still decides what can run.
    val bean = runCatching { java.lang.management.ManagementFactory.getOperatingSystemMXBean() as? com.sun.management.OperatingSystemMXBean }.getOrNull()
    val mib = 1024L * 1024L
    return ZkPlatformInfo(
        abi = abi,
        totalRamMb = (bean?.totalMemorySize ?: 0L) / mib,
        availableRamMb = (bean?.freeMemorySize ?: 0L) / mib,
        freeDiskMb = dataDir.usableSpace / mib,
        isDesktop = true,
    )
}

/**
 * Opens [target] with the desktop's xdg-open where AWT cannot browse (some Linux desktops). Only the system's own
 * copies are run, never one found through PATH or the working directory.
 */
internal fun xdgOpen(target: String): Process {
    val program = XDG_OPEN.firstOrNull { java.io.File(it).canExecute() }
        ?: throw java.io.IOException("xdg-open not found in /usr/bin or /usr/local/bin")
    return ProcessBuilder(program, target).start()
}

private val XDG_OPEN = listOf("/usr/bin/xdg-open", "/usr/local/bin/xdg-open")
