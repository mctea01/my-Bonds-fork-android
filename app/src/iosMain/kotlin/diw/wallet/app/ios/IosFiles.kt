package diw.wallet.app.ios

import diw.wallet.app.PickedFile
import diw.wallet.app.res.Res
import diw.wallet.app.res.dp_file_over_64mb
import diw.wallet.app.tr
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import platform.Foundation.NSData
import platform.Foundation.NSFileHandle
import platform.Foundation.closeFile
import platform.Foundation.fileHandleForReadingFromURL
import platform.Foundation.readDataOfLength
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSURL
import platform.Foundation.NSUUID
import platform.Foundation.writeToURL
import platform.UIKit.UIActivityViewController
import platform.UIKit.UIApplication
import platform.UIKit.UIDocumentPickerDelegateProtocol
import platform.UIKit.UIDocumentPickerViewController
import platform.UIKit.UIViewController
import platform.UIKit.UIWindow
import platform.UIKit.UIWindowScene
import platform.UIKit.popoverPresentationController
import platform.UniformTypeIdentifiers.UTTypeImage
import platform.UniformTypeIdentifiers.UTTypeItem
import platform.darwin.NSObject
import kotlin.coroutines.resume

/** The system document picker, export picker and share sheet, presented over the wallet's view controller. */
@OptIn(ExperimentalForeignApi::class)
internal object IosFiles {
    private const val MAX_FILE_BYTES = 64L * 1024 * 1024

    /** The picker's delegate is a weak reference in UIKit; it is held here until the picker closes. */
    private var holder: NSObject? = null

    /** The window the wallet shows in: the key window of a connected scene, else the first window. */
    fun window(): UIWindow? {
        val scenes = UIApplication.sharedApplication.connectedScenes.filterIsInstance<UIWindowScene>()
        val windows = scenes.flatMap { s -> s.windows.filterIsInstance<UIWindow>() }
        return windows.firstOrNull { it.keyWindow } ?: windows.firstOrNull()
    }

    fun topController(): UIViewController? {
        var controller = window()?.rootViewController
        while (controller?.presentedViewController != null) controller = controller.presentedViewController
        return controller
    }

    suspend fun pick(images: Boolean, multiple: Boolean): List<PickedFile> {
        val urls = withContext(Dispatchers.Main) {
            suspendCancellableCoroutine { cont ->
                val picker = UIDocumentPickerViewController(forOpeningContentTypes = listOf(if (images) UTTypeImage else UTTypeItem), asCopy = true)
                picker.allowsMultipleSelection = multiple
                val delegate = object : NSObject(), UIDocumentPickerDelegateProtocol {
                    override fun documentPicker(controller: UIDocumentPickerViewController, didPickDocumentsAtURLs: List<*>) {
                        holder = null
                        if (cont.isActive) cont.resume(didPickDocumentsAtURLs.filterIsInstance<NSURL>())
                    }

                    override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) {
                        holder = null
                        if (cont.isActive) cont.resume(emptyList())
                    }
                }
                holder = delegate
                picker.delegate = delegate
                val top = topController()
                if (top == null) cont.resume(emptyList()) else top.presentViewController(picker, animated = true, completion = null)
            }
        }
        return withContext(Dispatchers.Default) { urls.map { read(it) } }
    }

    /**
     * A file the picker copied or another app handed over; security scoped URLs are opened for the read. At most one
     * byte past the limit is read, so an oversized file is refused without being loaded whole.
     */
    fun read(url: NSURL): PickedFile {
        val scoped = url.startAccessingSecurityScopedResource()
        try {
            val name = url.lastPathComponent ?: "file"
            val handle = NSFileHandle.fileHandleForReadingFromURL(url, null) ?: throw IllegalStateException(name)
            val data = try {
                handle.readDataOfLength((MAX_FILE_BYTES + 1).toULong())
            } finally {
                handle.closeFile()
            }
            if (data.length.toLong() > MAX_FILE_BYTES) throw IllegalStateException(tr(Res.string.dp_file_over_64mb, name))
            return PickedFile(name, data.toByteArray())
        } finally {
            if (scoped) url.stopAccessingSecurityScopedResource()
        }
    }

    /** Lets the user put a copy of the file where they choose (Files, iCloud Drive, another app's folder). */
    suspend fun export(name: String, bytes: ByteArray): Boolean = withTemporary(name, bytes) { url ->
        suspendCancellableCoroutine { cont ->
            val picker = UIDocumentPickerViewController(forExportingURLs = listOf(url), asCopy = true)
            val delegate = object : NSObject(), UIDocumentPickerDelegateProtocol {
                override fun documentPicker(controller: UIDocumentPickerViewController, didPickDocumentsAtURLs: List<*>) {
                    holder = null
                    if (cont.isActive) cont.resume(true)
                }

                override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) {
                    holder = null
                    if (cont.isActive) cont.resume(false)
                }
            }
            holder = delegate
            picker.delegate = delegate
            val top = topController()
            if (top == null) cont.resume(false) else top.presentViewController(picker, animated = true, completion = null)
        }
    }

    /** The share sheet with a copy of the file; true when the user sent it somewhere. */
    suspend fun share(name: String, bytes: ByteArray): Boolean = withTemporary(name, bytes) { url ->
        suspendCancellableCoroutine { cont ->
            val sheet = UIActivityViewController(activityItems = listOf(url), applicationActivities = null)
            sheet.completionWithItemsHandler = { _, completed, _, _ -> if (cont.isActive) cont.resume(completed) }
            val top = topController()
            if (top == null) {
                cont.resume(false)
            } else {
                // An iPad shows the sheet as a popover, which needs an anchor.
                sheet.popoverPresentationController?.sourceView = top.view
                top.presentViewController(sheet, animated = true, completion = null)
            }
        }
    }

    /** Writes the bytes to a private temporary folder for [block] on the main thread and removes them afterwards. */
    private suspend fun withTemporary(name: String, bytes: ByteArray, block: suspend (NSURL) -> Boolean): Boolean {
        val dir = NSURL.fileURLWithPath(NSTemporaryDirectory()).URLByAppendingPathComponent("share-" + NSUUID().UUIDString)!!
        val manager = NSFileManager.defaultManager
        manager.createDirectoryAtURL(dir, true, null, null)
        val safe = name.replace('/', '_').replace(':', '_').ifBlank { "file" }
        val file = dir.URLByAppendingPathComponent(safe)!!
        return try {
            if (!bytes.toNSData().writeToURL(file, true)) return false
            withContext(Dispatchers.Main) { block(file) }
        } finally {
            manager.removeItemAtURL(dir, null)
        }
    }
}
