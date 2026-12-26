package diw.wallet.core.zk.native

import diw.wallet.core.zk.ffi.ZkException
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSDate
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileModificationDate
import platform.Foundation.timeIntervalSince1970
import platform.posix.rename

actual class ZkDir(val path: String)

internal actual fun zkDirPath(dir: ZkDir): String = dir.path

actual fun zkDir(path: String): ZkDir = ZkDir(path)

/**
 * Foundation and POSIX for links, renames and times. Hashing and gzip have no fallback here: the Rust library is
 * linked into the app, so [ZkFiles] always reaches it first.
 */
@OptIn(ExperimentalForeignApi::class)
internal actual object ZkFs {
    private val files get() = NSFileManager.defaultManager

    actual fun sha256(path: String): String? = null

    actual fun gunzip(source: String, target: String, limit: Long, check: () -> Unit): Pair<Long, String> =
        throw ZkException.Unsupported("native_unavailable")

    actual fun link(source: String, target: String) {
        if (files.createSymbolicLinkAtPath(target, withDestinationPath = source, error = null)) return
        if (files.linkItemAtPath(source, toPath = target, error = null)) return
        files.removeItemAtPath(target, null)
        if (!files.copyItemAtPath(source, toPath = target, error = null)) throw IllegalStateException("link")
    }

    actual fun replace(source: String, target: String): Boolean = rename(source, target) == 0

    actual fun deleteRecursively(path: String) {
        files.removeItemAtPath(path, null)
    }

    actual fun modified(path: String): Long {
        val date = files.attributesOfItemAtPath(path, null)?.get(NSFileModificationDate) as? NSDate ?: return 0L
        return (date.timeIntervalSince1970 * 1000.0).toLong()
    }

    actual fun touch(path: String) {
        files.setAttributes(mapOf<Any?, Any?>(NSFileModificationDate to NSDate()), ofItemAtPath = path, error = null)
    }

    // The Rust library is linked into the app, so this is reached only when it is not installed.
    actual fun zlib(data: ByteArray, compress: Boolean, limit: Int): ByteArray = diw.wallet.core.ios.iosUnsupported("zlib")
}

internal actual fun isLinkageError(e: Throwable): Boolean = false

// IosZkNative.install puts the bindings in place when the app starts.
internal actual fun ensurePlatformZkFfi() = Unit
