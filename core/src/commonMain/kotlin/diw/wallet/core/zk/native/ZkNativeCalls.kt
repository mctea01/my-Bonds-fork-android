package diw.wallet.core.zk.native

import diw.wallet.core.zk.ZkErrors
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.ffi.ZkCancelToken
import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.ZkFfi
import diw.wallet.core.zk.ffi.fileGunzip
import diw.wallet.core.zk.ffi.fileSha256
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch

/** More output than the caller allowed, from the Rust library or the platform fallback. */
internal class ZkFsTooLarge : Exception()

/** The common calls into the Rust library that the zero-knowledge engines share. */
object ZkNativeCalls {
    /** A library error as a result for the screens. */
    fun failure(error: ZkException): ZkResult<Nothing> = when (error) {
        is ZkException.InvalidInput -> ZkErrors.invalidInput
        is ZkException.Unsupported -> ZkErrors.unsupported
        is ZkException.ResourceExhausted -> ZkErrors.resources
        is ZkException.Cancelled -> ZkResult.Cancelled
        is ZkException.Internal -> ZkErrors.internal
    }

    /** Runs a blocking library call that takes a token; cancelling the calling coroutine cancels the token. */
    suspend fun <T> cancellable(block: (ZkCancelToken) -> T): T = ZkCancelToken().use { token ->
        coroutineScope {
            val watcher = launch { try { awaitCancellation() } finally { token.cancel() } }
            try {
                block(token)
            } finally {
                watcher.cancel()
            }
        }
    }

    /** Hex SHA-256 of a file: the Rust library first, the platform when it is not loaded. */
    internal fun sha256(path: String): String? {
        if (ZkFfi.installed) {
            try {
                return fileSha256(path)
            } catch (_: ZkException.InvalidInput) {
                return null
            } catch (_: ZkException) {
                // A library without the export: the platform below.
            }
        }
        return ZkFs.sha256(path)
    }

    /**
     * Decompresses the gzip file [source] into [target] with at most [limit] bytes (more throws [ZkFsTooLarge]):
     * the Rust library first, the platform when it is not loaded. Returns the size and hex SHA-256 written.
     */
    internal suspend fun gunzip(source: String, target: String, limit: Long): Pair<Long, String> {
        if (ZkFfi.installed) {
            try {
                val result = cancellable { fileGunzip(source, target, limit.toULong(), it) }
                return result.bytes.toLong() to result.sha256
            } catch (_: ZkException.ResourceExhausted) {
                throw ZkFsTooLarge()
            } catch (_: ZkException.Cancelled) {
                currentCoroutineContext().ensureActive()
                throw IllegalStateException("cancelled")
            } catch (_: ZkException.Unsupported) {
                // A library without the export: the platform below.
            }
        }
        val context = currentCoroutineContext()
        return ZkFs.gunzip(source, target, limit) { context.ensureActive() }
    }

    /** zlib (RFC 1950) at the default level: the Rust library first, the platform when it is not loaded. */
    fun zlibCompress(data: ByteArray): ByteArray {
        if (ZkFfi.installed) {
            try {
                return diw.wallet.core.zk.ffi.zlibCompress(data)
            } catch (_: ZkException) {
                // A library without the export: the platform below.
            }
        }
        return ZkFs.zlib(data, compress = true, limit = 0)
    }

    /** A zlib or gzip stream of at most [limit] bytes; a damaged or cut stream, or more than [limit], throws. */
    fun zlibDecompress(data: ByteArray, limit: Int): ByteArray {
        if (ZkFfi.installed) {
            try {
                return diw.wallet.core.zk.ffi.zlibDecompress(data, limit.toULong())
            } catch (e: ZkException.ResourceExhausted) {
                throw IllegalArgumentException("too_large", e)
            } catch (e: ZkException.InvalidInput) {
                throw IllegalArgumentException("truncated", e)
            } catch (_: ZkException) {
                // A library without the export: the platform below.
            }
        }
        return ZkFs.zlib(data, compress = false, limit = limit)
    }
}
