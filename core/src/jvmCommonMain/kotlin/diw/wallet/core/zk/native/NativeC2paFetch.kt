package diw.wallet.core.zk.native

import diw.wallet.core.document.c2pa.C2paFetchEngine
import diw.wallet.core.document.c2pa.C2paFetchException
import diw.wallet.core.document.c2pa.C2paFetched
import diw.wallet.core.zk.native.bindings.C2paFetchOptions
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.c2paFetch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** C2PA external data retrieval in the Rust library (native/diw-zk-ffi/src/fetch.rs); Android's library answers null. */
object NativeC2paFetchEngine : C2paFetchEngine {
    override suspend fun fetch(
        url: String,
        maxBytes: Long,
        deadlineMillis: Long,
        maxRedirects: Int,
        allow: List<String>,
        roots: List<ByteArray>,
        resolve: List<String>,
    ): C2paFetched? = withContext(Dispatchers.IO) {
        val options = C2paFetchOptions(
            maxBytes.coerceAtLeast(0).toULong(), deadlineMillis.coerceAtLeast(1).toULong(), maxRedirects.coerceAtLeast(0).toUInt(),
            allow, roots, resolve,
        )
        try {
            c2paFetch(url, options).let { C2paFetched(it.body, it.contentType) }
        } catch (e: ZkException.InvalidInput) {
            if (e.reason.startsWith("too_large")) throw C2paFetchException(e.reason.substringAfter(": "), tooLarge = true)
            throw C2paFetchException(e.reason.removePrefix("refused: "))
        } catch (_: ZkException) {
            null
        } catch (_: LinkageError) {
            null
        }
    }
}
