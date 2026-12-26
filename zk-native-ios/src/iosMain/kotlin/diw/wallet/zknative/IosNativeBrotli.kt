package diw.wallet.zknative

import diw.wallet.core.util.brotli.BrotliEngine
import diw.wallet.core.util.brotli.BrotliTooLargeException
import diw.wallet.zknative.bindings.ZkException
import diw.wallet.zknative.bindings.brotliDecode

/** Brotli decoding in the Rust library (Dropbox brotli-decompressor, native/diw-zk-ffi/src/brotli.rs). */
internal object IosNativeBrotli : BrotliEngine {
    override fun decode(data: ByteArray, limit: Int): ByteArray? = try {
        brotliDecode(data, limit.coerceAtLeast(0).toULong())
    } catch (e: ZkException.InvalidInput) {
        if (e.reason == "too_large") throw BrotliTooLargeException(limit)
        throw IllegalArgumentException("Invalid Brotli stream: " + e.reason.removePrefix("invalid: "))
    } catch (_: ZkException) {
        null
    }
}
