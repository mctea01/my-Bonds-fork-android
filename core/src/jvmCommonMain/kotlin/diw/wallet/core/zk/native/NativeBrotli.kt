package diw.wallet.core.zk.native

import diw.wallet.core.util.brotli.BrotliEngine
import diw.wallet.core.util.brotli.BrotliTooLargeException
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.brotliDecode

/** Brotli decoding in the Rust library (Dropbox brotli-decompressor, native/diw-zk-ffi/src/brotli.rs). */
object NativeBrotli : BrotliEngine {
    override fun decode(data: ByteArray, limit: Int): ByteArray? = try {
        brotliDecode(data, limit.coerceAtLeast(0).toULong())
    } catch (e: ZkException.InvalidInput) {
        if (e.reason == "too_large") throw BrotliTooLargeException(limit)
        throw IllegalArgumentException("Invalid Brotli stream: " + e.reason.removePrefix("invalid: "))
    } catch (_: ZkException) {
        null
    } catch (_: LinkageError) {
        null
    }
}
