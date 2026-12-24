package diw.wallet.core.util.brotli

import kotlin.concurrent.Volatile

/** The decoded content would exceed the caller's limit. */
class BrotliTooLargeException(val limit: Int) : IllegalArgumentException("Brotli content larger than $limit bytes")

/**
 * A Brotli decoder: the native library's (Dropbox brotli-decompressor) once it is loaded. It throws
 * [BrotliTooLargeException] past the limit and IllegalArgumentException for an invalid stream, and answers null when
 * it cannot run (the library failed to link), so the Kotlin decoder takes over.
 */
fun interface BrotliEngine {
    fun decode(data: ByteArray, limit: Int): ByteArray?
}

/**
 * Brotli (RFC 7932) decoding: the native library's decoder when it is loaded, else the google/brotli Kotlin decoder
 * (BrotliDecode.kt) over a byte array.
 */
object Brotli {
    @Volatile
    var native: BrotliEngine? = null

    /** The bytes [data] decompresses to; throws IllegalArgumentException when it is not a valid stream or exceeds [limit]. */
    fun decode(data: ByteArray, limit: Int): ByteArray = native?.decode(data, limit) ?: decodeInKotlin(data, limit)

    /** The google/brotli Kotlin decoder alone (also for tests that compare it with the native one). */
    fun decodeInKotlin(data: ByteArray, limit: Int): ByteArray {
        staticInit
        val state = State()
        state.input = ByteArrayInputStream(data)
        val chunk = ByteArray(16384)
        var out = ByteArray(minOf(maxOf(data.size * 4, 1024), limit.coerceAtLeast(1)))
        var size = 0
        try {
            initState(state)
            while (true) {
                state.output = chunk
                state.outputOffset = 0
                state.outputLength = chunk.size
                state.outputUsed = 0
                // 1: the stream ended, 2: the chunk is full and more output follows; errors throw.
                val result = decompress(state)
                val n = state.outputUsed
                if (size + n > limit) throw BrotliTooLargeException(limit)
                if (size + n > out.size) out = out.copyOf(minOf(maxOf(out.size * 2, size + n), limit))
                chunk.copyInto(out, size, 0, n)
                size += n
                if (result == 1) break
                if (result != 2 || n == 0) throw IllegalArgumentException("Invalid Brotli stream: no progress")
            }
        } catch (e: BrotliRuntimeException) {
            throw IllegalArgumentException("Invalid Brotli stream: ${e.message}", e)
        } catch (e: IllegalStateException) {
            throw IllegalArgumentException("Invalid Brotli stream: ${e.message}", e)
        } finally {
            runCatching { close(state) }
        }
        return out.copyOf(size)
    }
}
