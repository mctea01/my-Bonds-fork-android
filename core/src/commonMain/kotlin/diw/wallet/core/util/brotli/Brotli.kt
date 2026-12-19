package diw.wallet.core.util.brotli

/** Brotli (RFC 7932) decoding in common code: the google/brotli Kotlin decoder (BrotliDecode.kt) over a byte array. */
/** The decoded content would exceed the caller's limit. */
class BrotliTooLargeException(val limit: Int) : IllegalArgumentException("Brotli content larger than $limit bytes")

object Brotli {
    /** The bytes [data] decompresses to; throws IllegalArgumentException when it is not a valid stream or exceeds [limit]. */
    fun decode(data: ByteArray, limit: Int): ByteArray {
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
