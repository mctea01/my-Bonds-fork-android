package diw.wallet.core.ios

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.usePinned
import platform.zlib.Z_BUF_ERROR
import platform.zlib.Z_DEFLATED
import platform.zlib.Z_DEFAULT_STRATEGY
import platform.zlib.Z_FINISH
import platform.zlib.Z_NO_FLUSH
import platform.zlib.Z_OK
import platform.zlib.Z_STREAM_END
import platform.zlib.crc32
import platform.zlib.deflate
import platform.zlib.deflateEnd
import platform.zlib.deflateInit2_
import platform.zlib.inflate
import platform.zlib.inflateEnd
import platform.zlib.inflateInit2_
import platform.zlib.z_stream
import platform.zlib.zlibVersion

/** The system zlib: the raw, zlib and gzip framings that java.util.zip gives the JVM targets. */
@OptIn(ExperimentalForeignApi::class)
object Zlib {
    /** Window bits of each framing (zlib's inflateInit2 and deflateInit2). */
    const val RAW = -15
    const val ZLIB = 15
    const val GZIP = 31

    class Inflated(val data: ByteArray, val consumed: Int)

    /**
     * Decompresses one stream of [framing] that starts at [offset]; at most [limit] bytes, otherwise
     * IllegalArgumentException. [consumed] is the number of input bytes the stream used (data after it is left).
     * [lenient] returns what decoded so far instead of failing on truncated or invalid input and stops (without
     * failing) once more than [limit] bytes came out.
     */
    fun inflate(input: ByteArray, framing: Int, limit: Long, offset: Int = 0, lenient: Boolean = false): Inflated = memScoped {
        val strm = alloc<z_stream>()
        check(inflateInit2_(strm.ptr, framing, zlibVersion(), sizeOf<z_stream>().toInt()) == Z_OK) { "inflateInit2 failed" }
        val out = ArrayList<ByteArray>()
        var total = 0L
        val chunk = ByteArray(65536)
        try {
            input.usePinned { inPin ->
                chunk.usePinned { outPin ->
                    val available = input.size - offset
                    strm.next_in = if (available > 0) inPin.addressOf(offset).reinterpret<UByteVar>() else null
                    strm.avail_in = available.toUInt()
                    while (true) {
                        strm.next_out = outPin.addressOf(0).reinterpret<UByteVar>()
                        strm.avail_out = chunk.size.toUInt()
                        val rc = inflate(strm.ptr, Z_NO_FLUSH)
                        val produced = chunk.size - strm.avail_out.toInt()
                        if (produced > 0) {
                            total += produced
                            out.add(chunk.copyOf(produced))
                            if (total > limit) {
                                if (lenient) break
                                throw IllegalArgumentException("Decompressed data exceeds $limit bytes")
                            }
                        }
                        when (rc) {
                            Z_STREAM_END -> break
                            Z_OK -> continue
                            Z_BUF_ERROR -> if (strm.avail_in != 0u) continue else if (lenient) break else throw IllegalArgumentException("compressed data truncated")
                            else -> if (lenient) break else throw IllegalArgumentException("compressed data invalid ($rc)")
                        }
                    }
                }
            }
            val consumed = (input.size - offset) - strm.avail_in.toInt()
            Inflated(join(out, total.toInt()), consumed)
        } finally {
            inflateEnd(strm.ptr)
        }
    }

    /** Compresses [input] in [framing] at [level] (0 to 9). */
    fun deflate(input: ByteArray, framing: Int, level: Int = 9): ByteArray = memScoped {
        val strm = alloc<z_stream>()
        check(deflateInit2_(strm.ptr, level, Z_DEFLATED, framing, 8, Z_DEFAULT_STRATEGY, zlibVersion(), sizeOf<z_stream>().toInt()) == Z_OK) { "deflateInit2 failed" }
        val out = ArrayList<ByteArray>()
        var total = 0
        val chunk = ByteArray(65536)
        try {
            input.usePinned { inPin ->
                chunk.usePinned { outPin ->
                    strm.next_in = if (input.isNotEmpty()) inPin.addressOf(0).reinterpret<UByteVar>() else null
                    strm.avail_in = input.size.toUInt()
                    while (true) {
                        strm.next_out = outPin.addressOf(0).reinterpret<UByteVar>()
                        strm.avail_out = chunk.size.toUInt()
                        val rc = deflate(strm.ptr, Z_FINISH)
                        val produced = chunk.size - strm.avail_out.toInt()
                        if (produced > 0) {
                            total += produced
                            out.add(chunk.copyOf(produced))
                        }
                        if (rc == Z_STREAM_END) break
                        if (rc != Z_OK && rc != Z_BUF_ERROR) throw IllegalStateException("deflate failed ($rc)")
                    }
                }
            }
            join(out, total)
        } finally {
            deflateEnd(strm.ptr)
        }
    }

    fun crc32(data: ByteArray): Long {
        if (data.isEmpty()) return 0L
        return data.usePinned { crc32(0u, it.addressOf(0).reinterpret(), data.size.toUInt()).toLong() and 0xFFFFFFFFL }
    }

    private fun join(parts: List<ByteArray>, total: Int): ByteArray {
        val out = ByteArray(total)
        var p = 0
        for (b in parts) {
            b.copyInto(out, p)
            p += b.size
        }
        return out
    }
}
