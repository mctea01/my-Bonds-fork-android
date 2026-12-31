package diw.wallet.core.document.c2pa

import diw.wallet.core.ios.Zlib
import platform.Foundation.NSString
import platform.Foundation.precomposedStringWithCanonicalMapping

internal actual object C2paPlatform {
    @Suppress("CAST_NEVER_SUCCEEDS")
    actual fun nfc(s: String): String = (s as NSString).precomposedStringWithCanonicalMapping()

    actual fun gunzipMember(b: ByteArray, offset: Int, limit: Long): Pair<ByteArray, Int> {
        fun u8(i: Int) = if (i < b.size) b[i].toInt() and 0xFF else throw IllegalArgumentException("gzip truncated")
        if (u8(offset) != 0x1F || u8(offset + 1) != 0x8B || u8(offset + 2) != 8) throw IllegalArgumentException("not a gzip member")
        val flags = u8(offset + 3)
        var i = offset + 10
        if (flags and 0x04 != 0) i += 2 + (u8(i) or (u8(i + 1) shl 8))
        if (flags and 0x08 != 0) { while (u8(i) != 0) i++; i++ }
        if (flags and 0x10 != 0) { while (u8(i) != 0) i++; i++ }
        if (flags and 0x02 != 0) i += 2
        if (i > b.size) throw IllegalArgumentException("gzip truncated")
        val inflated = try {
            Zlib.inflate(b, Zlib.RAW, limit, i)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException(if (e.message?.startsWith("Decompressed data exceeds") == true) "gzip member larger than $limit bytes" else "gzip truncated")
        }
        val end = i + inflated.consumed
        if (end + 8 > b.size) throw IllegalArgumentException("gzip trailer missing")
        val stored = (u8(end).toLong() or (u8(end + 1).toLong() shl 8) or (u8(end + 2).toLong() shl 16) or (u8(end + 3).toLong() shl 24))
        if (stored != Zlib.crc32(inflated.data)) throw IllegalArgumentException("gzip CRC mismatch")
        return inflated.data to end + 8
    }

    actual fun gzip(b: ByteArray): ByteArray = Zlib.deflate(b, Zlib.GZIP)
}
