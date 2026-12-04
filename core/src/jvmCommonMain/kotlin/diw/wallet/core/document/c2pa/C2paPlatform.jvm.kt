package diw.wallet.core.document.c2pa

import java.io.ByteArrayOutputStream
import java.text.Normalizer
import java.util.zip.CRC32
import java.util.zip.GZIPOutputStream
import java.util.zip.Inflater

internal actual object C2paPlatform {
    actual fun nfc(s: String): String = Normalizer.normalize(s, Normalizer.Form.NFC)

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
        val inflater = Inflater(true)
        try {
            inflater.setInput(b, i, b.size - i)
            val out = ByteArrayOutputStream()
            val buf = ByteArray(65536)
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) throw IllegalArgumentException("gzip truncated")
                if (out.size() + n > limit) throw IllegalArgumentException("gzip member larger than $limit bytes")
                out.write(buf, 0, n)
            }
            val end = b.size - inflater.remaining
            if (end + 8 > b.size) throw IllegalArgumentException("gzip trailer missing")
            val data = out.toByteArray()
            val crc = CRC32().apply { update(data) }.value
            val stored = (u8(end).toLong() or (u8(end + 1).toLong() shl 8) or (u8(end + 2).toLong() shl 16) or (u8(end + 3).toLong() shl 24))
            if (stored != crc) throw IllegalArgumentException("gzip CRC mismatch")
            return data to end + 8
        } finally {
            inflater.end()
        }
    }

    actual fun gzip(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(b) }
        return out.toByteArray()
    }
}
