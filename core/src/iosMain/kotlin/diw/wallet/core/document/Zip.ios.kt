package diw.wallet.core.document

import diw.wallet.core.i18n.ct
import diw.wallet.core.ios.IosText
import diw.wallet.core.ios.Zlib
import diw.wallet.core.util.NameScoring

/**
 * ZIP reading and writing on iOS with the limits of the JVM version (entries, total size, path traversal). Names are
 * UTF-8 when flagged or valid, the Info-ZIP Unicode path field when present, otherwise the Big5 (Windows in Taiwan),
 * GB 18030 (mainland China), Shift_JIS or EUC-KR reading with the fewest unusual characters, as on the JVM, so names
 * never become "?".
 */
internal object IosZip {
    private const val MAX_ENTRIES = 5000
    private const val MAX_TOTAL = 256L * 1024 * 1024

    private fun u16(b: ByteArray, p: Int) = (b[p].toInt() and 0xFF) or ((b[p + 1].toInt() and 0xFF) shl 8)
    private fun u32(b: ByteArray, p: Int) = u16(b, p).toLong() or (u16(b, p + 2).toLong() shl 16)
    private fun u64(b: ByteArray, p: Int) = u32(b, p) or (u32(b, p + 4) shl 32)

    fun name(raw: ByteArray, utf8: Boolean): String {
        if (utf8 || raw.all { it >= 0 }) return raw.decodeToString()
        runCatching { raw.decodeToString(throwOnInvalidSequence = true) }.getOrNull()?.let { return it }
        // A wrong decoder can still succeed (GBK bytes of "发票" read as Big5-HKSCS give "楷⑺"), so all readings are
        // scored as on the JVM (TextEncodings.decode); Big5 wins a tie.
        return NameScoring.best(IosText.legacyReadings(raw)) ?: CharArray(raw.size) { (raw[it].toInt() and 0xFF).toChar() }.concatToString()
    }

    fun read(bytes: ByteArray): Map<String, ByteArray> {
        var eocd = -1
        for (p in bytes.size - 22 downTo maxOf(0, bytes.size - 22 - 65535)) {
            if (bytes[p] == 0x50.toByte() && bytes[p + 1] == 0x4B.toByte() && bytes[p + 2] == 5.toByte() && bytes[p + 3] == 6.toByte()) { eocd = p; break }
        }
        if (eocd < 0) throw IllegalArgumentException("no central directory")
        var count = u16(bytes, eocd + 10).toLong()
        var cdOffset = u32(bytes, eocd + 16)
        if (cdOffset == 0xFFFFFFFFL || count == 0xFFFFL) {
            val loc = eocd - 20
            if (loc < 0 || u32(bytes, loc) != 0x07064b50L) throw IllegalArgumentException("bad zip64")
            val z64 = u64(bytes, loc + 8).toInt()
            count = u64(bytes, z64 + 32)
            cdOffset = u64(bytes, z64 + 48)
        }
        if (count > MAX_ENTRIES) throw IllegalArgumentException(ct("core_zip_too_many"))
        val out = LinkedHashMap<String, ByteArray>()
        var total = 0L
        var p = cdOffset.toInt()
        repeat(count.toInt()) {
            if (u32(bytes, p) != 0x02014b50L) throw IllegalArgumentException("bad central directory")
            val flags = u16(bytes, p + 8)
            val method = u16(bytes, p + 10)
            var compressed = u32(bytes, p + 20)
            var size = u32(bytes, p + 24)
            val nameLen = u16(bytes, p + 28)
            val extraLen = u16(bytes, p + 30)
            val commentLen = u16(bytes, p + 32)
            var local = u32(bytes, p + 42)
            val rawName = bytes.copyOfRange(p + 46, p + 46 + nameLen)
            var unicodeName: String? = null
            var e = p + 46 + nameLen
            val extraEnd = e + extraLen
            while (e + 4 <= extraEnd) {
                val id = u16(bytes, e)
                val len = u16(bytes, e + 2)
                if (id == 0x0001) {
                    var q = e + 4
                    if (size == 0xFFFFFFFFL) { size = u64(bytes, q); q += 8 }
                    if (compressed == 0xFFFFFFFFL) { compressed = u64(bytes, q); q += 8 }
                    if (local == 0xFFFFFFFFL) { local = u64(bytes, q) }
                } else if (id == 0x7075 && len > 5 && bytes[e + 4].toInt() == 1) {
                    unicodeName = bytes.copyOfRange(e + 9, e + 4 + len).decodeToString()
                }
                e += 4 + len
            }
            p = extraEnd + commentLen
            val name = (unicodeName ?: name(rawName, flags and 0x800 != 0)).replace('\\', '/').trimStart('/')
            if (name.isEmpty() || name.endsWith("/") || name.split('/').any { it == ".." }) return@repeat
            if (flags and 1 != 0) throw IllegalArgumentException(ct("core_zip_password", name))
            // ZIP64 sizes are unsigned 64-bit: a value read as negative or past the input must not reach the total or toInt().
            if (size !in 0..MAX_TOTAL || compressed !in 0..bytes.size.toLong() || local !in 0 until bytes.size.toLong()) {
                throw IllegalArgumentException(ct("core_zip_too_large"))
            }
            // A stored entry is copied as is, so its length must be the declared size counted against the limit.
            if (method == 0 && compressed != size) throw IllegalArgumentException(ct("core_zip_size_mismatch", name))
            total += size
            if (total > MAX_TOTAL) throw IllegalArgumentException(ct("core_zip_too_large"))
            val lh = local.toInt()
            if (u32(bytes, lh) != 0x04034b50L) throw IllegalArgumentException("bad local header")
            val dataStart = lh + 30 + u16(bytes, lh + 26) + u16(bytes, lh + 28)
            val data = bytes.copyOfRange(dataStart, dataStart + compressed.toInt())
            out[name] = when (method) {
                0 -> data
                8 -> {
                    val inflated = runCatching { Zlib.inflate(data, Zlib.RAW, size) }.getOrNull()?.data
                    if (inflated == null || inflated.size.toLong() != size) throw IllegalArgumentException(ct("core_zip_size_mismatch", name))
                    inflated
                }
                else -> throw IllegalArgumentException(ct("core_zip_method", name, method))
            }
        }
        return out
    }

    /** A ZIP archive of [files] in order (deflated, or stored for the names in [stored] such as the ASiC mimetype; UTF-8 names flagged). */
    fun write(files: List<Pair<String, ByteArray>>, stored: Set<String> = emptySet()): ByteArray {
        val out = Bytes()
        val central = Bytes()
        for ((name, data) in files) {
            val nameBytes = name.encodeToByteArray()
            val method = if (name in stored) 0 else 8
            val deflated = if (method == 0) data else Zlib.deflate(data, Zlib.RAW)
            val crc = Zlib.crc32(data)
            val offset = out.size
            // The ASiC mimetype must come first, stored, with no extra field (ETSI EN 319 162-1 A.1).
            out.u32(0x04034b50L); out.u16(if (method == 0) 10 else 20); out.u16(0x800); out.u16(method); out.u16(0); out.u16(0x21)
            out.u32(crc); out.u32(deflated.size.toLong()); out.u32(data.size.toLong()); out.u16(nameBytes.size); out.u16(0)
            out.add(nameBytes); out.add(deflated)
            central.u32(0x02014b50L); central.u16(20); central.u16(if (method == 0) 10 else 20); central.u16(0x800); central.u16(method); central.u16(0); central.u16(0x21)
            central.u32(crc); central.u32(deflated.size.toLong()); central.u32(data.size.toLong()); central.u16(nameBytes.size)
            central.u16(0); central.u16(0); central.u16(0); central.u16(0); central.u32(0); central.u32(offset.toLong())
            central.add(nameBytes)
        }
        val cdStart = out.size
        out.add(central.toByteArray())
        out.u32(0x06054b50L); out.u16(0); out.u16(0); out.u16(files.size); out.u16(files.size)
        out.u32(central.size.toLong()); out.u32(cdStart.toLong()); out.u16(0)
        return out.toByteArray()
    }

    private class Bytes {
        private var buf = ByteArray(4096)
        var size = 0
            private set

        private fun ensure(n: Int) {
            if (size + n > buf.size) buf = buf.copyOf(maxOf(buf.size * 2, size + n))
        }

        fun add(b: ByteArray) { ensure(b.size); b.copyInto(buf, size); size += b.size }
        fun u16(v: Int) { ensure(2); buf[size++] = v.toByte(); buf[size++] = (v ushr 8).toByte() }
        fun u32(v: Long) { u16((v and 0xFFFF).toInt()); u16(((v ushr 16) and 0xFFFF).toInt()) }
        fun toByteArray(): ByteArray = buf.copyOf(size)
    }
}
