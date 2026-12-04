package diw.wallet.core.document.c2pa

/** Platform services of the C2PA 2.5 containers: Unicode normalization of text and gzip members of WARC files. */
internal expect object C2paPlatform {
    /** [s] in Unicode Normalization Form C (UAX #15). */
    fun nfc(s: String): String

    /**
     * The gzip member at [offset] of [b]: its decompressed bytes and the offset after its trailer. Throws when it is
     * not a valid member or decompresses to more than [limit] bytes.
     */
    fun gunzipMember(b: ByteArray, offset: Int, limit: Long): Pair<ByteArray, Int>

    /** [b] as one gzip member (deflate). */
    fun gzip(b: ByteArray): ByteArray
}

/** CRC-32 (ISO 3309, reflected 0xEDB88320) and the CRC of Ogg pages (0x04C11DB7, not reflected). */
internal object C2paCrc {
    private val ZLIB = IntArray(256) { n ->
        var c = n
        repeat(8) { c = if (c and 1 != 0) (c ushr 1) xor 0xEDB88320.toInt() else c ushr 1 }
        c
    }
    private val OGG = IntArray(256) { n ->
        var c = n shl 24
        repeat(8) { c = if (c and 0x80000000.toInt() != 0) (c shl 1) xor 0x04C11DB7 else c shl 1 }
        c
    }

    fun crc32(b: ByteArray): Long {
        var c = -1
        for (x in b) c = ZLIB[(c xor x.toInt()) and 0xFF] xor (c ushr 8)
        return (c.inv().toLong()) and 0xFFFFFFFFL
    }

    fun ogg(b: ByteArray): Long {
        var c = 0
        for (x in b) c = (c shl 8) xor OGG[((c ushr 24) xor (x.toInt() and 0xFF)) and 0xFF]
        return c.toLong() and 0xFFFFFFFFL
    }

    /**
     * [b] as one gzip member with stored (uncompressed) deflate blocks: its size depends only on the size of [b], so a
     * placeholder of the final size lays out the file the same way.
     */
    fun storedGzip(b: ByteArray): ByteArray {
        val parts = ArrayList<ByteArray>()
        parts += byteArrayOf(0x1F, 0x8B.toByte(), 8, 0, 0, 0, 0, 0, 0, 0xFF.toByte())
        var pos = 0
        do {
            val n = minOf(65535, b.size - pos)
            val last = pos + n == b.size
            parts += byteArrayOf(if (last) 1 else 0, n.toByte(), (n ushr 8).toByte(), n.inv().toByte(), (n.inv() ushr 8).toByte())
            parts += b.copyOfRange(pos, pos + n)
            pos += n
        } while (pos < b.size)
        parts += C2paBytes.le32b(crc32(b)) + C2paBytes.le32b(b.size.toLong() and 0xFFFFFFFFL)
        return C2paCbor.concat(parts)
    }
}
