package diw.wallet.core.document.c2pa

import diw.wallet.core.document.c2pa.C2paBytes as B

/**
 * Ogg (RFC 3533) with the store in a logical bitstream of its own whose first packet is "\u0000c2pa" and the store
 * (C2PA 2.5 A.3.7), bound with a box hash where each logical bitstream is one box of all its pages in order, named
 * Stream-<serial> and C2PA for the store's stream (16.3.3.3.7). The writer puts the store's beginning-of-stream page
 * first and its other pages after the beginning-of-stream pages of the other streams, so every BOS page stays at the
 * start of the file.
 */
internal object C2paOgg {
    private val PREFIX = byteArrayOf(0, 0x63, 0x32, 0x70, 0x61)

    class Page(val start: Int, val end: Int, val flags: Int, val serial: Long, val segments: IntArray, val dataStart: Int)

    fun isOgg(b: ByteArray): Boolean = b.size > 27 && B.at(b, 0, "OggS") && B.u8(b, 4) == 0

    fun pages(b: ByteArray): List<Page> {
        val out = ArrayList<Page>()
        var i = 0
        while (i < b.size) {
            if (i + 27 > b.size || !B.at(b, i, "OggS") || B.u8(b, i + 4) != 0) C2paContainers.fail("Ogg page at $i")
            val n = B.u8(b, i + 26)
            if (i + 27 + n > b.size) C2paContainers.fail("Ogg page at $i")
            val segs = IntArray(n) { B.u8(b, i + 27 + it) }
            val ds = i + 27 + n
            val end = ds + segs.sum()
            if (end > b.size) C2paContainers.fail("Ogg page at $i")
            out.add(Page(i, end, B.u8(b, i + 5), B.le32(b, i + 14), segs, ds))
            i = end
        }
        return out
    }

    /** The logical bitstreams in the order of their first page. */
    private fun streams(pages: List<Page>): LinkedHashMap<Long, MutableList<Page>> {
        val out = LinkedHashMap<Long, MutableList<Page>>()
        for (p in pages) out.getOrPut(p.serial) { ArrayList() }.add(p)
        return out
    }

    /** The first packet of a stream (it may continue over several pages). */
    private fun firstPacket(b: ByteArray, pages: List<Page>, limit: Int = Int.MAX_VALUE): ByteArray {
        val parts = ArrayList<ByteArray>()
        var size = 0
        for (p in pages) {
            var pos = p.dataStart
            for (s in p.segments) {
                if (size < limit) { parts.add(b.copyOfRange(pos, pos + s)); size += s }
                pos += s
                if (s < 255) return C2paCbor.concat(parts)
            }
        }
        return C2paCbor.concat(parts)
    }

    private fun isC2pa(b: ByteArray, pages: List<Page>): Boolean =
        pages.first().flags and 0x02 != 0 && firstPacket(b, pages, PREFIX.size).let { it.size >= 5 && it.copyOfRange(0, 5).contentEquals(PREFIX) }

    private fun c2paStreams(b: ByteArray, pages: List<Page>) = streams(pages).filter { (_, ps) -> isC2pa(b, ps) }

    fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
        val ps = c2paStreams(b, pages(b)).values.singleOrNull() ?: return null
        val packet = firstPacket(b, ps)
        val first = ps.first()
        return packet.copyOfRange(5, packet.size) to C2paRange(first.start.toLong(), (first.end - first.start).toLong())
    }

    fun boxes(b: ByteArray): List<C2paBoxHash.SourceBox> {
        val pages = pages(b)
        val c2pa = c2paStreams(b, pages).keys
        return streams(pages).map { (serial, ps) ->
            val name = if (serial in c2pa) C2paBoxHash.C2PA else "Stream-$serial"
            C2paBoxHash.SourceBox(name, ps.first().start.toLong(), (ps.last().end - ps.first().start).toLong(), ps.map { C2paRange(it.start.toLong(), (it.end - it.start).toLong()) })
        }
    }

    fun strip(b: ByteArray): ByteArray {
        val pages = pages(b)
        val drop = c2paStreams(b, pages).keys
        if (drop.isEmpty()) return b
        return C2paCbor.concat(pages.filter { it.serial !in drop }.map { b.copyOfRange(it.start, it.end) })
    }

    /** The pages of one packet in stream [serial]: BOS on the first, EOS on the last, 255 lacing values a page at most. */
    private fun paginate(packet: ByteArray, serial: Long): List<ByteArray> {
        val lacing = ArrayList<Int>()
        var left = packet.size
        while (left >= 255) { lacing.add(255); left -= 255 }
        lacing.add(left)
        val out = ArrayList<ByteArray>()
        var pos = 0
        var k = 0
        var seq = 0L
        while (k < lacing.size) {
            val segs = lacing.subList(k, minOf(lacing.size, k + 255))
            val last = k + segs.size == lacing.size
            val n = segs.sum()
            var flags = 0
            if (k > 0) flags = flags or 0x01
            if (seq == 0L) flags = flags or 0x02
            if (last) flags = flags or 0x04
            val granule = if (last) 0L else -1L
            val head = "OggS".encodeToByteArray() + byteArrayOf(0, flags.toByte()) + ByteArray(8) { (granule ushr (8 * it)).toByte() } +
                B.le32b(serial) + B.le32b(seq) + ByteArray(4) + byteArrayOf(segs.size.toByte()) + ByteArray(segs.size) { segs[it].toByte() }
            val page = head + packet.copyOfRange(pos, pos + n)
            B.putLe32(page, 22, C2paCrc.ogg(page))
            out.add(page)
            pos += n
            k += segs.size
            seq++
        }
        return out
    }

    fun embed(base: ByteArray, store: ByteArray): C2paLayout {
        val pages = pages(base)
        if (pages.isEmpty()) C2paContainers.fail("Ogg without pages")
        val used = pages.map { it.serial }.toSet()
        var serial = 0x61703263L
        while (serial in used) serial = (serial + 1) and 0xFFFFFFFFL
        val own = paginate(PREFIX + store, serial)
        val bosEnd = pages.indexOfFirst { it.flags and 0x02 == 0 }.let { if (it < 0) pages.size else it }
        val parts = ArrayList<ByteArray>()
        parts += own.first()
        for (p in pages.subList(0, bosEnd)) parts += base.copyOfRange(p.start, p.end)
        parts += own.drop(1)
        for (p in pages.subList(bosEnd, pages.size)) parts += base.copyOfRange(p.start, p.end)
        return C2paLayout(C2paCbor.concat(parts), C2paRange(0, own.first().size.toLong()))
    }
}
