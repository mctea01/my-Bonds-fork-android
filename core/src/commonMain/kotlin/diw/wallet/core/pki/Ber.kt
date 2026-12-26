package diw.wallet.core.pki

import diw.wallet.core.util.ByteSink
import diw.wallet.core.x509.Der
import diw.wallet.core.x509.DerException

/**
 * BER (X.690) to definite-length encoding, so that [diw.wallet.core.x509.Der] can read CMS structures that signers
 * write in BER: indefinite lengths become definite and constructed OCTET STRING and BIT STRING values become
 * primitive. Elements that need no change keep their exact bytes, so DER parts inside (signed attributes,
 * certificates, the signed content of a time stamp) still hash to what was signed.
 */
object Ber {
    private const val MAX_DEPTH = 64

    private class Element(val bytes: ByteArray, val end: Int, val changed: Boolean)

    /**
     * The first element of [bytes] in definite-length form. Anything after it is ignored when [firstOnly] (the
     * padding of a PDF /Contents, stray end-of-contents octets); otherwise trailing data is refused.
     */
    fun normalize(bytes: ByteArray, firstOnly: Boolean = true): ByteArray {
        val e = convert(bytes, 0, bytes.size, 0)
        if (!firstOnly && e.end != bytes.size) throw DerException("Trailing data after the BER element")
        return e.bytes
    }

    private fun convert(src: ByteArray, at: Int, limit: Int, depth: Int): Element {
        if (depth > MAX_DEPTH) throw DerException("BER nested too deeply")
        var pos = at
        if (pos >= limit) throw DerException("Truncated BER")
        val first = src[pos++].toInt() and 0xFF
        val constructed = first and 0x20 != 0
        var tag = first and 0x1F
        if (tag == 0x1F) {
            tag = 0
            var n = 0
            while (true) {
                if (pos >= limit || ++n > 4) throw DerException("Bad high tag number")
                val b = src[pos++].toInt() and 0xFF
                tag = (tag shl 7) or (b and 0x7F)
                if (b and 0x80 == 0) break
            }
        }
        val headerEnd: Int
        if (pos >= limit) throw DerException("Truncated BER length")
        val l0 = src[pos++].toInt() and 0xFF
        val universalString = first shr 6 == 0 && constructed && (tag == 3 || tag == 4 || tag in STRING_TAGS)
        if (l0 == 0x80) {
            if (!constructed) throw DerException("Indefinite length on a primitive element")
            val parts = ArrayList<Element>()
            var p = pos
            while (true) {
                if (p + 1 >= limit) throw DerException("Missing end-of-contents")
                if (src[p].toInt() == 0 && src[p + 1].toInt() == 0) { p += 2; break }
                val c = convert(src, p, limit, depth + 1)
                parts.add(c)
                p = c.end
            }
            return Element(build(src, at, pos - 1, tag, universalString, parts), p, true)
        }
        val length = if (l0 < 0x80) l0 else {
            val n = l0 and 0x7F
            if (n > 4 || pos + n > limit) throw DerException("Bad BER length")
            var v = 0L
            repeat(n) { v = (v shl 8) or (src[pos++].toLong() and 0xFF) }
            if (v > Int.MAX_VALUE) throw DerException("BER length too large")
            v.toInt()
        }
        headerEnd = pos
        val end = headerEnd + length
        if (end > limit) throw DerException("BER element runs past its end")
        if (!constructed) return Element(src.copyOfRange(at, end), end, false)
        val parts = ArrayList<Element>()
        var p = headerEnd
        while (p < end) {
            val c = convert(src, p, end, depth + 1)
            parts.add(c)
            p = c.end
        }
        if (!universalString && parts.none { it.changed }) return Element(src.copyOfRange(at, end), end, false)
        return Element(build(src, at, headerEnd - lengthOctets(src, at), tag, universalString, parts), end, true)
    }

    /** The number of length octets of the element at [at] (to find where its identifier octets end). */
    private fun lengthOctets(src: ByteArray, at: Int): Int {
        var pos = at + 1
        if (src[at].toInt() and 0x1F == 0x1F) { while (src[pos].toInt() and 0x80 != 0) pos++; pos++ }
        val l0 = src[pos].toInt() and 0xFF
        return if (l0 < 0x80) 1 else 1 + (l0 and 0x7F)
    }

    /** Identifier octets from [at] to [idEnd], then a definite length and the parts (merged into one string when [merge]). */
    private fun build(src: ByteArray, at: Int, idEnd: Int, tag: Int, merge: Boolean, parts: List<Element>): ByteArray {
        val content: ByteArray
        val id: ByteArray
        if (merge) {
            val out = ByteSink()
            var unused = 0
            for ((i, part) in parts.withIndex()) {
                val inner = Der.parse(part.bytes)
                val c = inner.content
                if (tag == 3) {
                    if (c.isEmpty()) continue
                    if (i == parts.size - 1) unused = c[0].toInt() and 0xFF
                    out.write(c, 1, c.size - 1)
                } else out.write(c, 0, c.size)
            }
            content = if (tag == 3) byteArrayOf(unused.toByte()) + out.toByteArray() else out.toByteArray()
            id = byteArrayOf((src[at].toInt() and 0xDF).toByte()) + src.copyOfRange(at + 1, idEnd)
        } else {
            var total = 0
            for (part in parts) total += part.bytes.size
            content = ByteArray(total)
            var o = 0
            for (part in parts) { part.bytes.copyInto(content, o); o += part.bytes.size }
            id = src.copyOfRange(at, idEnd)
        }
        return id + encodeLength(content.size) + content
    }

    fun encodeLength(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        n < 0x10000 -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
        n < 0x1000000 -> byteArrayOf(0x83.toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
        else -> byteArrayOf(0x84.toByte(), (n shr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
    }

    private val STRING_TAGS = setOf(12, 18, 19, 20, 21, 22, 25, 26, 27, 28, 30)
}
