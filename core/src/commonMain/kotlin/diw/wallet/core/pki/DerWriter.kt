package diw.wallet.core.pki

import diw.wallet.core.util.ByteSink
import kotlin.time.Instant

/**
 * DER encoding (X.690) of the structures the signing code writes: CMS SignedData, attributes, OCSP requests and
 * certificates. Values given as already encoded elements are copied as they are, so a certificate or a time-stamp
 * token keeps the bytes its issuer signed.
 */
object DerWriter {
    val NULL: ByteArray = byteArrayOf(0x05, 0x00)

    /** One element: the identifier octet [tag], the definite length and [content]. */
    fun tlv(tag: Int, content: ByteArray): ByteArray {
        val length = Ber.encodeLength(content.size)
        val out = ByteArray(1 + length.size + content.size)
        out[0] = tag.toByte()
        length.copyInto(out, 1)
        content.copyInto(out, 1 + length.size)
        return out
    }

    /** The elements one after another (the content of a SEQUENCE or of a tagged element). */
    fun concat(parts: List<ByteArray>): ByteArray {
        val out = ByteSink(parts.sumOf { it.size } + 16)
        parts.forEach { out.write(it) }
        return out.toByteArray()
    }

    fun sequence(vararg parts: ByteArray): ByteArray = tlv(0x30, concat(parts.toList()))

    fun sequenceOf(parts: List<ByteArray>): ByteArray = tlv(0x30, concat(parts))

    /** A SET OF with its elements in DER order (X.690 11.6: ascending encodings, the shorter one padded with zeros). */
    fun setOf(parts: List<ByteArray>): ByteArray = tlv(0x31, sortedContent(parts))

    fun set(vararg parts: ByteArray): ByteArray = setOf(parts.toList())

    /** The elements of a SET OF in DER order, concatenated, for an IMPLICIT tag of the caller's choice. */
    fun sortedContent(parts: List<ByteArray>): ByteArray = concat(parts.sortedWith(::compareEncodings))

    private fun compareEncodings(a: ByteArray, b: ByteArray): Int {
        val n = maxOf(a.size, b.size)
        for (i in 0 until n) {
            val x = if (i < a.size) a[i].toInt() and 0xFF else 0
            val y = if (i < b.size) b[i].toInt() and 0xFF else 0
            if (x != y) return x - y
        }
        return a.size - b.size
    }

    /** A context-specific constructed tag [n] around [content] (EXPLICIT tagging, or IMPLICIT over a constructed type). */
    fun context(n: Int, content: ByteArray): ByteArray = tlv(0xA0 or n, content)

    /** A context-specific primitive tag [n] around [content] (IMPLICIT over a primitive type). */
    fun contextPrimitive(n: Int, content: ByteArray): ByteArray = tlv(0x80 or n, content)

    fun oid(dotted: String): ByteArray {
        val parts = dotted.split('.').map { it.toLong() }
        require(parts.size >= 2) { "OID needs two arcs: $dotted" }
        val body = ByteSink()
        fun base128(v: Long) {
            val groups = ArrayList<Int>()
            var x = v
            do { groups.add((x and 0x7F).toInt()); x = x shr 7 } while (x > 0)
            for (i in groups.indices.reversed()) body.write(groups[i] or if (i > 0) 0x80 else 0)
        }
        base128(parts[0] * 40 + parts[1])
        parts.drop(2).forEach(::base128)
        return tlv(0x06, body.toByteArray())
    }

    /** An INTEGER whose value is the unsigned big-endian [magnitude] (minimal octets, a zero octet before a high bit). */
    fun integer(magnitude: ByteArray): ByteArray {
        var start = 0
        while (start < magnitude.size - 1 && magnitude[start].toInt() == 0) start++
        val v = if (magnitude.isEmpty()) byteArrayOf(0) else magnitude.copyOfRange(start, magnitude.size)
        return tlv(0x02, if (v[0] < 0) byteArrayOf(0) + v else v)
    }

    fun integer(value: Long): ByteArray {
        require(value >= 0) { "Negative INTEGER" }
        val bytes = ByteArray(8) { (value ushr (56 - 8 * it)).toByte() }
        return integer(bytes)
    }

    /** An INTEGER from content octets as they were read (a certificate serial number), unchanged. */
    fun integerContent(content: ByteArray): ByteArray = tlv(0x02, content)

    fun octetString(value: ByteArray): ByteArray = tlv(0x04, value)

    fun bitString(value: ByteArray, unusedBits: Int = 0): ByteArray = tlv(0x03, byteArrayOf(unusedBits.toByte()) + value)

    fun boolean(value: Boolean): ByteArray = byteArrayOf(0x01, 0x01, if (value) 0xFF.toByte() else 0)

    fun utf8(value: String): ByteArray = tlv(0x0C, value.encodeToByteArray())

    /** AlgorithmIdentifier: the OID and the parameters as encoded (none when null). */
    fun algorithm(oid: String, params: ByteArray? = null): ByteArray = tlv(0x30, oid(oid) + (params ?: ByteArray(0)))

    /** Time (RFC 5280 4.1.2.5, RFC 5652 11.3): UTCTime from 1950 to 2049, GeneralizedTime otherwise, in whole seconds. */
    fun time(at: Instant): ByteArray {
        val c = civil(at.epochSeconds)
        return if (c[0] in 1950..2049) utcTime(at) else generalizedTime(at)
    }

    fun utcTime(at: Instant): ByteArray {
        val c = civil(at.epochSeconds)
        val text = two(c[0] % 100) + two(c[1]) + two(c[2]) + two(c[3]) + two(c[4]) + two(c[5]) + "Z"
        return tlv(0x17, text.encodeToByteArray())
    }

    fun generalizedTime(at: Instant): ByteArray {
        val c = civil(at.epochSeconds)
        val text = c[0].toString().padStart(4, '0') + two(c[1]) + two(c[2]) + two(c[3]) + two(c[4]) + two(c[5]) + "Z"
        return tlv(0x18, text.encodeToByteArray())
    }

    private fun two(v: Int) = v.toString().padStart(2, '0')

    /** Year, month, day, hour, minute and second (UTC) of [epochSeconds], by the civil-from-days algorithm. */
    private fun civil(epochSeconds: Long): IntArray {
        val days = Math.floorDiv(epochSeconds, 86_400L)
        val secs = Math.floorMod(epochSeconds, 86_400L).toInt()
        val z = days + 719_468
        val era = Math.floorDiv(z, 146_097L)
        val doe = (z - era * 146_097).toInt()
        val yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365
        val doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        val mp = (5 * doy + 2) / 153
        val d = doy - (153 * mp + 2) / 5 + 1
        val m = if (mp < 10) mp + 3 else mp - 9
        val y = (yoe + era * 400 + if (m <= 2) 1 else 0).toInt()
        return intArrayOf(y, m, d, secs / 3600, secs / 60 % 60, secs % 60)
    }

    private object Math {
        fun floorDiv(a: Long, b: Long): Long { val q = a / b; return if ((a % b != 0L) && ((a < 0) != (b < 0))) q - 1 else q }
        fun floorMod(a: Long, b: Long): Long = a - floorDiv(a, b) * b
    }
}
