package diw.wallet.core.document.c2pa

import diw.wallet.core.document.DocCrypto
import diw.wallet.core.i18n.ct
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tstr
import kotlin.io.encoding.Base64

/**
 * Append-only text files (C2PA 2.5 A.3.17): a chain of checkpoints, each a sentinel line after the segment it covers,
 * bound with a segment hash (c2pa.hash.segment) and linked to the previous checkpoint by the position and digest of
 * its sentinel line. Plain text uses -----BEGIN C2PA CHECKPOINT----- delimiters, JSON Lines a {"c2pa:checkpoint": ...}
 * object. The active checkpoint is the last sentinel line; the chain is validated back to the first (14.12.6). This
 * writer uses the inline form (a data: URI), so sentinelLength is absent.
 */
internal object C2paSegment {
    const val BEGIN = "-----BEGIN C2PA CHECKPOINT-----"
    const val END = "-----END C2PA CHECKPOINT-----"
    const val LABEL = "c2pa.hash.segment"
    private const val JSON_KEY = "c2pa:checkpoint"

    /** A sentinel line: where it starts and ends (after its line ending), its reference and whether it is the JSON form. */
    class Sentinel(val start: Int, val end: Int, val reference: String, val json: Boolean) {
        val length: Int get() = end - start
    }

    /** The sentinel on the line [start, end) of [t] (with its line ending), or null when the line is not one. */
    fun sentinel(t: String, start: Int, end: Int): Sentinel? {
        val line = t.substring(start, end).removeSuffix("\n").removeSuffix("\r")
        val trimmed = line.trim(' ', '\t')
        if (trimmed.startsWith(BEGIN) && trimmed.endsWith(END) && trimmed.length > BEGIN.length + END.length) {
            val ref = trimmed.substring(BEGIN.length, trimmed.length - END.length).trim(' ', '\t', '\n', '\r')
            return if (ref.isEmpty()) null else Sentinel(start, end, ref, false)
        }
        if (trimmed.startsWith("{") && trimmed.contains("\"$JSON_KEY\"")) {
            val text = runCatching { C2paText.bytes(trimmed).decodeToString(throwOnInvalidSequence = true) }.getOrNull() ?: return null
            val obj = runCatching { Json.parseToJsonElement(text) as? JsonObject }.getOrNull() ?: return null
            val ref = (obj[JSON_KEY] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim(' ', '\t', '\n', '\r') ?: return null
            return if (ref.isEmpty()) null else Sentinel(start, end, ref, true)
        }
        return null
    }

    fun has(b: ByteArray): Boolean =
        C2paBytes.indexOf(b, BEGIN.encodeToByteArray()) >= 0 || C2paBytes.indexOf(b, "\"$JSON_KEY\"".encodeToByteArray()) >= 0

    /** The last complete sentinel line of [b] (terminated by a line ending), scanning from the end; null when the last candidate is malformed. */
    fun last(b: ByteArray): Sentinel? {
        val t = C2paText.text(b)
        var end = t.length
        while (end > 0) {
            val nl = t.lastIndexOf('\n', end - 1)
            if (nl < 0) break
            val lineEnd = nl + 1
            val start = t.lastIndexOf('\n', nl - 1) + 1
            // The last candidate line decides: a malformed one means no manifest (14.5.2.5).
            val line = t.substring(start, lineEnd)
            if (line.contains(BEGIN) || line.contains("\"$JSON_KEY\"")) return sentinel(t, start, lineEnd)
            end = if (start == 0) 0 else start
            if (start == 0) break
        }
        return null
    }

    fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
        val s = last(b) ?: return null
        val store = C2paText.dataUri(s.reference) ?: return null
        return store to C2paRange(s.start.toLong(), s.length.toLong())
    }

    fun reference(b: ByteArray): String? = last(b)?.reference?.takeIf { C2paText.isUri(it) }

    fun cannotEmbed(b: ByteArray): String? = when {
        C2paText.bareCr(b) -> ct("core_c2pa_sidecar_text_cr")
        !C2paText.isUtf8(b) -> ct("core_c2pa_sidecar_text_encoding")
        else -> null
    }

    /** The file as the new checkpoint covers it: ending with a complete line (a line ending is added when missing). */
    fun base(asset: ByteArray): ByteArray {
        if (asset.isEmpty() || asset.last() == '\n'.code.toByte()) return asset
        return asset + C2paText.eol(C2paText.text(asset)).encodeToByteArray()
    }

    /** True when [mediaType] is JSON Lines. */
    fun jsonLines(mediaType: String?): Boolean =
        mediaType?.substringBefore(';')?.trim()?.lowercase() in setOf("application/jsonl", "application/x-ndjson", "application/jsonlines", "application/x-jsonlines", "application/json-seq")

    /** [base] with a sentinel line carrying [store] inline appended (the JSON form for JSON Lines). */
    fun embed(base: ByteArray, store: ByteArray, mediaType: String?): C2paLayout {
        cannotEmbed(base)?.let { C2paContainers.fail(it) }
        val t = C2paText.text(base)
        val json = jsonLines(mediaType) || last(base)?.json == true
        val ref = C2paText.DATA_URI + Base64.Default.encode(store)
        val line = (if (json) "{\"$JSON_KEY\":\"$ref\"}" else "$BEGIN $ref $END") + C2paText.eol(t)
        return C2paLayout(base + line.encodeToByteArray(), C2paRange(base.size.toLong(), line.length.toLong()))
    }

    /**
     * The segment hash of a new checkpoint over [base] (as [base] returns it): the segment from the end of the last
     * sentinel line (or the start of the file) to the end, linked to that sentinel line.
     */
    fun assertionCbor(base: ByteArray, alg: String = "sha256", zero: Boolean = false): ByteArray {
        val prev = last(base)
        val s = prev?.end ?: 0
        val jca = C2paManifests.jcaHash(alg)
        val size = DocCrypto.digest(jca, ByteArray(0)).size
        fun digest(from: Int, to: Int) = if (zero) ByteArray(size) else DocCrypto.digest(jca, base.copyOfRange(from, to))
        return C2paCbor.map(listOfNotNull(
            "version" to C2paCbor.int(1),
            "alg" to C2paCbor.tstr(alg),
            "hash" to C2paCbor.bstr(digest(s, base.size)),
            "segmentStart" to C2paCbor.int(s.toLong()),
            "segmentEnd" to C2paCbor.int(base.size.toLong()),
            prev?.let {
                "predecessorSentinel" to C2paCbor.map(listOf(
                    "start" to C2paCbor.int(it.start.toLong()),
                    "length" to C2paCbor.int(it.length.toLong()),
                    "hash" to C2paCbor.bstr(digest(it.start, it.end)),
                ))
            },
        ))
    }

    /** The fields of a segment hash assertion, or the reason it is malformed. */
    private class Fields(val alg: String, val hash: ByteArray, val start: Long, val end: Long, val sentinelLength: Long?, val pred: Triple<Long, Long, ByteArray>?)

    private fun fields(d: DataItem, defaultAlg: String?): Result<Fields> = runCatching {
        fun fail(): Nothing = throw IllegalArgumentException(ct("core_c2pa_segment_malformed"))
        if ((d.getOrNullAny("version") as? CborInt)?.asNumber != 1L) fail()
        val hash = (d.getOrNullAny("hash") as? Bstr)?.value ?: fail()
        val start = (d.getOrNullAny("segmentStart") as? CborInt)?.asNumber ?: fail()
        val end = (d.getOrNullAny("segmentEnd") as? CborInt)?.asNumber ?: fail()
        if (start < 0 || end < start) fail()
        val sl = d.getOrNullAny("sentinelLength")?.let { (it as? CborInt)?.asNumber ?: fail() }
        val pred = d.getOrNullAny("predecessorSentinel")?.let { p ->
            if (p !is CborMap) fail()
            val ps = (p.getOrNullAny("start") as? CborInt)?.asNumber ?: fail()
            val pl = (p.getOrNullAny("length") as? CborInt)?.asNumber ?: fail()
            val ph = (p.getOrNullAny("hash") as? Bstr)?.value ?: fail()
            if (ps < 0 || pl <= 0) fail()
            Triple(ps, pl, ph)
        }
        Fields((d.getOrNullAny("alg") as? Tstr)?.value ?: defaultAlg ?: "sha256", hash, start, end, sl, pred)
    }

    /**
     * Validates the segment hash [d] of the active checkpoint, whose sentinel line is [region] of [asset], and the chain
     * of earlier checkpoints (C2PA 14.12.6). The first status is the result.
     */
    fun check(asset: ByteArray, region: C2paRange?, d: DataItem, defaultAlg: String?, u: String): List<C2paStatus> {
        fun fail(code: String, key: String, vararg args: Any?) = listOf(C2paStatus(code, u, false, ct(key, *args)))
        if (region == null) return fail("assertion.segmentHash.malformed", "core_c2pa_segment_malformed")
        val t = C2paText.text(asset)
        var f = fields(d, defaultAlg).getOrElse { return listOf(C2paStatus("assertion.segmentHash.malformed", u, false, it.message)) }
        var sentinel = C2paRange(region.start, region.length)
        var count = 0
        while (true) {
            count++
            // The inline form carries no sentinelLength; this validator never fetches an external store.
            if (f.sentinelLength != null) return fail("assertion.segmentHash.malformed", "core_c2pa_segment_malformed")
            if (sentinel.start != f.end) return fail("assertion.segmentHash.mismatch", "core_c2pa_segment_position", count)
            val jca = C2paManifests.jcaHash(f.alg)
            if (f.end > asset.size || !DocCrypto.digest(jca, asset.copyOfRange(f.start.toInt(), f.end.toInt())).contentEquals(f.hash)) {
                return fail("assertion.segmentHash.mismatch", "core_c2pa_segment_mismatch", count)
            }
            if (count == 1 && sentinel.end != asset.size.toLong()) return fail("assertion.segmentHash.partialCoverage", "core_c2pa_segment_coverage_end")
            val p = f.pred
            if (p == null) {
                if (f.start != 0L) return fail("assertion.segmentHash.partialCoverage", "core_c2pa_segment_coverage", count)
                break
            }
            if (f.start != p.first + p.second) return fail("assertion.segmentHash.partialCoverage", "core_c2pa_segment_coverage", count)
            if (p.first + p.second > sentinel.start) return fail("assertion.segmentHash.malformed", "core_c2pa_segment_malformed")
            val pb = asset.copyOfRange(p.first.toInt(), (p.first + p.second).toInt())
            if (!DocCrypto.digest(jca, pb).contentEquals(p.third)) return fail("assertion.segmentHash.predecessorMismatch", "core_c2pa_segment_predecessor", count + 1)
            val prev = sentinel(t, p.first.toInt(), (p.first + p.second).toInt())
                ?: return fail("assertion.segmentHash.predecessorMismatch", "core_c2pa_segment_predecessor", count + 1)
            val store = C2paText.dataUri(prev.reference)
            if (store == null) {
                // Content before this predecessor is covered only by the external manifest, which is not fetched: the
                // checked part is not the whole file (C2PA 14.5.3, offline).
                return listOf(
                    C2paStatus("assertion.segmentHash.notChecked", u, false, ct("core_c2pa_segment_unchecked", count, p.first + p.second)),
                    C2paStatus("manifest.inaccessible", u, false, ct("core_c2pa_segment_external", count + 1), informational = true),
                )
            }
            val m = C2paManifests.activeOf(store) ?: return fail("assertion.segmentHash.predecessorMismatch", "core_c2pa_segment_predecessor", count + 1)
            val box = C2paManifests.signedAssertions(m).firstOrNull { it.label?.substringBefore("__") == LABEL }
                ?: return fail("assertion.segmentHash.malformed", "core_c2pa_segment_malformed")
            val pd = runCatching { Cbor.decode(box.content("cbor") ?: throw IllegalArgumentException()) }.getOrNull()
                ?: return fail("assertion.segmentHash.malformed", "core_c2pa_segment_malformed")
            f = fields(pd, m.algorithm).getOrElse { return listOf(C2paStatus("assertion.segmentHash.malformed", u, false, it.message)) }
            sentinel = C2paRange(p.first, p.second)
        }
        return listOf(C2paStatus("assertion.segmentHash.match", u, true, ct("core_c2pa_segment_chain", count)))
    }
}
