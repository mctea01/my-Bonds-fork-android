package diw.wallet.core.document.c2pa

import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.i18n.ct
import diw.wallet.core.document.c2pa.C2paBytes as B
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tstr
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * WARC (ISO 28500) with the store as the block of a last record of type c2pa-provenance and Content-Type
 * application/c2pa (C2PA 2.5 A.10), bound with a collection hash of every other record: entry uri is the record's
 * WARC-Record-ID without angle brackets, the hash is over the record's uncompressed bytes from its version line to the
 * two CRLF that end it, and records and entries must match one to one (14.12.5.3). Uncompressed files, per-record gzip
 * and whole-file gzip are read; the writer appends the record uncompressed, or as a stored gzip member to a gzip file.
 */
internal object C2paWarc {
    const val TYPE = "c2pa-provenance"

    /** The record type the reference c2pa-warc crate writes; accepted when reading. */
    private const val TYPE_RS = "c2paprovenance"

    /** The most one gzip member may decompress to. */
    /** What a gzip WARC may expand to, all members together: each member takes from the same budget. */
    private const val MAX_EXPANDED = 128L * 1024 * 1024

    /** A record: its headers, its uncompressed bytes, its block, and the stored bytes it takes up in the file. */
    class Record(val headers: Map<String, String>, val bytes: ByteArray, val blockStart: Int, val blockEnd: Int, val stored: C2paRange) {
        val id: String? get() = headers["warc-record-id"]?.trim()?.removePrefix("<")?.removeSuffix(">")
        val isC2pa: Boolean get() = headers["warc-type"]?.trim()?.lowercase().let { it == TYPE || it == TYPE_RS } &&
            headers["content-type"]?.trim()?.lowercase()?.substringBefore(';')?.trim() == "application/c2pa"
        val block: ByteArray get() = bytes.copyOfRange(blockStart, blockEnd)
    }

    class Archive(val records: List<Record>, val gzip: Boolean)

    private fun isGzip(b: ByteArray) = b.size > 18 && B.u8(b, 0) == 0x1F && B.u8(b, 1) == 0x8B

    fun isWarc(b: ByteArray): Boolean = when {
        B.at(b, 0, "WARC/1.") -> true
        isGzip(b) -> runCatching { B.at(C2paPlatform.gunzipMember(b, 0, MAX_EXPANDED).first, 0, "WARC/1.") }.getOrDefault(false)
        else -> false
    }

    /** The records of [data] (uncompressed); [stored] gives the stored range of a record from its offsets in [data]. */
    private fun records(data: ByteArray, stored: ((Int, Int) -> C2paRange)): List<Record> {
        val out = ArrayList<Record>()
        var pos = 0
        val crlf2 = "\r\n\r\n".encodeToByteArray()
        while (pos < data.size) {
            if (!B.at(data, pos, "WARC/")) C2paContainers.fail("WARC record at $pos")
            val headEnd = B.indexOf(data, crlf2, pos)
            if (headEnd < 0) C2paContainers.fail("WARC header at $pos")
            val lines = data.copyOfRange(pos, headEnd).decodeToString().split("\r\n")
            val headers = LinkedHashMap<String, String>()
            var last: String? = null
            for (line in lines.drop(1)) {
                if ((line.startsWith(" ") || line.startsWith("\t")) && last != null) { headers[last] = headers[last] + " " + line.trim(); continue }
                val colon = line.indexOf(':')
                if (colon <= 0) C2paContainers.fail("WARC header line")
                last = line.substring(0, colon).trim().lowercase()
                headers.putIfAbsent(last, line.substring(colon + 1).trim())
            }
            val length = headers["content-length"]?.trim()?.toLongOrNull() ?: C2paContainers.fail("WARC Content-Length")
            val blockStart = headEnd + 4
            val blockEnd = blockStart + length
            if (length < 0 || blockEnd + 4 > data.size || !B.at(data, blockEnd.toInt(), "\r\n\r\n")) C2paContainers.fail("WARC block length")
            val end = blockEnd.toInt() + 4
            out.add(Record(headers, data.copyOfRange(pos, end), blockStart - pos, blockEnd.toInt() - pos, stored(pos, end)))
            pos = end
        }
        return out
    }

    fun read(b: ByteArray): Archive {
        if (!isGzip(b)) return Archive(records(b) { s, e -> C2paRange(s.toLong(), (e - s).toLong()) }, false)
        val out = ArrayList<Record>()
        var off = 0
        var budget = MAX_EXPANDED
        while (off < b.size) {
            if (budget <= 0) C2paContainers.fail("WARC expands beyond ${MAX_EXPANDED / (1024 * 1024)} MB")
            val (data, next) = C2paPlatform.gunzipMember(b, off, budget)
            budget -= data.size
            // A member holds whole records (per-record or whole-file gzip): each takes up the member it is in.
            val member = C2paRange(off.toLong(), (next - off).toLong())
            out += records(data) { _, _ -> member }
            off = next
        }
        return Archive(out, true)
    }

    fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
        val r = read(b).records.filter { it.isC2pa }.singleOrNull() ?: return null
        return r.block to r.stored
    }

    /** [b] without its C2PA manifest record (a whole-file gzip member is recompressed without it). */
    fun strip(b: ByteArray): ByteArray {
        val a = runCatching { read(b) }.getOrElse { return b }
        val drop = a.records.filter { it.isC2pa }
        if (drop.isEmpty()) return b
        if (!a.gzip) {
            var out = b
            for (r in drop.sortedByDescending { it.stored.start }) out = B.splice(out, r.stored.start.toInt(), r.stored.length.toInt(), ByteArray(0))
            return out
        }
        // Members by their stored range: those with only C2PA records go, the others keep their records but the C2PA ones.
        val byMember = a.records.groupBy { it.stored }
        val parts = ArrayList<ByteArray>()
        for ((range, recs) in byMember.entries.sortedBy { it.key.start }) {
            val kept = recs.filter { !it.isC2pa }
            when {
                kept.size == recs.size -> parts += b.copyOfRange(range.start.toInt(), range.end.toInt())
                kept.isNotEmpty() -> parts += C2paPlatform.gzip(C2paCbor.concat(kept.map { it.bytes }))
            }
        }
        return C2paCbor.concat(parts)
    }

    /** The manifest record of [store]: a record ID derived from the archive, so the layout depends only on the store size. */
    private fun record(base: ByteArray, store: ByteArray): ByteArray {
        val h = DocCryptoUtil.hex(DocCrypto.digest("SHA-256", base)).lowercase()
        val uuid = "${h.substring(0, 8)}-${h.substring(8, 12)}-5${h.substring(13, 16)}-a${h.substring(17, 20)}-${h.substring(20, 32)}"
        val date = Instant.fromEpochSeconds(Clock.System.now().epochSeconds).toString()
        val head = "WARC/1.1\r\nWARC-Type: $TYPE\r\nWARC-Record-ID: <urn:uuid:$uuid>\r\nWARC-Date: $date\r\n" +
            "Content-Type: application/c2pa\r\nContent-Length: ${store.size}\r\n\r\n"
        return head.encodeToByteArray() + store + "\r\n\r\n".encodeToByteArray()
    }

    fun embed(base: ByteArray, store: ByteArray): C2paLayout {
        val a = runCatching { read(base) }.getOrElse { C2paContainers.fail("WARC: ${it.message}") }
        if (a.records.isEmpty()) C2paContainers.fail("WARC without records")
        val rec = record(base, store)
        val appended = if (a.gzip) C2paCrc.storedGzip(rec) else rec
        return C2paLayout(base + appended, C2paRange(base.size.toLong(), appended.size.toLong()))
    }

    /** The CBOR of c2pa.hash.collection.data over every record but the manifest record ([zero]: a placeholder). */
    fun assertionCbor(b: ByteArray, alg: String = "sha256", zero: Boolean = false): ByteArray {
        val jca = C2paManifests.jcaHash(alg)
        val size = DocCrypto.digest(jca, ByteArray(0)).size
        val uris = read(b).records.filter { !it.isC2pa }.map { r ->
            val id = r.id ?: throw IllegalArgumentException("WARC record without WARC-Record-ID")
            C2paCbor.map(listOf(
                "uri" to C2paCbor.tstr(id),
                "hash" to C2paCbor.bstr(if (zero) ByteArray(size) else DocCrypto.digest(jca, r.bytes)),
                "size" to C2paCbor.int(r.bytes.size.toLong()),
            ))
        }
        return C2paCbor.map(listOf("uris" to C2paCbor.array(uris), "alg" to C2paCbor.tstr(alg)))
    }

    /** True when the WARC-Record-IDs of the records but the manifest record are unique (a writer must not sign others). */
    fun uniqueIds(b: ByteArray): Boolean = read(b).records.filter { !it.isC2pa }.map { it.id }.let { ids -> ids.none { it == null } && ids.toSet().size == ids.size }

    /** Checks a collection hash over a WARC file (C2PA 14.12.5.1 and 14.12.5.3). */
    fun check(asset: ByteArray, d: DataItem, defaultAlg: String?, u: String): List<C2paStatus> {
        fun status(code: String, key: String, vararg args: Any?) = listOf(C2paStatus(code, u, false, ct(key, *args)))
        val listed = (d.getOrNullAny("uris") as? CborArray)?.items ?: return status("assertion.collectionHash.malformed", "core_c2pa_collection_malformed")
        val entries = listed.map { e ->
            val uri = (e.getOrNullAny("uri") as? Tstr)?.value ?: return status("assertion.collectionHash.malformed", "core_c2pa_collection_malformed")
            val hash = (e.getOrNullAny("hash") as? Bstr)?.value ?: return status("assertion.collectionHash.malformed", "core_c2pa_collection_malformed")
            uri to hash
        }
        if (entries.any { (uri, _) -> uri.split('/').any { it == "." || it == ".." } }) {
            return status("assertion.collectionHash.invalidURI", "core_c2pa_collection_uri", entries.first { (uri, _) -> uri.split('/').any { it == "." || it == ".." } }.first)
        }
        val alg = (d.getOrNullAny("alg") as? Tstr)?.value ?: defaultAlg ?: "sha256"
        val archive = runCatching { read(asset) }.getOrElse { return status("assertion.collectionHash.mismatch", "core_c2pa_warc_record", it.message ?: "WARC") }
        val records = archive.records.filter { !it.isC2pa }
        records.groupingBy { it.id }.eachCount().entries.firstOrNull { it.value > 1 || it.key == null }?.let {
            return status("assertion.collectionHash.mismatch", "core_c2pa_warc_duplicate", it.key ?: "-")
        }
        entries.groupingBy { it.first }.eachCount().entries.firstOrNull { it.value > 1 }?.let {
            return status("assertion.collectionHash.mismatch", "core_c2pa_warc_duplicate", it.key)
        }
        val byId = records.associateBy { it.id!! }
        val jca = C2paManifests.jcaHash(alg)
        for ((uri, hash) in entries) {
            val r = byId[uri] ?: return status("assertion.collectionHash.mismatch", "core_c2pa_warc_missing", uri)
            if (!DocCrypto.digest(jca, r.bytes).contentEquals(hash)) return status("assertion.collectionHash.mismatch", "core_c2pa_warc_mismatch", uri)
        }
        val names = entries.map { it.first }.toSet()
        records.firstOrNull { it.id !in names }?.let { return status("assertion.collectionHash.mismatch", "core_c2pa_warc_unlisted", it.id) }
        return listOf(C2paStatus("assertion.collectionHash.match", u, true))
    }
}
