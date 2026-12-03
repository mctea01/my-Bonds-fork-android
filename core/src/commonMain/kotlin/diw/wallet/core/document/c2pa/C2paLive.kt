package diw.wallet.core.document.c2pa

import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.document.sign.Timestamper
import diw.wallet.core.i18n.ct
import diw.wallet.core.document.c2pa.C2paBytes as B
import kotlinx.serialization.Serializable
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cose.CoseKey
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcSignature
import kotlin.time.Instant

/** One part of a live media stream as validated: the initialization segment (index 0) or a media segment (1, 2...). */
@Serializable
data class C2paLivePart(
    val index: Int,
    val init: Boolean,
    val sequenceNumber: Long? = null,
    /** The manifest identifier the part is bound to: its own manifest box, or the one its verifiable segment info names. */
    val manifestId: String? = null,
    /** How the part is bound: "manifest" (its own C2PA Manifest Box), "vsi" (verifiable segment info in an emsg box). */
    val methods: List<String> = emptyList(),
    val signer: String? = null,
    val statuses: List<C2paStatus> = emptyList(),
) {
    val failed: Boolean get() = statuses.any { it.failsIntegrity }
}

/** A live media stream (C2PA 2.5 chapter 15): its stream identifier, the methods used and every part's result. */
@Serializable
data class C2paLiveInfo(
    val streamId: String?,
    val methods: List<String>,
    /** Session keys that passed their checks and were used for the verifiable segment info. */
    val sessionKeys: Int,
    val parts: List<C2paLivePart>,
    /** manifestUri of segments whose session key was missing, not retrieved because retrieval was not asked for. */
    val manifestUris: List<String> = emptyList(),
    /** True when the manifests at manifestUri were retrieved on request. */
    val retrieved: Boolean = false,
) {
    val failedParts: Int get() = parts.count { it.failed }
}

/** How a live stream is signed: a manifest box in each segment, verifiable segment info with session keys, or both. */
enum class C2paLiveMethod { MANIFEST, VSI, BOTH }

/**
 * C2PA 2.5 live media (chapter 15, the session keys assertion of 16.7.3 and the livevideo codes of appendix D) for
 * ISO BMFF streams: an initialization segment followed by media segments, kept as separate files or one after the
 * other in one file. Each media segment is bound either by a C2PA Manifest Box of its own (c2pa.hash.bmff.v3 over the
 * segment without a Merkle tree, and a c2pa.livevideo.segment assertion chained by c2pa.manifestId) or by verifiable
 * segment info: a COSE_Sign1 signed with a session key, carried in an emsg box, whose session keys come from the
 * initialization segment's manifest and are bound to its signer by signerBinding. E-RTMP carriage is a streaming
 * protocol, not a file, and is not read.
 */
object C2paLive {
    const val SEGMENT_LABEL = "c2pa.livevideo.segment"
    const val SESSION_KEYS_LABEL = "c2pa.session-keys"
    const val VSI_SCHEME = "urn:c2pa:verifiable-segment-info"
    const val MANIFEST_ID = "c2pa.manifestId"
    const val METHOD_MANIFEST = "manifest"
    const val METHOD_VSI = "vsi"

    /**
     * Where the scheme_id_uri of a version 0 emsg box starts (box header and full box fields): the offset of the data
     * map of the emsg exclusion. The specification's text gives 0, which matches no emsg box; c2pa-rs writes 12, and a
     * map with 0 is read as this position.
     */
    const val VSI_SCHEME_OFFSET = 12L

    /** The exclusion of the verifiable segment info emsg boxes from a segment's BMFF hash (C2PA 15.5.1). */
    val VSI_EXCLUSION = C2paBmff.Exclusion("/emsg", data = listOf(C2paBmff.DataMatch(VSI_SCHEME_OFFSET, VSI_SCHEME.encodeToByteArray())))

    /** Boxes that may lead a media segment before its first moof. */
    private val LEADING = setOf("styp", "emsg", "prft", "sidx", "ssix", "uuid")
    private const val NTP_UNIX = 2208988800L

    // ---------------------------------------------------------------- stream structure

    /** An initialization segment (null when the stream has none) and the media segments, as their own bytes. */
    class Stream(val init: ByteArray?, val segments: List<ByteArray>) {
        fun bytes(): ByteArray = C2paCbor.concat(listOfNotNull(init) + segments)
    }

    /**
     * The parts of a fragmented BMFF file: what comes before the first media segment (ftyp, the C2PA box and moov) and
     * each media segment, which starts at its styp or, in a stream without styp, at the boxes leading a moof after the
     * previous mdat. Null for a file without a moof.
     */
    fun split(b: ByteArray): Stream? {
        if (!C2paBmff.isBmff(b)) return null
        val top = runCatching { C2paBmff.topLevel(b) }.getOrNull() ?: return null
        val firstMoof = top.indexOfFirst { it.type == "moof" }
        if (firstMoof < 0) return null
        val moov = top.indexOfFirst { it.type == "moov" }
        if (moov > firstMoof) return null
        var start = firstMoof
        while (start - 1 > moov && top[start - 1].type in LEADING) start--
        if (moov < 0) start = 0
        val styp = top.drop(start).any { it.type == "styp" }
        val starts = arrayListOf(start)
        var moof = false
        var mdat = false
        for (k in start until top.size) {
            val t = top[k].type
            if (k > start && styp && t == "styp" && moof) {
                // Boxes right before a styp (an emsg written ahead of it, as c2pa-rs does) belong to its segment.
                var from = k
                while (from - 1 > starts.last() && top[from - 1].type in LEADING && top[from - 1].type != "styp") from--
                starts += from; moof = false; mdat = false
            } else if (k > start && !styp && mdat && (t in LEADING || t == "moof")) {
                starts += k; moof = false; mdat = false
            }
            if (t == "moof") moof = true
            if (t == "mdat" && moof) mdat = true
        }
        val init = if (moov >= 0) b.copyOfRange(0, top[start].start.toInt()) else null
        val segments = starts.indices.map { i ->
            val from = top[starts[i]].start.toInt()
            val to = if (i + 1 < starts.size) top[starts[i + 1]].start.toInt() else b.size
            b.copyOfRange(from, to)
        }
        return Stream(init, segments)
    }

    /** Whether any media segment carries a C2PA Manifest Box or verifiable segment info (a stream to validate as live). */
    fun isLive(s: Stream): Boolean = s.segments.any { hasManifestBox(it) || vsiBoxes(it).isNotEmpty() }

    /**
     * Separate files of one stream in order: the initialization segment (a file with moov and no moof) first, then
     * the media segments by sequence number, the order they were given in when they have none. Null unless there are
     * at least two files, at most one initialization segment, and every other file is a media segment.
     */
    fun assemble(files: List<ByteArray>): Stream? {
        if (files.size < 2 || files.any { !C2paBmff.isBmff(it) }) return null
        val tops = files.map { runCatching { C2paBmff.topLevel(it) }.getOrNull() ?: return null }
        val inits = files.indices.filter { i -> tops[i].any { it.type == "moov" } && tops[i].none { it.type == "moof" } }
        if (inits.size > 1) return null
        val segs = files.indices.filter { it !in inits }
        if (segs.isEmpty() || segs.any { i -> tops[i].none { it.type == "moof" } || tops[i].any { it.type == "moov" } }) return null
        val ordered = if (segs.all { sequenceNumber(files[it]) != null }) segs.sortedBy { sequenceNumber(files[it]) } else segs
        val s = Stream(inits.firstOrNull()?.let { files[it] }, ordered.map { files[it] })
        return s.takeIf { isLive(it) || it.init?.let { i -> sessionKeysIn(i) } == true }
    }

    private fun sessionKeysIn(init: ByteArray): Boolean = runCatching {
        C2paManifests.read(init)?.active?.let { m -> C2paManifests.signedAssertions(m).any { it.label?.substringBefore("__") == SESSION_KEYS_LABEL } }
    }.getOrNull() == true

    private fun hasManifestBox(b: ByteArray): Boolean = runCatching { C2paBmff.c2paBoxes(b).any { it.purpose == "manifest" } }.getOrDefault(false)

    /** The sequence_number of the first moof's mfhd. */
    fun sequenceNumber(b: ByteArray): Long? = runCatching {
        val mfhd = C2paBmff.select(C2paBmff.tree(b), "/moof/mfhd").firstOrNull() ?: return null
        B.u32(b, (mfhd.start + mfhd.header + 4).toInt())
    }.getOrNull()

    /** The wall-clock time of a producer reference time box (prft), in epoch seconds. */
    fun producerTime(b: ByteArray): Long? = runCatching {
        val prft = C2paBmff.topLevel(b).firstOrNull { it.type == "prft" } ?: return null
        val ntp = B.u64(b, (prft.start + prft.header + 8).toInt())
        (ntp ushr 32) - NTP_UNIX
    }.getOrNull()

    /** The timescale of the first track of an initialization segment (mdhd). */
    fun timescale(init: ByteArray): Long? = runCatching {
        val mdhd = C2paBmff.select(C2paBmff.tree(init), "/moov/trak/mdia/mdhd").firstOrNull() ?: return null
        val at = (mdhd.start + mdhd.header + 4).toInt()
        B.u32(init, if (mdhd.version == 1) at + 16 else at + 8)
    }.getOrNull()

    /** The duration of a media segment in its track's timescale: the samples of the first track fragment of each moof. */
    fun duration(seg: ByteArray): Long = runCatching {
        var total = 0L
        for (traf in C2paBmff.select(C2paBmff.tree(seg), "/moof/traf[1]")) {
            val tfhd = traf.children.firstOrNull { it.type == "tfhd" } ?: continue
            val tf = tfhd.flags ?: 0
            var p = (tfhd.start + tfhd.header + 8).toInt()
            if (tf and 0x01 != 0) p += 8
            if (tf and 0x02 != 0) p += 4
            val default = if (tf and 0x08 != 0) B.u32(seg, p) else 0L
            for (trun in traf.children.filter { it.type == "trun" }) {
                val f = trun.flags ?: 0
                val at = (trun.start + trun.header + 4).toInt()
                val count = B.u32(seg, at)
                var q = at + 4
                if (f and 0x01 != 0) q += 4
                if (f and 0x04 != 0) q += 4
                if (f and 0x100 == 0) { total += default * count; continue }
                val per = 4 * listOf(0x100, 0x200, 0x400, 0x800).count { f and it != 0 }
                for (k in 0 until count) total += B.u32(seg, (q + k * per).toInt())
            }
        }
        total
    }.getOrDefault(0L)

    /** An emsg box (ISO 23009-1 5.10.3.3, version 0 or 1). */
    class Emsg(val start: Long, val version: Int, val scheme: String, val value: String, val timescale: Long, val time: Long, val duration: Long, val id: Long, val data: ByteArray)

    /** The top-level emsg boxes of [b] whose scheme_id_uri is that of verifiable segment info. */
    fun vsiBoxes(b: ByteArray): List<Emsg> = runCatching {
        C2paBmff.topLevel(b).filter { it.type == "emsg" }.mapNotNull { box -> runCatching { emsg(b, box) }.getOrNull() }.filter { it.scheme == VSI_SCHEME }
    }.getOrDefault(emptyList())

    private fun emsg(b: ByteArray, box: C2paBmff.Box): Emsg {
        val end = box.end.toInt()
        var p = (box.start + box.header).toInt()
        val version = B.u8(b, p)
        p += 4
        fun cstr(): String {
            val z = (p until end).firstOrNull { b[it] == 0.toByte() } ?: throw IllegalArgumentException("emsg string")
            return b.copyOfRange(p, z).decodeToString().also { p = z + 1 }
        }
        fun u32(): Long = B.u32(b, p).also { p += 4 }
        return if (version == 0) {
            val scheme = cstr(); val value = cstr()
            val ts = u32(); val delta = u32(); val dur = u32(); val id = u32()
            Emsg(box.start, 0, scheme, value, ts, delta, dur, id, b.copyOfRange(p, end))
        } else {
            val ts = u32(); val time = B.u64(b, p).also { p += 8 }; val dur = u32(); val id = u32()
            val scheme = cstr(); val value = cstr()
            Emsg(box.start, version, scheme, value, ts, time, dur, id, b.copyOfRange(p, end))
        }
    }

    // ---------------------------------------------------------------- session keys and verifiable segment info

    /** A session key (C2PA 16.7.3): the COSE_Key, its identifier and limits, and the manifest that delivered it. */
    class SessionKey(val kid: ByteArray, val key: DataItem, val minSequence: Long, val createdAt: Instant, val validity: Long, val binding: DataItem, val manifestId: String) {
        val expires: Instant get() = Instant.fromEpochSeconds(createdAt.epochSeconds + validity)
    }

    /** The keys of a session keys assertion, each with a reason when it is malformed. */
    fun sessionKeys(cbor: ByteArray, manifestId: String): List<Pair<SessionKey?, String?>> {
        val d = runCatching { Cbor.decode(cbor) }.getOrNull() ?: return listOf(null to "CBOR")
        val keys = (d.getOrNullAny("keys") as? CborArray)?.items ?: return listOf(null to "keys")
        if (keys.isEmpty()) return listOf(null to "keys")
        return keys.map { k ->
            val key = k.getOrNullAny("key") as? CborMap ?: return@map null to "key"
            val kid = when (val x = key.items.entries.firstOrNull { (l, _) -> (l as? CborInt)?.asNumber == 2L }?.value) {
                is Bstr -> x.value
                is Tstr -> x.value.encodeToByteArray()
                else -> return@map null to "kid"
            }
            val min = (k.getOrNullAny("minSequenceNumber") as? CborInt)?.asNumber?.takeIf { it >= 0 } ?: return@map null to "minSequenceNumber"
            val created = when (val c = k.getOrNullAny("createdAt")) {
                is Tagged -> (c.taggedItem as? Tstr)?.value?.takeIf { c.tagNumber == 0L }
                is Tstr -> c.value
                else -> null
            }?.let { runCatching { Instant.parse(it) }.getOrNull() } ?: return@map null to "createdAt"
            val validity = (k.getOrNullAny("validityPeriod") as? CborInt)?.asNumber?.takeIf { it > 0 } ?: return@map null to "validityPeriod"
            val binding = k.getOrNullAny("signerBinding")?.takeIf { it is Tagged && it.tagNumber == 18L } ?: return@map null to "signerBinding"
            SessionKey(kid, key, min, created, validity, binding, manifestId) to null
        }
    }

    /** Whether [k]'s signerBinding is its signature over the signer's end-entity certificate as a CBOR byte string. */
    suspend fun signerBindingValid(k: SessionKey, signerCert: ByteArray): Boolean {
        val a = ((k.binding as? Tagged)?.taggedItem as? CborArray)?.items ?: return false
        if (a.size != 4) return false
        val prot = (a[0] as? Bstr)?.value ?: return false
        val alg = protectedAlg(prot) ?: return false
        val sig = (a[3] as? Bstr)?.value ?: return false
        return verify(k.key, alg, C2paManifests.toBeSigned(prot, C2paCbor.bstr(signerCert)), sig)
    }

    private fun protectedAlg(prot: ByteArray): Int? = runCatching {
        (Cbor.decode(prot) as CborMap).items.entries.firstOrNull { (l, _) -> (l as? CborInt)?.asNumber == 1L }?.value?.let { (it as CborInt).asNumber.toInt() }
    }.getOrNull()

    /** Verifies a COSE signature with the public key of a COSE_Key: ECDSA on P-256, P-384, P-521 (ES and ESP) or EdDSA. */
    suspend fun verify(key: DataItem, alg: Int, toBeSigned: ByteArray, signature: ByteArray): Boolean = try {
        val pub = CoseKey.fromDataItem(key).ecPublicKey
        val algorithm = when (alg) {
            -7, -9 -> Algorithm.ES256.takeIf { pub.curve == EcCurve.P256 }
            -35, -51 -> Algorithm.ES384.takeIf { pub.curve == EcCurve.P384 }
            -36, -52 -> Algorithm.ES512.takeIf { pub.curve == EcCurve.P521 }
            -8, -19 -> Algorithm.EDDSA.takeIf { pub.curve == EcCurve.ED25519 }
            else -> null
        }
        if (algorithm == null) false else {
            Crypto.checkSignature(pub, toBeSigned, algorithm, EcSignature.fromCoseEncoded(signature))
            true
        }
    } catch (e: Exception) {
        if (e is kotlin.coroutines.cancellation.CancellationException) throw e
        false
    }

    /** Verifiable segment info: the COSE_Sign1 with its claimed time of signing and key identifier, and the segment-info-map. */
    class Vsi(
        val protectedBytes: ByteArray,
        val alg: Int?,
        val iat: Long?,
        val kid: ByteArray?,
        val payload: ByteArray,
        val signature: ByteArray,
        val sequenceNumber: Long,
        val bmffHash: DataItem,
        val manifestId: String,
        /** Where the manifest of the session keys can be retrieved (a hashed_ext_uri), when the segment says. */
        val manifestUri: C2paExternalRef?,
    )

    /**
     * Reads the COSE_Sign1_Tagged of verifiable segment info. The claimed time of signing is the protected header
     * "iat" (as c2pa-rs writes it) or the iat claim (6) of a CWT claims header (15, RFC 9597).
     */
    fun vsi(message: ByteArray): Vsi {
        val item = Cbor.decode(message)
        require(item is Tagged && item.tagNumber == 18L) { "not a COSE_Sign1_Tagged" }
        val a = (item.taggedItem as CborArray).items
        require(a.size == 4) { "COSE_Sign1" }
        val prot = (a[0] as Bstr).value
        val p = if (prot.isEmpty()) null else Cbor.decode(prot) as CborMap
        fun header(m: CborMap?, n: Long?, name: String?): DataItem? = m?.items?.entries?.firstOrNull { (k, _) ->
            (n != null && (k as? CborInt)?.asNumber == n) || (name != null && (k as? Tstr)?.value == name)
        }?.value
        val alg = (header(p, 1, null) as? CborInt)?.asNumber?.toInt()
        val iat = (header(p, null, "iat") as? CborInt)?.asNumber
            ?: (header(p, 15, null) as? CborMap)?.items?.entries?.firstOrNull { (k, _) -> (k as? CborInt)?.asNumber == 6L }?.value?.let { (it as? CborInt)?.asNumber }
        val kid = (header(a[1] as? CborMap, 4, null) as? Bstr)?.value
        val payload = (a[2] as? Bstr)?.value ?: throw IllegalArgumentException("detached payload")
        val map = Cbor.decode(payload)
        val seq = (map.getOrNullAny("sequenceNumber") as? CborInt)?.asNumber?.takeIf { it >= 0 } ?: throw IllegalArgumentException("sequenceNumber")
        val hash = map.getOrNullAny("bmffHash") as? CborMap ?: throw IllegalArgumentException("bmffHash")
        val id = (map.getOrNullAny("manifestId") as? Tstr)?.value ?: throw IllegalArgumentException("manifestId")
        val uri = C2paExternal.manifestUri(map.getOrNullAny("manifestUri"), id)
        return Vsi(prot, alg, iat, kid, payload, (a[3] as Bstr).value, seq, hash, id, uri)
    }

    // ---------------------------------------------------------------- validation (C2PA 15.8)

    /** The general validation of a part's active manifest (chapter 14), made by the caller with the trust lists. */
    class ManifestCheck(val store: C2paStore, val manifest: C2paManifest, val statuses: List<C2paStatus>, val signer: String?) {
        val valid: Boolean get() = statuses.none { it.failsIntegrity }
        val credentialValid: Boolean get() = statuses.none { it.code == "signingCredential.invalid" || it.code == "signingCredential.revoked" }
        val signerCert: ByteArray? get() = manifest.cose?.chain?.firstOrNull()
    }

    /** The codes of a part's manifest worth repeating on the part: the claim signature, the credential and the binding. */
    private val SUMMARY = listOf("claimSignature.", "signingCredential.", "assertion.bmffHash.", "timeStamp.validated")

    /**
     * Validates the parts of one stream in order (C2PA 15.8): call [init] for the initialization segment, then
     * [segment] for each media segment, and [info] for the result. [now] is the validation time, used for session
     * key validity when a segment states no claimed time of signing and has no producer reference time.
     */
    class Validator(
        private val now: Instant,
        /**
         * Retrieves and validates the manifest a segment's manifestUri names (C2PA 15.5.5), when the user allowed
         * retrieval: the manifest check (null when it could not be obtained) and the retrieval's own status codes.
         */
        private val remote: (suspend (C2paExternalRef) -> Pair<ManifestCheck?, List<C2paStatus>>)? = null,
    ) {
        private val tried = HashSet<String>()
        private val pending = LinkedHashSet<String>()
        private val parts = ArrayList<C2paLivePart>()
        private val methods = LinkedHashSet<String>()
        private val keys = LinkedHashMap<String, SessionKey>()
        private var previousSeq: Long? = null
        private var previousManifest: String? = null
        private var previousIsInit = false
        private var streamId: String? = null
        private var activeManifest: String? = null

        fun info(): C2paLiveInfo = C2paLiveInfo(streamId, methods.toList(), keys.size, parts.toList(), pending.toList(), remote != null && tried.isNotEmpty())

        suspend fun init(bytes: ByteArray, m: ManifestCheck?): C2paLivePart {
            val out = ArrayList<C2paStatus>()
            val top = runCatching { C2paBmff.topLevel(bytes) }.getOrDefault(emptyList())
            if (top.any { it.type == "mdat" }) out += fail("livevideo.init.invalid", ct("core_c2pa_live_init_mdat"))
            if (m == null) {
                out += fail("livevideo.init.invalid", ct(if (hasManifestBox(bytes)) "core_c2pa_live_unreadable" else "core_c2pa_live_init_no_manifest"))
            } else {
                out += summary(m)
                if (!m.valid) out += fail("livevideo.manifest.invalid", firstFailure(m))
                if (moovExcluded(bytes, m.manifest)) out += fail("livevideo.init.invalid", ct("core_c2pa_live_init_moov"))
                if (m.valid) {
                    activeManifest = m.manifest.label
                    previousManifest = m.manifest.label
                    previousIsInit = true
                }
                out += loadKeys(m, null)
            }
            return C2paLivePart(0, true, null, m?.manifest?.label, if (m != null) listOf(METHOD_MANIFEST) else emptyList(), m?.signer, out).also { parts += it }
        }

        suspend fun segment(index: Int, bytes: ByteArray, m: ManifestCheck?): C2paLivePart {
            val out = ArrayList<C2paStatus>()
            val boxed = m != null || hasManifestBox(bytes)
            val emsgs = vsiBoxes(bytes)
            val used = ArrayList<String>()
            var seq: Long? = null
            var assertionSeq: Long? = null
            var segStream: String? = null
            if (!boxed && emsgs.isEmpty()) {
                out += fail("livevideo.segment.invalid", ct("core_c2pa_live_unbound"))
                return C2paLivePart(index, false, sequenceNumber(bytes), null, emptyList(), null, out).also { parts += it }
            }
            if (boxed) {
                used += METHOD_MANIFEST
                if (m == null) out += fail("livevideo.manifest.invalid", ct("core_c2pa_live_unreadable"))
                else {
                    out += summary(m)
                    if (!m.valid) out += fail("livevideo.manifest.invalid", firstFailure(m))
                    val data = assertionData(m.manifest, SEGMENT_LABEL)
                    if (data != null) {
                        val a = runCatching { Cbor.decode(data) }.getOrNull()
                        assertionSeq = (a?.getOrNullAny("sequenceNumber") as? CborInt)?.asNumber?.takeIf { it >= 0 }
                        segStream = (a?.getOrNullAny("streamId") as? Tstr)?.value
                        if (assertionSeq == null || segStream == null) out += fail("livevideo.assertion.invalid", ct("core_c2pa_live_assertion_malformed"))
                        else out += segmentRules(a!!, assertionSeq, segStream)
                    } else if (emsgs.isEmpty()) {
                        // The per-segment method requires the live media segment assertion (C2PA 15.4.1, 15.4.2); without
                        // it and without verifiable segment info nothing ties the segment to this stream or its order.
                        out += fail("livevideo.assertion.invalid", ct("core_c2pa_live_assertion_missing"))
                    }
                    bindingProblem(m.manifest)?.let { out += fail("livevideo.assertion.invalid", it) }
                    if (m.valid) activeManifest = m.manifest.label
                    seq = assertionSeq
                }
            }
            if (emsgs.isNotEmpty()) {
                used += METHOD_VSI
                val own = m?.takeIf { it.valid }?.manifest?.label
                val tries = emsgs.map { e -> checkVsi(e, bytes, own, assertionSeq) }
                val ok = tries.firstOrNull { (s, _) -> s.none { it.failsIntegrity } }
                out += ok?.first ?: tries.flatMap { it.first }
                seq = seq ?: (ok ?: tries.first()).second
            }
            // Keys of this segment's manifest serve the segments after it (C2PA 15.5.5.1).
            if (m != null) out += loadKeys(m, seq)
            methods += used
            // The next segment chains to this segment's manifest even when this one failed (C2PA 15.8.2); a sequence
            // number that went backwards does not move the expected order back.
            if (seq != null && (previousSeq == null || seq > previousSeq!!)) {
                previousSeq = seq
                previousManifest = m?.manifest?.label ?: activeManifest
                previousIsInit = false
            } else if (m != null) previousManifest = m.manifest.label
            if (out.none { it.failsIntegrity } && segStream != null && streamId == null) streamId = segStream
            val id = m?.manifest?.label ?: emsgs.firstNotNullOfOrNull { e -> runCatching { vsi(e.data).manifestId }.getOrNull() }
            return C2paLivePart(index, false, seq ?: sequenceNumber(bytes), id, used, m?.signer, out).also { parts += it }
        }

        /** The live media segment assertion's rules (C2PA 15.8.2). */
        private fun segmentRules(a: DataItem, seq: Long, stream: String): List<C2paStatus> {
            val out = ArrayList<C2paStatus>()
            val first = previousSeq == null
            previousSeq?.let { if (seq <= it) out += fail("livevideo.assertion.invalid", ct("core_c2pa_live_sequence", seq, it)) }
            streamId?.let { if (it != stream) out += fail("livevideo.assertion.invalid", ct("core_c2pa_live_stream", stream, it)) }
            when (val method = (a.getOrNullAny("continuityMethod") as? Tstr)?.value) {
                null -> out += fail("livevideo.continuityMethod.invalid", ct("core_c2pa_live_continuity_missing"))
                MANIFEST_ID -> {
                    val prev = (a.getOrNullAny("previousManifestId") as? Tstr)?.value
                    val expected = previousManifest
                    when {
                        prev == null -> if (!first) out += fail("livevideo.continuityMethod.invalid", ct("core_c2pa_live_previous_missing"))
                        expected == null || prev == expected -> {}
                        // The first segment validated may follow segments that are not here (a stream joined later).
                        first && previousIsInit -> out += C2paStatus("livevideo.segment.invalid", null, false, ct("core_c2pa_live_joined", prev), informational = true)
                        else -> out += fail("livevideo.segment.invalid", ct("core_c2pa_live_previous", prev, expected))
                    }
                }
                else -> out += fail("livevideo.continuityMethod.invalid", ct("core_c2pa_live_continuity_unknown", method))
            }
            return out
        }

        /** Verifiable segment info in one emsg box (C2PA 15.5 and 15.8.3), and the sequence number it states. */
        private suspend fun checkVsi(e: Emsg, bytes: ByteArray, ownManifest: String?, assertionSeq: Long?): Pair<List<C2paStatus>, Long?> {
            fun bad(key: String, vararg args: Any) = listOf(fail("livevideo.segment.invalid", ct(key, *args)))
            if (e.version != 0 || e.value != "fseg" || e.time != 0L) return bad("core_c2pa_live_emsg_fields", e.version, e.value) to null
            val v = runCatching { vsi(e.data) }.getOrElse { return bad("core_c2pa_live_vsi_malformed", it.message ?: "CBOR") to null }
            val kid = v.kid ?: return bad("core_c2pa_live_vsi_kid") to v.sequenceNumber
            val fetched = ArrayList<C2paStatus>()
            val uri = v.manifestUri
            // A key not delivered yet: the manifest at manifestUri, retrieved once per URI (C2PA 15.5.5).
            if (keys[DocCryptoUtil.hex(kid)] == null && uri != null && remote != null && tried.add(uri.url)) {
                val (m, st) = remote.invoke(uri)
                fetched += st
                if (m != null) {
                    fetched += summary(m)
                    if (!m.valid) fetched += fail("livevideo.manifest.invalid", firstFailure(m))
                    else {
                        fetched += loadKeys(m, null)
                        // An updated manifest referenced by manifestUri (C2PA 15.6) becomes the one segments name.
                        activeManifest = m.manifest.label
                    }
                }
            }
            if (keys[DocCryptoUtil.hex(kid)] == null && uri != null && remote == null) pending += uri.url
            if (keys.isEmpty()) return (fetched + bad("core_c2pa_live_no_keys")) to v.sequenceNumber
            val key = keys[DocCryptoUtil.hex(kid)] ?: return (fetched + bad("core_c2pa_live_vsi_unknown_key", printable(kid)) +
                listOfNotNull(uri?.takeIf { remote == null }?.let { C2paStatus("livevideo.segment.invalid", null, false, ct("core_c2pa_live_manifest_uri", it.url), informational = true) })) to v.sequenceNumber
            val out = ArrayList<C2paStatus>(fetched)
            if (v.alg == null || !verify(key.key, v.alg, C2paManifests.toBeSigned(v.protectedBytes, v.payload), v.signature)) {
                return bad("core_c2pa_live_vsi_signature", printable(kid)) to v.sequenceNumber
            }
            previousSeq?.let { if (v.sequenceNumber <= it) out += fail("livevideo.segment.invalid", ct("core_c2pa_live_sequence", v.sequenceNumber, it)) }
            if (v.sequenceNumber < key.minSequence) out += fail("livevideo.segment.invalid", ct("core_c2pa_live_min_sequence", v.sequenceNumber, key.minSequence))
            val at = v.iat ?: producerTime(bytes) ?: now.epochSeconds
            if (at < key.createdAt.epochSeconds || at > key.expires.epochSeconds) {
                out += fail("livevideo.segment.invalid", ct("core_c2pa_live_key_period", Instant.fromEpochSeconds(at).toString(), key.createdAt.toString(), key.expires.toString()))
            }
            val expected = ownManifest ?: activeManifest
            if (expected != null && v.manifestId != expected) out += fail("livevideo.segment.invalid", ct("core_c2pa_live_vsi_manifest", v.manifestId, expected))
            if (assertionSeq != null && assertionSeq != v.sequenceNumber) out += fail("livevideo.assertion.invalid", ct("core_c2pa_live_vsi_sequence", v.sequenceNumber, assertionSeq))
            sequenceNumber(bytes)?.let { if (it != v.sequenceNumber) out += C2paStatus("livevideo.segment.invalid", null, false, ct("core_c2pa_live_mfhd", v.sequenceNumber, it), informational = true) }
            out += vsiHash(bytes, v.bmffHash)
            if (out.none { it.failsIntegrity }) out += C2paStatus("livevideo.segment.invalid", null, true, ct("core_c2pa_live_vsi_valid", printable(kid), v.sequenceNumber), informational = true)
            return out to v.sequenceNumber
        }

        /**
         * The session keys of a manifest (C2PA 15.8.3): only from a valid manifest whose signing credential is still
         * valid, each with its signerBinding over the manifest signer's certificate; keys delivered with a segment
         * must start at or after its sequence number.
         */
        private suspend fun loadKeys(m: ManifestCheck, seq: Long?): List<C2paStatus> {
            val found = C2paManifests.signedAssertions(m.manifest).filter { it.label?.substringBefore("__") == SESSION_KEYS_LABEL }
            if (found.isEmpty()) return emptyList()
            fun bad(key: String, vararg args: Any) = fail("livevideo.sessionkey.invalid", ct(key, *args))
            if (found.size > 1) return listOf(bad("core_c2pa_live_keys_many"))
            if (!m.valid) return listOf(bad("core_c2pa_live_keys_manifest"))
            if (!m.credentialValid) return listOf(bad("core_c2pa_live_keys_credential"))
            val cert = m.signerCert ?: return listOf(bad("core_c2pa_live_keys_manifest"))
            val data = found.single().content("cbor") ?: return listOf(bad("core_c2pa_live_keys_malformed", "CBOR"))
            val out = ArrayList<C2paStatus>()
            for ((k, why) in sessionKeys(data, m.manifest.label)) {
                when {
                    k == null -> out += bad("core_c2pa_live_keys_malformed", why ?: "-")
                    seq != null && k.minSequence < seq -> out += bad("core_c2pa_live_keys_min", printable(k.kid), k.minSequence, seq)
                    !signerBindingValid(k, cert) -> out += bad("core_c2pa_live_keys_binding", printable(k.kid))
                    else -> keys[DocCryptoUtil.hex(k.kid)] = k
                }
            }
            return out
        }

        private fun fail(code: String, why: String) = C2paStatus(code, null, false, why)

        private fun summary(m: ManifestCheck) = m.statuses.filter { s -> SUMMARY.any { s.code.startsWith(it) } }

        private fun firstFailure(m: ManifestCheck) = m.statuses.firstOrNull { it.failsIntegrity }?.let { it.explanation ?: it.code } ?: "-"
    }

    private fun assertionData(m: C2paManifest, label: String): ByteArray? =
        C2paManifests.signedAssertions(m).firstOrNull { it.label?.substringBefore("__") == label }?.content("cbor")

    /** Why a segment manifest's hard binding is not the one a live segment needs: a v3 BMFF hash without a Merkle tree. */
    private fun bindingProblem(m: C2paManifest): String? {
        val hashes = C2paManifests.signedAssertions(m).mapNotNull { it.label }.filter { it.startsWith("c2pa.hash.") }
        if (hashes.none { it.substringBefore("__") == "c2pa.hash.bmff.v3" }) return ct("core_c2pa_live_binding", hashes.joinToString().ifEmpty { "-" })
        val d = assertionData(m, "c2pa.hash.bmff.v3")?.let { runCatching { C2paBmff.parse(Cbor.decode(it)) }.getOrNull() } ?: return null
        return if (d.merkle.isNotEmpty()) ct("core_c2pa_live_merkle") else null
    }

    /** Whether the BMFF hash of an initialization segment's manifest leaves its moov box out (C2PA 15.3.3). */
    private fun moovExcluded(init: ByteArray, m: C2paManifest): Boolean = runCatching {
        val label = C2paManifests.signedAssertions(m).mapNotNull { it.label }.firstOrNull { it.startsWith("c2pa.hash.bmff") } ?: return false
        val a = C2paBmff.parse(Cbor.decode(assertionData(m, label.substringBefore("__")) ?: return false))
        val moov = C2paBmff.topLevel(init).firstOrNull { it.type == "moov" } ?: return false
        C2paBmff.excluded(init, a.exclusions, true).ranges.any { it.start <= moov.start && it.end >= moov.end }
    }.getOrDefault(false)

    /** The segment's hash against the bmffHash of its verifiable segment info (C2PA 15.5.1 and 16.3.2). */
    private fun vsiHash(seg: ByteArray, d: DataItem): List<C2paStatus> {
        fun bad(key: String, vararg args: Any) = listOf(C2paStatus("livevideo.segment.invalid", null, false, ct(key, *args)))
        val a = runCatching { C2paBmff.parse(d) }.getOrElse { return bad("core_c2pa_bmff_malformed", it.message ?: "CBOR") }
        if (a.merkle.isNotEmpty()) return bad("core_c2pa_live_merkle")
        val vsiValue = VSI_SCHEME.encodeToByteArray()
        val ours = a.exclusions.filter { x -> x.xpath == "/emsg" && x.data.any { it.value.contentEquals(vsiValue) && (it.offset == VSI_SCHEME_OFFSET || it.offset == 0L) } }
        if (ours.isEmpty()) return bad("core_c2pa_live_emsg_exclusion")
        // The specification's offset 0 cannot match an emsg box; it is read as the position of scheme_id_uri.
        val fixed = a.exclusions.map { x ->
            if (x in ours) C2paBmff.Exclusion(x.xpath, x.length, x.data.map { if (it.offset == 0L) C2paBmff.DataMatch(VSI_SCHEME_OFFSET, it.value) else it }, x.subset, x.version, x.flags, x.exact) else x
        }
        val hash = a.hash ?: return bad("core_c2pa_bmff_malformed", "hash")
        val actual = runCatching { C2paBmff.hash(seg, C2paBmff.excluded(seg, fixed, true), a.alg ?: "sha256") }.getOrElse { return bad("core_c2pa_bmff_malformed", it.message ?: "-") }
        if (!actual.contentEquals(hash)) return bad("core_c2pa_live_vsi_hash")
        val zero = ours.any { x -> x.data.any { it.offset == 0L } }
        val note = if (zero) listOf(C2paStatus("assertion.bmffHash.match", null, true, ct("core_c2pa_live_offset_zero"), informational = true)) else emptyList()
        return listOf(C2paStatus("assertion.bmffHash.match", null, true, ct("core_c2pa_live_vsi_hash_ok"))) + note
    }

    private fun printable(kid: ByteArray): String {
        val text = kid.decodeToString()
        return if (text.all { it.code in 0x21..0x7E }) text else DocCryptoUtil.hex(kid)
    }

    // ---------------------------------------------------------------- signing

    /** A session key the signer made: an ephemeral P-256 key (ES256) with its COSE_Key and limits. */
    class Session internal constructor(val key: EcPrivateKey, val kid: ByteArray, val coseKey: ByteArray, val minSequence: Long, val createdAt: Instant, val validity: Long)

    /** A new session key for segments from [minSequence], valid for [validity] seconds from [createdAt]. */
    suspend fun newSession(minSequence: Long, createdAt: Instant, validity: Long): Session {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val pub = key.publicKey
        val raw = Cbor.encode(pub.toCoseKey(emptyMap()).toDataItem())
        val kid = DocCrypto.digest("SHA-256", raw).copyOfRange(0, 16)
        val coseKey = Cbor.encode(pub.toCoseKey(mapOf(CoseNumberLabel(2) to Bstr(kid))).toDataItem())
        return Session(key, kid, coseKey, minSequence, Instant.fromEpochSeconds(createdAt.epochSeconds), validity)
    }

    private suspend fun sign(key: EcPrivateKey, data: ByteArray): ByteArray = Crypto.sign(key, Algorithm.ES256, data).toCoseEncoded()

    /** The session keys assertion (C2PA 16.7.3) for [sessions], each bound to the claim signer's certificate [signerCert]. */
    suspend fun sessionKeysCbor(sessions: List<Session>, signerCert: ByteArray): ByteArray = C2paCbor.map(listOf(
        "keys" to C2paCbor.array(sessions.map { s ->
            val prot = C2paCbor.rawMap(listOf(C2paCbor.int(1) to C2paCbor.int(-7)))
            val binding = C2paCbor.tag(18, C2paCbor.array(listOf(
                C2paCbor.bstr(prot), C2paCbor.rawMap(emptyList()), C2paCbor.NULL,
                C2paCbor.bstr(sign(s.key, C2paManifests.toBeSigned(prot, C2paCbor.bstr(signerCert)))),
            )))
            C2paCbor.map(listOf(
                "key" to s.coseKey,
                "minSequenceNumber" to C2paCbor.int(s.minSequence),
                "createdAt" to C2paCbor.tag(0, C2paCbor.tstr(s.createdAt.toString())),
                "validityPeriod" to C2paCbor.int(s.validity),
                "signerBinding" to binding,
            ))
        }),
    ))

    /** The live media segment assertion (C2PA 15.4.2) with c2pa.manifestId continuity. */
    fun segmentCbor(sequence: Long, streamId: String, previousManifestId: String?): ByteArray = C2paCbor.map(listOfNotNull(
        "sequenceNumber" to C2paCbor.int(sequence),
        "streamId" to C2paCbor.tstr(streamId),
        "continuityMethod" to C2paCbor.tstr(MANIFEST_ID),
        previousManifestId?.let { "previousManifestId" to C2paCbor.tstr(it) },
    ))

    /** An emsg box of verifiable segment info (C2PA 15.5.2). */
    fun emsgBox(message: ByteArray, timescale: Long, duration: Long, id: Long): ByteArray {
        val body = C2paCbor.concat(listOf(
            VSI_SCHEME.encodeToByteArray() + 0, "fseg".encodeToByteArray() + 0,
            B.be32(timescale), B.be32(0), B.be32(duration), B.be32(id), message,
        ))
        return B.be32(12L + body.size) + "emsg".encodeToByteArray() + ByteArray(4) + body
    }

    /** Signed verifiable segment info: the segment-info-map with the segment's hash, signed with the session key. */
    suspend fun vsiCose(s: Session, sequence: Long, hash: ByteArray, manifestId: String, iat: Long): ByteArray {
        val info = C2paCbor.map(listOf(
            "sequenceNumber" to C2paCbor.int(sequence),
            "bmffHash" to C2paBmff.assertionCbor(hash, exclusions = C2paBmff.STANDARD + VSI_EXCLUSION),
            "manifestId" to C2paCbor.tstr(manifestId),
        ))
        val prot = C2paCbor.rawMap(listOf(C2paCbor.int(1) to C2paCbor.int(-7), C2paCbor.tstr("iat") to C2paCbor.int(iat)))
        val unprot = C2paCbor.rawMap(listOf(C2paCbor.int(4) to C2paCbor.bstr(s.kid)))
        return C2paCbor.tag(18, C2paCbor.array(listOf(C2paCbor.bstr(prot), unprot, C2paCbor.bstr(info), C2paCbor.bstr(sign(s.key, C2paManifests.toBeSigned(prot, info))))))
    }

    /** [seg] without its verifiable segment info emsg boxes. */
    private fun withoutVsi(seg: ByteArray): ByteArray {
        var out = seg
        for (e in vsiBoxes(seg).sortedByDescending { it.start }) {
            val box = C2paBmff.topLevel(out).first { it.start == e.start }
            out = B.splice(out, box.start.toInt(), box.size.toInt(), ByteArray(0))
        }
        return out
    }

    /** [seg] with [box] inserted before its first moof. */
    private fun insertBeforeMoof(seg: ByteArray, box: ByteArray): Pair<ByteArray, Long> {
        val at = C2paBmff.topLevel(seg).first { it.type == "moof" }.start
        return B.splice(seg, at.toInt(), 0, box) to at
    }

    /** The signed stream: its parts and the manifest identifiers of the initialization segment and of each segment. */
    class Signed(val stream: Stream, val initManifest: String?, val segmentManifests: List<String?>)

    /**
     * Signs a live stream (C2PA 15.7): the initialization segment's manifest (with a session keys assertion for
     * [C2paLiveMethod.VSI] and [C2paLiveMethod.BOTH]), then each media segment with a manifest box of its own
     * (c2pa.livevideo.segment chained by c2pa.manifestId, a BMFF hash over the segment that leaves the emsg box out),
     * an emsg box of verifiable segment info signed with the session key, or both. Sequence numbers are the segments'
     * mfhd sequence numbers when they increase, otherwise 1, 2... The CAWG identity assertion and the time stamp are
     * only on the initialization segment's manifest; segments are signed by the claim signer alone.
     */
    suspend fun sign(
        stream: Stream,
        request: C2paSignRequest,
        claimSigner: DocumentSigner,
        identitySigner: DocumentSigner?,
        timestamper: Timestamper?,
        method: C2paLiveMethod,
        streamId: String = "urn:uuid:" + C2paWriter.uuid(),
        validity: Long = 24 * 3600L,
    ): Signed {
        if (stream.segments.isEmpty()) throw SigningException(ct("core_c2pa_live_no_segments"))
        val vsi = method != C2paLiveMethod.MANIFEST
        val init = stream.init
        if (vsi && init == null) throw SigningException(ct("core_c2pa_live_init_needed"))
        for (part in listOfNotNull(init) + stream.segments) {
            val tree = C2paBmff.tree(part)
            if (C2paBmff.select(tree, "/moof/traf/tfhd").any { (it.flags ?: 0) and 1 != 0 } || tree.any { it.type == "mfra" }) {
                throw SigningException(ct("core_c2pa_live_absolute_offsets"))
            }
        }
        if (init != null && C2paBmff.topLevel(init).any { it.type == "mdat" }) throw SigningException(ct("core_c2pa_live_init_mdat"))
        val mfhd = stream.segments.map { sequenceNumber(it) }
        val numbers = if (mfhd.all { it != null } && mfhd.zipWithNext().all { (a, b) -> b!! > a!! }) mfhd.map { it!! } else stream.segments.indices.map { it + 1L }
        val iat = request.time.epochSeconds
        val session = if (vsi) newSession(numbers.first(), request.time, validity) else null
        val cert = claimSigner.certificateChain.firstOrNull() ?: throw SigningException(ct("core_c2pa_live_no_certificate"))

        var initLabel: String? = null
        val signedInit = init?.let {
            val extra = session?.let { s -> listOf(SESSION_KEYS_LABEL to sessionKeysCbor(listOf(s), cert)) }.orEmpty()
            val out = C2paWriter.sign(it, request.copy(extraAssertions = request.extraAssertions + extra), claimSigner, identitySigner, timestamper, "video/mp4")
            initLabel = out.manifestLabel
            out.bytes
        }
        val timescale = init?.let(::timescale) ?: 1L
        val segmentRequest = request.copy(identity = false, aggregation = null)
        var previous = initLabel
        val labels = ArrayList<String?>()
        val segments = stream.segments.mapIndexed { i, given ->
            val seq = numbers[i]
            // Verifiable segment info of an earlier signing is replaced; signed by VSI alone, a segment keeps no manifest
            // of its own, since its verifiable segment info names the initialization segment's.
            val seg0 = withoutVsi(given).let { if (method == C2paLiveMethod.VSI && hasManifestBox(it)) C2paContainers.strip(it, C2paFormat.BMFF) else it }
            val duration = if (init != null) duration(seg0) else 0L
            // The emsg box goes in first at its final size, so the offsets the manifest's hash mixes in do not move.
            val placeholder = session?.let { emsgBox(vsiCose(it, seq, ByteArray(32), initLabel!!, iat), timescale, duration, seq and 0xFFFFFFFFL) }
            val seg = placeholder?.let { insertBeforeMoof(seg0, it).first } ?: seg0
            var label: String? = null
            val withManifest = if (method == C2paLiveMethod.VSI) seg else {
                val r = segmentRequest.copy(
                    title = "${request.title} #$seq",
                    extraAssertions = listOf(SEGMENT_LABEL to segmentCbor(seq, streamId, previous)),
                    bmffExclusions = if (session != null) listOf(VSI_EXCLUSION) else emptyList(),
                )
                val out = C2paWriter.sign(seg, r, claimSigner, null, null, "video/mp4")
                label = out.manifestLabel
                out.bytes
            }
            val final = if (session == null || placeholder == null) withManifest else {
                val id = label ?: initLabel!!
                val hash = C2paBmff.standardHash(withManifest, exclusions = C2paBmff.STANDARD + VSI_EXCLUSION)
                val box = emsgBox(vsiCose(session, seq, hash, id, iat), timescale, duration, seq and 0xFFFFFFFFL)
                if (box.size != placeholder.size) throw SigningException(ct("core_c2pa_reserve_exceeded"))
                val at = vsiBoxes(withManifest).single().start.toInt()
                withManifest.copyOf().also { box.copyInto(it, at) }
            }
            if (label != null) previous = label
            labels += label
            final
        }
        return Signed(Stream(signedInit, segments), initLabel, labels)
    }
}
