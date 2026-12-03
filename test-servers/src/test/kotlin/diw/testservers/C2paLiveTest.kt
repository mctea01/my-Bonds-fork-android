package diw.testservers

import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.DocumentVerdict
import diw.wallet.core.document.c2pa.C2paAuthoring
import diw.wallet.core.document.c2pa.C2paBmff
import diw.wallet.core.document.c2pa.C2paCbor
import diw.wallet.core.document.c2pa.C2paContainers
import diw.wallet.core.document.c2pa.C2paFetch
import diw.wallet.core.document.c2pa.C2paFetchException
import diw.wallet.core.document.c2pa.C2paFetched
import diw.wallet.core.document.c2pa.C2paLive
import diw.wallet.core.document.c2pa.C2paLiveInfo
import diw.wallet.core.document.c2pa.C2paLiveMethod
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.document.c2pa.C2paSignRequest
import diw.wallet.core.document.c2pa.C2paWriter
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.JcaDocumentSigner
import diw.wallet.core.document.sign.SignerSource
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.i18n.ct
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X509Cert
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * C2PA 2.5 live media (chapter 15): a synthetic fragmented MP4 stream signed by the wallet with a manifest box per
 * segment, verifiable segment info with session keys, or both, then validated as a whole, as separate files and as
 * single segments; tampering, removal, reordering and replay must give the livevideo codes of appendix D. A stream
 * written the way c2pa-rs writes it (Ed25519 session key, emsg ahead of styp, only the emsg exclusion) must validate.
 */
class C2paLiveTest {
    private fun ecKeys(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun cert(subject: String, key: KeyPair, issuer: String, issuerKey: KeyPair, ca: Boolean, expired: Boolean = false): X509Certificate {
        val now = Date()
        val ext = JcaX509ExtensionUtils()
        val notAfter = if (expired) Date(now.time - 3_600_000) else Date(now.time + 86_400_000L * 30)
        val b = JcaX509v3CertificateBuilder(X500Name(issuer), BigInteger.valueOf(System.nanoTime()), Date(now.time - 86_400_000L * 2), notAfter, X500Name(subject), key.public)
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(key.public))
        b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(issuerKey.public))
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        b.addExtension(Extension.keyUsage, true, KeyUsage(if (ca) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature))
        if (!ca) b.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier("1.3.6.1.5.5.7.3.36"))))
        return JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.private)))
    }

    private val rootKey = ecKeys()
    private val rootCert = cert("CN=C2PA Live Test Root", rootKey, "CN=C2PA Live Test Root", rootKey, true)
    private val main = ecKeys().let { it to cert("CN=C2PA Live Test,O=DIW Test", it, "CN=C2PA Live Test Root", rootKey, false) }
    private val signer: DocumentSigner = JcaDocumentSigner(main.first.private, listOf(main.second), SignerSource.PKCS12)
    private val registry = TrustRegistry(EphemeralStorage(), EnvironmentPolicy())
    private val trust = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision = registry.decide(role, chain, at)
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
    }

    private fun request() = C2paSignRequest("live.mp4", C2paAuthoring.Created("digitalCapture"), identity = true, roles = listOf("cawg.creator"), generatorVersion = "test", time = Clock.System.now())

    // ---------------------------------------------------------------- a synthetic CMAF stream

    private fun be32(v: Long) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    private fun be64(v: Long) = be32(v ushr 32) + be32(v and 0xFFFFFFFFL)
    private fun box(type: String, body: ByteArray) = be32(8L + body.size) + type.encodeToByteArray() + body
    private fun full(type: String, version: Int, flags: Int, body: ByteArray) =
        box(type, byteArrayOf(version.toByte(), (flags ushr 16).toByte(), (flags ushr 8).toByte(), flags.toByte()) + body)

    private fun init(withMdat: Boolean = false): ByteArray {
        val ftyp = box("ftyp", "iso6".encodeToByteArray() + be32(0) + "iso6cmfc".encodeToByteArray())
        val mvhd = full("mvhd", 0, 0, ByteArray(96))
        val tkhd = full("tkhd", 0, 3, be32(0) + be32(0) + be32(1) + ByteArray(68))
        val mdhd = full("mdhd", 0, 0, be32(0) + be32(0) + be32(90000) + be32(0) + ByteArray(4))
        val hdlr = full("hdlr", 0, 0, be32(0) + "vide".encodeToByteArray() + ByteArray(12) + "video".encodeToByteArray() + 0)
        val stbl = box("stbl", full("stsd", 0, 0, be32(0)) + full("stts", 0, 0, be32(0)) + full("stsc", 0, 0, be32(0)) +
            full("stsz", 0, 0, be32(0) + be32(0)) + full("stco", 0, 0, be32(0)))
        val trak = box("trak", tkhd + box("mdia", mdhd + hdlr + box("minf", full("vmhd", 0, 1, ByteArray(8)) + stbl)))
        val mvex = box("mvex", full("trex", 0, 0, be32(1) + be32(1) + be32(0) + be32(0) + be32(0)))
        return ftyp + box("moov", mvhd + trak + mvex) + if (withMdat) box("mdat", ByteArray(16)) else ByteArray(0)
    }

    private fun segment(seq: Long, payload: ByteArray = ByteArray(64) { (it + seq).toByte() }): ByteArray {
        val styp = box("styp", "msdh".encodeToByteArray() + be32(0) + "msdhmsix".encodeToByteArray())
        fun moof(offset: Long): ByteArray {
            val tfhd = full("tfhd", 0, 0x020008, be32(1) + be32(3000))
            val tfdt = full("tfdt", 1, 0, be64(seq * 3000))
            val trun = full("trun", 0, 0x000201, be32(1) + be32(offset) + be32(payload.size.toLong()))
            return box("moof", full("mfhd", 0, 0, be32(seq)) + box("traf", tfhd + tfdt + trun))
        }
        val size = moof(0).size
        return styp + moof(size + 8L) + box("mdat", payload)
    }

    private fun stream(n: Int = 3, first: Long = 1) = C2paLive.Stream(init(), (0 until n).map { segment(first + it) })

    private suspend fun signed(method: C2paLiveMethod, s: C2paLive.Stream = stream()) =
        C2paLive.sign(s, request(), signer, signer, null, method, streamId = "urn:uuid:3f2a6c9e-1b7d-4e55-9c1a-0d8e7f6a5b4c")

    private suspend fun inspect(b: ByteArray, name: String = "live.mp4"): DocumentReport =
        DocumentInspector.inspect(b, name, trust, null, Clock.System.now())

    private fun live(r: DocumentReport): C2paLiveInfo = assertNotNull(r.c2pa?.live, "no live result: ${r.notes} ${r.problems}")

    private fun codes(info: C2paLiveInfo, index: Int) = info.parts.first { it.index == index }.statuses.filter { it.failsIntegrity }.map { it.code }

    private fun assertAllPass(info: C2paLiveInfo, what: String) {
        info.parts.forEach { p -> assertTrue(!p.failed, "$what part ${p.index}: ${p.statuses}") }
    }

    /** [b] with one byte of the first mdat payload of segment [k] (from 0) flipped. */
    private fun tamper(s: C2paLive.Stream, k: Int): C2paLive.Stream {
        val seg = s.segments[k].copyOf()
        val mdat = C2paBmff.topLevel(seg).last { it.type == "mdat" }
        seg[(mdat.start + 12).toInt()] = (seg[(mdat.start + 12).toInt()].toInt() xor 1).toByte()
        return C2paLive.Stream(s.init, s.segments.toMutableList().also { it[k] = seg })
    }

    // ---------------------------------------------------------------- per-segment manifest box

    @Test
    fun manifestPerSegment() = runBlocking<Unit> {
        val out = signed(C2paLiveMethod.MANIFEST)
        val bytes = out.stream.bytes()
        val split = assertNotNull(C2paLive.split(bytes))
        assertContentEquals(out.stream.init, split.init)
        assertEquals(3, split.segments.size)
        out.stream.segments.zip(split.segments).forEach { (a, b) -> assertContentEquals(a, b) }

        val r = inspect(bytes)
        val info = live(r)
        assertAllPass(info, "manifest")
        assertEquals(listOf(C2paLive.METHOD_MANIFEST), info.methods)
        assertEquals("urn:uuid:3f2a6c9e-1b7d-4e55-9c1a-0d8e7f6a5b4c", info.streamId)
        assertEquals(listOf(1L, 2L, 3L), info.parts.filter { !it.init }.map { it.sequenceNumber })
        assertEquals(out.initManifest, r.c2pa?.activeManifest)
        assertTrue(r.verdict != DocumentVerdict.INVALID, "verdict ${r.verdict}")
        // Each segment's manifest chains to the previous one, the first to the initialization segment.
        val first = C2paManifests.read(out.stream.segments[0])!!.active!!
        val data = C2paManifests.signedAssertions(first).first { it.label == C2paLive.SEGMENT_LABEL }.content("cbor")!!
        assertEquals(out.initManifest, Cbor.decode(data)["previousManifestId"].asTstr)

        // A changed segment fails its own manifest.
        val changed = live(inspect(tamper(out.stream, 1).bytes()))
        assertTrue("livevideo.manifest.invalid" in codes(changed, 2), "${codes(changed, 2)}")
        assertEquals(1, changed.failedParts, "${changed.parts.map { it.index to it.statuses.filter { s -> s.failsIntegrity } }}")
        assertEquals(DocumentVerdict.INVALID, inspect(tamper(out.stream, 1).bytes()).verdict)

        // A removed segment breaks the chain at the next one.
        val removed = live(inspect(C2paLive.Stream(out.stream.init, listOf(out.stream.segments[0], out.stream.segments[2])).bytes()))
        assertTrue("livevideo.segment.invalid" in codes(removed, 2), "${codes(removed, 2)}")

        // Reordered segments fail the sequence number check.
        val swapped = live(inspect(C2paLive.Stream(out.stream.init, listOf(out.stream.segments[0], out.stream.segments[2], out.stream.segments[1])).bytes()))
        assertTrue("livevideo.assertion.invalid" in codes(swapped, 3), "${codes(swapped, 3)}")

        // One segment alone validates against its own manifest.
        val single = live(inspect(out.stream.segments[1], "seg2.m4s"))
        assertAllPass(single, "single segment")
        assertEquals(1, single.parts.size)
    }

    // ---------------------------------------------------------------- verifiable segment info with session keys

    @Test
    fun verifiableSegmentInfo() = runBlocking<Unit> {
        val out = signed(C2paLiveMethod.VSI, stream(3, first = 175))
        assertTrue(out.segmentManifests.all { it == null })
        val bytes = out.stream.bytes()
        val info = live(inspect(bytes))
        assertAllPass(info, "vsi")
        assertEquals(listOf(C2paLive.METHOD_VSI), info.methods)
        assertEquals(1, info.sessionKeys)
        assertEquals(listOf(175L, 176L, 177L), info.parts.filter { !it.init }.map { it.sequenceNumber })
        assertTrue(info.parts.filter { !it.init }.all { it.manifestId == out.initManifest })

        // The emsg box follows C2PA 15.5.2, and the session keys assertion is in the initialization segment's manifest.
        val e = C2paLive.vsiBoxes(out.stream.segments[0]).single()
        assertEquals(0, e.version)
        assertEquals("fseg", e.value)
        assertEquals(0L, e.time)
        assertEquals(90000L, e.timescale)
        assertEquals(3000L, e.duration)
        val v = C2paLive.vsi(e.data)
        assertEquals(175L, v.sequenceNumber)
        assertNotNull(v.iat)
        val keys = C2paManifests.signedAssertions(C2paManifests.read(out.stream.init!!)!!.active!!).first { it.label == C2paLive.SESSION_KEYS_LABEL }.content("cbor")!!
        val parsed = C2paLive.sessionKeys(keys, out.initManifest!!)
        assertEquals(1, parsed.size)
        assertEquals(175L, parsed.single().first!!.minSequence)
        assertTrue(C2paLive.signerBindingValid(parsed.single().first!!, main.second.encoded))
        assertTrue(!C2paLive.signerBindingValid(parsed.single().first!!, cert("CN=Other", ecKeys(), "CN=C2PA Live Test Root", rootKey, false).encoded))

        val changed = live(inspect(tamper(out.stream, 0).bytes()))
        assertTrue("livevideo.segment.invalid" in codes(changed, 1), "${codes(changed, 1)}")

        // A replayed segment does not advance the sequence number.
        val replay = live(inspect(C2paLive.Stream(out.stream.init, listOf(out.stream.segments[0], out.stream.segments[1], out.stream.segments[1])).bytes()))
        assertTrue("livevideo.segment.invalid" in codes(replay, 3), "${codes(replay, 3)}")

        // Without the initialization segment there are no session keys.
        val alone = live(inspect(out.stream.segments[0], "seg.m4s"))
        assertTrue("livevideo.segment.invalid" in codes(alone, 1), "${codes(alone, 1)}")

        // The parts as separate files, in any order, make the same stream.
        val assembled = assertNotNull(C2paLive.assemble(listOf(out.stream.segments[2], out.stream.segments[0], out.stream.init!!, out.stream.segments[1])))
        assertContentEquals(bytes, assembled.bytes())
        assertNull(C2paLive.assemble(listOf(out.stream.segments[0])))
    }

    @Test
    fun bothMethods() = runBlocking<Unit> {
        val out = signed(C2paLiveMethod.BOTH)
        val info = live(inspect(out.stream.bytes()))
        assertAllPass(info, "both")
        assertEquals(listOf(C2paLive.METHOD_MANIFEST, C2paLive.METHOD_VSI), info.methods)
        info.parts.filter { !it.init }.forEachIndexed { i, p ->
            assertEquals(listOf(C2paLive.METHOD_MANIFEST, C2paLive.METHOD_VSI), p.methods)
            assertEquals(out.segmentManifests[i], p.manifestId)
            assertEquals(out.segmentManifests[i], C2paLive.vsi(C2paLive.vsiBoxes(out.stream.segments[i]).single().data).manifestId)
        }
        // Signing again replaces the verifiable segment info instead of adding a second emsg box.
        val again = C2paLive.sign(out.stream, request(), signer, null, null, C2paLiveMethod.BOTH)
        assertTrue(again.stream.segments.all { C2paLive.vsiBoxes(it).size == 1 })
        assertAllPass(live(inspect(again.stream.bytes())), "both again")
        // Signing a stream signed with both methods again by verifiable segment info alone drops the segment manifests.
        val vsiOnly = C2paLive.sign(out.stream, request(), signer, null, null, C2paLiveMethod.VSI)
        assertTrue(vsiOnly.stream.segments.none { C2paBmff.c2paBoxes(it).any { b -> b.purpose == "manifest" } })
        assertAllPass(live(inspect(vsiOnly.stream.bytes())), "both, then vsi")
    }

    @Test
    fun segmentSignersAndMissingAssertion() = runBlocking<Unit> {
        val out = signed(C2paLiveMethod.MANIFEST)
        val streamId = "urn:uuid:3f2a6c9e-1b7d-4e55-9c1a-0d8e7f6a5b4c"
        fun withLast(seg: ByteArray) = C2paLive.Stream(out.stream.init, out.stream.segments.dropLast(1) + listOf(seg))

        // The last segment re-signed by an expired certificate keeps the chain, but the stream is judged by that signer.
        val oldKey = ecKeys()
        val old = JcaDocumentSigner(oldKey.private, listOf(cert("CN=Expired Live Signer", oldKey, "CN=C2PA Live Test Root", rootKey, false, expired = true)), SignerSource.PKCS12)
        val segRequest = request().copy(identity = false, roles = emptyList(), extraAssertions = listOf(C2paLive.SEGMENT_LABEL to C2paLive.segmentCbor(3, streamId, out.segmentManifests[1])))
        val resigned = C2paWriter.sign(segment(3), segRequest, old, null, null, "video/mp4").bytes
        val r = inspect(withLast(resigned).bytes())
        assertAllPass(live(r), "re-signed by another certificate")
        val sig = assertNotNull(r.signatures.firstOrNull { it.format.name == "C2PA" }, "${r.signatures}")
        assertEquals(DocumentVerdict.INVALID, sig.verdict, "${sig.problems}")
        assertTrue(sig.problems.any { "Expired Live Signer" in it }, "${sig.problems}")
        assertTrue(sig.notes.any { it == ct("core_c2pa_live_signers", 2) }, "${sig.notes}")

        // A segment manifest without the live media segment assertion and without verifiable segment info.
        val plain = C2paWriter.sign(segment(3), request().copy(identity = false, roles = emptyList()), signer, null, null, "video/mp4").bytes
        val info = live(inspect(withLast(plain).bytes()))
        assertTrue("livevideo.assertion.invalid" in codes(info, 3), "${codes(info, 3)}")
    }

    @Test
    fun initializationSegmentRules() = runBlocking<Unit> {
        assertFailsWith<SigningException> { signed(C2paLiveMethod.VSI, C2paLive.Stream(null, listOf(segment(1)))) }
        assertFailsWith<SigningException> { signed(C2paLiveMethod.MANIFEST, C2paLive.Stream(init(withMdat = true), listOf(segment(1)))) }
        // An initialization segment with an mdat box fails, though its own manifest is valid.
        val withMdat = C2paWriter.sign(init(withMdat = true), request(), signer, null, null, "video/mp4").bytes
        val segs = signed(C2paLiveMethod.MANIFEST, C2paLive.Stream(null, listOf(segment(1), segment(2)))).stream.segments
        val info = live(inspect(C2paCbor.concat(listOf(withMdat) + segs)))
        assertTrue("livevideo.init.invalid" in codes(info, 0), "${codes(info, 0)}")
        // Segments without any binding in a live stream fail.
        val bare = live(inspect(C2paCbor.concat(listOf(signed(C2paLiveMethod.MANIFEST).stream.init!!, segs[0], segment(9)))))
        assertTrue("livevideo.segment.invalid" in codes(bare, 2), "${codes(bare, 2)}")
    }

    // ---------------------------------------------------------------- written as c2pa-rs writes it

    private fun ed25519CoseKey(key: EcPrivateKey, kid: ByteArray): ByteArray =
        Cbor.encode(key.publicKey.toCoseKey(mapOf(CoseNumberLabel(2) to Bstr(kid))).toDataItem())

    private suspend fun edSign(key: EcPrivateKey, data: ByteArray) = Crypto.sign(key, Algorithm.EDDSA, data).toCoseEncoded()

    /** A c2pa-rs style VSI segment: the emsg box ahead of styp, a BMFF hash with only the emsg exclusion at [offset]. */
    private suspend fun rsSegment(seg: ByteArray, key: EcPrivateKey, kid: ByteArray, seq: Long, manifestId: String, offset: Long, manifestUri: ByteArray? = null): ByteArray {
        val exclusion = C2paBmff.Exclusion("/emsg", data = listOf(C2paBmff.DataMatch(offset, C2paLive.VSI_SCHEME.encodeToByteArray())))
        suspend fun emsg(hash: ByteArray): ByteArray {
            val info = C2paCbor.map(listOfNotNull(
                "sequenceNumber" to C2paCbor.int(seq),
                "bmffHash" to C2paBmff.assertionCbor(hash, exclusions = listOf(exclusion)),
                "manifestId" to C2paCbor.tstr(manifestId),
                manifestUri?.let { "manifestUri" to it },
            ))
            val prot = C2paCbor.rawMap(listOf(C2paCbor.int(1) to C2paCbor.int(-8), C2paCbor.tstr("iat") to C2paCbor.int(Clock.System.now().epochSeconds)))
            val cose = C2paCbor.tag(18, C2paCbor.array(listOf(C2paCbor.bstr(prot), C2paCbor.rawMap(listOf(C2paCbor.int(4) to C2paCbor.bstr(kid))),
                C2paCbor.bstr(info), C2paCbor.bstr(edSign(key, C2paManifests.toBeSigned(prot, info))))))
            return C2paLive.emsgBox(cose, 90000, 3000, seq)
        }
        val draft = emsg(ByteArray(32)) + seg
        // The hash is computed with the emsg exclusion matched at c2pa-rs's position, whatever the map says.
        val hash = C2paBmff.standardHash(draft, exclusions = listOf(C2paLive.VSI_EXCLUSION))
        return emsg(hash) + seg
    }

    @Test
    fun c2paRsStyleStream() = runBlocking<Unit> {
        val session = Crypto.createEcPrivateKey(EcCurve.ED25519)
        val kid = "key_001".encodeToByteArray()
        val prot = C2paCbor.rawMap(listOf(C2paCbor.int(1) to C2paCbor.int(-8)))
        val binding = C2paCbor.tag(18, C2paCbor.array(listOf(C2paCbor.bstr(prot), C2paCbor.rawMap(emptyList()), C2paCbor.NULL,
            C2paCbor.bstr(edSign(session, C2paManifests.toBeSigned(prot, C2paCbor.bstr(main.second.encoded)))))))
        val keys = C2paCbor.map(listOf("keys" to C2paCbor.array(listOf(C2paCbor.map(listOf(
            "key" to ed25519CoseKey(session, kid),
            "minSequenceNumber" to C2paCbor.int(1),
            "createdAt" to C2paCbor.tag(0, C2paCbor.tstr(Instant.fromEpochSeconds(Clock.System.now().epochSeconds - 60).toString())),
            "validityPeriod" to C2paCbor.int(3900),
            "signerBinding" to binding,
        ))))))
        val initOut = C2paWriter.sign(init(), request().copy(extraAssertions = listOf(C2paLive.SESSION_KEYS_LABEL to keys)), signer, null, null, "video/mp4")
        for (offset in listOf(12L, 0L)) {
            val segs = (1L..3L).map { rsSegment(segment(it), session, kid, it, initOut.manifestLabel, offset) }
            val bytes = C2paCbor.concat(listOf(initOut.bytes) + segs)
            val split = assertNotNull(C2paLive.split(bytes))
            segs.zip(split.segments).forEach { (a, b) -> assertContentEquals(a, b, "emsg ahead of styp stays with its segment") }
            val info = live(inspect(bytes))
            assertAllPass(info, "c2pa-rs offset $offset")
            assertEquals(1, info.sessionKeys)
            val note = info.parts[1].statuses.any { it.informational && it.explanation == ct("core_c2pa_live_offset_zero") }
            assertEquals(offset == 0L, note, "offset $offset note")
        }

        // A session key whose signerBinding covers another certificate is not used.
        val other = cert("CN=Other Signer", ecKeys(), "CN=C2PA Live Test Root", rootKey, false)
        val badBinding = C2paCbor.tag(18, C2paCbor.array(listOf(C2paCbor.bstr(prot), C2paCbor.rawMap(emptyList()), C2paCbor.NULL,
            C2paCbor.bstr(edSign(session, C2paManifests.toBeSigned(prot, C2paCbor.bstr(other.encoded)))))))
        val badKeys = C2paCbor.map(listOf("keys" to C2paCbor.array(listOf(C2paCbor.map(listOf(
            "key" to ed25519CoseKey(session, kid),
            "minSequenceNumber" to C2paCbor.int(1),
            "createdAt" to C2paCbor.tag(0, C2paCbor.tstr(Instant.fromEpochSeconds(Clock.System.now().epochSeconds - 60).toString())),
            "validityPeriod" to C2paCbor.int(3900),
            "signerBinding" to badBinding,
        ))))))
        val badInit = C2paWriter.sign(init(), request().copy(extraAssertions = listOf(C2paLive.SESSION_KEYS_LABEL to badKeys)), signer, null, null, "video/mp4")
        val segs = (1L..2L).map { rsSegment(segment(it), session, kid, it, badInit.manifestLabel, 12) }
        val info = live(inspect(C2paCbor.concat(listOf(badInit.bytes) + segs)))
        assertTrue("livevideo.sessionkey.invalid" in codes(info, 0), "${codes(info, 0)}")
        assertTrue("livevideo.segment.invalid" in codes(info, 1), "${codes(info, 1)}")
        assertEquals(0, info.sessionKeys)
    }

    /** Session keys of [session] under [kid], bound to the main signer's certificate. */
    private suspend fun sessionKeys(session: EcPrivateKey, kid: ByteArray): ByteArray {
        val prot = C2paCbor.rawMap(listOf(C2paCbor.int(1) to C2paCbor.int(-8)))
        val binding = C2paCbor.tag(18, C2paCbor.array(listOf(C2paCbor.bstr(prot), C2paCbor.rawMap(emptyList()), C2paCbor.NULL,
            C2paCbor.bstr(edSign(session, C2paManifests.toBeSigned(prot, C2paCbor.bstr(main.second.encoded)))))))
        return C2paCbor.map(listOf("keys" to C2paCbor.array(listOf(C2paCbor.map(listOf(
            "key" to ed25519CoseKey(session, kid),
            "minSequenceNumber" to C2paCbor.int(1),
            "createdAt" to C2paCbor.tag(0, C2paCbor.tstr(Instant.fromEpochSeconds(Clock.System.now().epochSeconds - 60).toString())),
            "validityPeriod" to C2paCbor.int(3900),
            "signerBinding" to binding,
        ))))))
    }

    @Test
    fun manifestUriIsRetrievedOnRequest() = runBlocking<Unit> {
        // The stream starts with key_001 in the initialization segment's manifest; the segments are signed with key_002,
        // whose manifest is only at the manifestUri they name (C2PA 15.5.5).
        val first = Crypto.createEcPrivateKey(EcCurve.ED25519)
        val second = Crypto.createEcPrivateKey(EcCurve.ED25519)
        val initOut = C2paWriter.sign(init(), request().copy(extraAssertions = listOf(C2paLive.SESSION_KEYS_LABEL to sessionKeys(first, "key_001".encodeToByteArray()))), signer, null, null, "video/mp4")
        val hosted = C2paWriter.sign(init(), request().copy(extraAssertions = listOf(C2paLive.SESSION_KEYS_LABEL to sessionKeys(second, "key_002".encodeToByteArray()))), signer, null, null, "video/mp4")
        val store = assertNotNull(C2paContainers.locate(hosted.bytes)).jumbf
        val url = "https://live.example/manifests/2.c2pa"
        val uri = C2paCbor.map(listOf("url" to C2paCbor.tstr(url), "alg" to C2paCbor.tstr("sha256"),
            "hash" to C2paCbor.bstr(java.security.MessageDigest.getInstance("SHA-256").digest(store.copyOfRange(8, store.size))),
            "dc:format" to C2paCbor.tstr("application/c2pa"), "size" to C2paCbor.int(store.size.toLong())))
        val segs = (1L..3L).map { rsSegment(segment(it), second, "key_002".encodeToByteArray(), it, hosted.manifestLabel, 12, uri) }
        val bytes = C2paCbor.concat(listOf(initOut.bytes) + segs)

        // Not asked: the segments fail for want of the key, and the URI is offered.
        val offline = live(inspect(bytes))
        assertEquals(listOf(url), offline.manifestUris)
        assertTrue("livevideo.segment.invalid" in codes(offline, 1), "${codes(offline, 1)}")

        // Asked: the manifest store is retrieved once, compared and validated, and its key serves every segment.
        var calls = 0
        val fetch = C2paFetch { u, max ->
            calls++
            assertEquals(url, u)
            assertTrue(max >= store.size)
            C2paFetched(store, "application/c2pa")
        }
        val online = live(DocumentInspector.inspect(bytes, "live.mp4", trust, null, Clock.System.now(), externalData = fetch))
        assertAllPass(online, "manifestUri")
        assertEquals(1, calls)
        assertEquals(2, online.sessionKeys)
        assertTrue(online.retrieved)
        assertTrue(online.parts[1].statuses.any { it.code == "assertion.hashedURI.match" && it.resourceUrl == url }, "${online.parts[1].statuses}")

        // External data of a part's manifest is counted, and retrieved with the rest when asked.
        val page = "<p>linked</p>".encodeToByteArray()
        val lri = C2paCbor.map(listOf("resources" to C2paCbor.map(listOf("externalResources" to C2paCbor.array(listOf(C2paCbor.map(listOf(
            "url" to C2paCbor.tstr("https://live.example/page.html"), "alg" to C2paCbor.tstr("sha256"),
            "hash" to C2paCbor.bstr(java.security.MessageDigest.getInstance("SHA-256").digest(page))))))))))
        val linked = C2paWriter.sign(init(), request().copy(extraAssertions = listOf(C2paLive.SESSION_KEYS_LABEL to sessionKeys(first, "key_001".encodeToByteArray()),
            "c2pa.linked-resource-integrity" to lri)), signer, null, null, "video/mp4")
        val linkedBytes = C2paCbor.concat(listOf(linked.bytes) + segs)
        assertEquals(1, DocumentInspector.inspect(linkedBytes, "live.mp4", trust, null, Clock.System.now()).c2pa!!.manifests.first().externalData)
        val both = DocumentInspector.inspect(linkedBytes, "live.mp4", trust, null, Clock.System.now(), externalData = { u, _ ->
            if (u == url) C2paFetched(store, "application/c2pa") else C2paFetched(page, "text/html")
        }).c2pa!!
        assertEquals(listOf("assertion.linkedResourceIntegrity.match"), both.manifests.first().external!!.map { it.code })
        // (The hosted manifest was bound to the other initialization segment's layout, so the segments are not checked here.)

        // A store that is not the one hashed: a mismatch, and the segments still fail.
        val tampered = store.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        val bad = live(DocumentInspector.inspect(bytes, "live.mp4", trust, null, Clock.System.now(), externalData = { _, _ -> C2paFetched(tampered, "application/c2pa") }))
        assertTrue("assertion.hashedURI.mismatch" in codes(bad, 1), "${codes(bad, 1)}")
        assertTrue("livevideo.segment.invalid" in codes(bad, 2), "${codes(bad, 2)}")
        // Unreachable: manifest.inaccessible, informational.
        val down = live(DocumentInspector.inspect(bytes, "live.mp4", trust, null, Clock.System.now(), externalData = { _, _ -> throw C2paFetchException("offline") }))
        assertTrue(down.parts[1].statuses.any { it.code == "manifest.inaccessible" && it.informational }, "${down.parts[1].statuses}")
    }

    private operator fun org.multipaz.cbor.DataItem.get(key: String): org.multipaz.cbor.DataItem =
        (this as org.multipaz.cbor.CborMap).items.entries.first { (k, _) -> (k as? org.multipaz.cbor.Tstr)?.value == key }.value
}
