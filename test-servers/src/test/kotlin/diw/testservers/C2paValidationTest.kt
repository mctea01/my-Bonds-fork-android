package diw.testservers

import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.c2pa.AiProvenanceReader
import diw.wallet.core.document.c2pa.C2paCbor
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.document.c2pa.C2paStatus
import diw.wallet.core.document.c2pa.C2paValidation
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.multipaz.crypto.X509Cert
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Instant

/**
 * The C2PA 2.5 rules read from hand-built manifest stores: the structure of a standard manifest, actions (created and
 * opened, bounded times, watermarks, related assertions), undeclared assertions, assertion metadata, the new
 * assertions (AI disclosure, sustainability, external reference, linked resource integrity, time stamp) and the
 * ESP and ML-DSA claim signature algorithms.
 */
class C2paValidationTest {
    private val at = Instant.parse("2027-01-01T00:00:00Z")
    private val bc = BouncyCastleProvider()
    private val registry = TrustRegistry(EphemeralStorage(), EnvironmentPolicy())
    private val trust = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision = registry.decide(role, chain, at)
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
    }

    private val manifestLabel = "urn:c2pa:0b5e1c7a-0000-4000-8000-000000000001"

    // ---------------------------------------------------------------- JUMBF building

    private fun box(type: String, body: ByteArray) = java.nio.ByteBuffer.allocate(8).putInt(8 + body.size).put(type.toByteArray(Charsets.US_ASCII)).array() + body
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun superbox(uuid: String, label: String, vararg contents: ByteArray) =
        box("jumb", box("jumd", hex(uuid) + byteArrayOf(0x03) + label.toByteArray() + 0) + contents.fold(ByteArray(0)) { a, b -> a + b })

    private val cborUuid = "63626f7200110010800000aa00389b71"
    private fun assertion(label: String, cbor: ByteArray) = superbox(cborUuid, label, box("cbor", cbor))
    private fun t(s: String) = C2paCbor.tstr(s)
    private fun map(vararg e: Pair<String, ByteArray>) = C2paCbor.map(e.toList())
    private fun arr(vararg e: ByteArray) = C2paCbor.array(e.toList())
    private val TRUE = byteArrayOf(0xF5.toByte())
    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)

    private fun labelOf(a: ByteArray): String {
        val jumd = 8 + 8
        val start = jumd + 17
        var end = start
        while (a[end] != 0.toByte()) end++
        return String(a, start, end - start)
    }

    private fun hashedUri(a: ByteArray, hash: ByteArray = sha256(a.copyOfRange(8, a.size))) =
        map("url" to t("self#jumbf=c2pa.assertions/${labelOf(a)}"), "hash" to C2paCbor.bstr(hash))

    private val hardBinding = assertion("c2pa.hash.data", map(
        "exclusions" to arr(map("start" to C2paCbor.int(0), "length" to C2paCbor.int(0))),
        "alg" to t("sha256"), "hash" to C2paCbor.bstr(ByteArray(32)), "pad" to C2paCbor.bstr(ByteArray(0)),
    ))

    private fun created(vararg extra: Pair<String, ByteArray>) = map("action" to t("c2pa.created"),
        "digitalSourceType" to t("http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"), *extra)

    private fun actions(vararg list: ByteArray, label: String = "c2pa.actions.v2") =
        assertion(label, map("actions" to arr(*list), "allActionsIncluded" to TRUE))

    /**
     * A sidecar store with one standard manifest: [created] and [gathered] assertions referenced by the claim, [stored]
     * kept in the store without a reference, and the claim signature [sign] makes over the claim, if any.
     */
    private fun store(
        created: List<ByteArray>, gathered: List<ByteArray> = emptyList(), stored: List<ByteArray> = emptyList(),
        sign: ((ByteArray) -> ByteArray)? = null,
    ): ByteArray = superbox("6332706100110010800000aa00389b71", "c2pa", manifest(manifestLabel, created, gathered, stored, sign))

    /** One standard manifest box [label]; [claimExtra] adds claim fields (redacted_assertions). */
    private fun manifest(
        label: String, created: List<ByteArray>, gathered: List<ByteArray> = emptyList(), stored: List<ByteArray> = emptyList(),
        sign: ((ByteArray) -> ByteArray)? = null, claimExtra: List<Pair<String, ByteArray>> = emptyList(),
    ): ByteArray {
        val entries = ArrayList<Pair<String, ByteArray>>()
        entries.add("instanceID" to t("xmp:iid:test"))
        entries.add("claim_generator_info" to map("name" to t("diw-test"), "specVersion" to t("2.5.0")))
        entries.add("signature" to t("self#jumbf=c2pa.signature"))
        entries.add("created_assertions" to C2paCbor.array(created.map { hashedUri(it) }))
        entries.add("gathered_assertions" to C2paCbor.array(gathered.map { hashedUri(it) }))
        entries.add("alg" to t("sha256"))
        entries.addAll(claimExtra)
        val claim: ByteArray = C2paCbor.map(entries)
        val boxes = ArrayList<ByteArray>()
        boxes.addAll(created)
        boxes.addAll(gathered)
        boxes.addAll(stored)
        val assertions = superbox("6332617300110010800000aa00389b71", "c2pa.assertions", *boxes.toTypedArray())
        val claimBox = superbox("6332636c00110010800000aa00389b71", "c2pa.claim.v2", box("cbor", claim))
        val parts = arrayListOf(assertions, claimBox)
        if (sign != null) parts.add(superbox("6332637300110010800000aa00389b71", "c2pa.signature", box("cbor", sign(claim))))
        return superbox(C2paManifests.STANDARD_UUID, label, *parts.toTypedArray())
    }

    private fun statuses(bytes: ByteArray): List<C2paStatus> {
        val s = C2paManifests.read(bytes)!!
        val all = s.manifests.map { it.label }.toSet()
        return C2paManifests.assertionStatuses(s, s.active!!, all) + C2paValidation.check(s, s.active!!, active = true, verified = all)
    }

    private fun failures(bytes: ByteArray) = statuses(bytes).filter { it.failsIntegrity }.map { it.code }

    // ---------------------------------------------------------------- structure and actions

    @Test
    fun wellFormedManifestHasNoFailures() {
        val ai = assertion("c2pa.ai-disclosure", map(
            "modelType" to t("c2pa.types.model.pytorch"), "modelName" to t("Test Diffusion"),
            "contentProfile" to map("humanOversightLevel" to t("prompt_guided")), "scientificDomain" to arr(t("cs.CV")),
        ))
        val green = assertion("c2pa.environmental-sustainability", map("energy_kwh" to map("value" to C2paCbor.int(2)), "water_litres" to map("value" to C2paCbor.int(12))))
        val bytes = store(listOf(actions(created("whenStart" to t("2026-12-01T10:00:00Z"), "whenEnd" to map("value" to t("2026-12-01T10:05:00Z"), "timeStampType" to t("upperBound")))), hardBinding, ai, green))
        assertEquals(emptyList(), failures(bytes))
        val s = C2paManifests.read(bytes)!!
        val m = s.active!!
        assertEquals("2.5.0", C2paManifests.specVersion(m))
        assertEquals(true, C2paManifests.allActionsIncluded(m))
        val a = C2paManifests.actions(m).single()
        assertEquals("2026-12-01T10:00:00Z", a.timeStart)
        assertEquals("2026-12-01T10:05:00Z (upperBound)", a.timeEnd)
        val decl = C2paManifests.declarations(m)
        assertEquals(listOf("c2pa.ai-disclosure", "c2pa.environmental-sustainability"), decl.map { it.kind })
        assertTrue(decl[0].lines.any { "c2pa.types.model.pytorch" in it }, decl.toString())
        assertTrue(decl[1].lines.any { "2 kWh" in it } && decl[1].lines.any { "12 L" in it }, decl.toString())
        val provenance = AiProvenanceReader.read(null, s)!!
        assertEquals("Test Diffusion", provenance.models.single().modelName)
        assertEquals("prompt_guided", provenance.models.single().humanOversight)
        assertTrue(provenance.aiDeclared)
    }

    @Test
    fun standardManifestNeedsActionsAndOneStartAction() {
        assertTrue("claim.actions.missing" in failures(store(listOf(hardBinding))))
        val late = actions(map("action" to t("c2pa.edited")), created())
        assertTrue("assertion.action.malformed" in failures(store(listOf(late, hardBinding))))
        val noBinding = store(listOf(actions(created())))
        assertTrue("claim.hardBindings.missing" in failures(noBinding))
    }

    @Test
    fun actionTimesAreExactOrBounded() {
        val both = actions(created("when" to t("2026-12-01T10:00:00Z"), "whenStart" to t("2026-12-01T09:00:00Z")))
        assertTrue("assertion.action.malformed" in failures(store(listOf(both, hardBinding))))
        val reversed = actions(created("whenStart" to t("2026-12-02T00:00:00Z"), "whenEnd" to t("2026-12-01T00:00:00Z")))
        assertTrue("assertion.action.malformed" in failures(store(listOf(reversed, hardBinding))))
    }

    @Test
    fun openedNeedsItsParentIngredient() {
        val opened = actions(map("action" to t("c2pa.opened")))
        assertTrue("assertion.action.ingredientMismatch" in failures(store(listOf(opened, hardBinding))))
        val parent = assertion("c2pa.ingredient.v3", map("dc:title" to t("a.jpg"), "relationship" to t("parentOf")))
        val ok = actions(map("action" to t("c2pa.opened"), "parameters" to map("ingredients" to arr(hashedUri(parent)))))
        assertEquals(emptyList(), failures(store(listOf(ok, parent, hardBinding))))
        // The ingredient gathered while the actions are created: allowed, but reported.
        val codes = statuses(store(listOf(ok, hardBinding), gathered = listOf(parent)))
        assertTrue(codes.any { it.code == "assertion.action.ingredientLocationMismatch" && it.informational }, codes.toString())
    }

    @Test
    fun watermarkActionNeedsASoftBinding() {
        val marked = actions(created(), map("action" to t("c2pa.watermarked.bound")))
        assertTrue("assertion.action.softBindingMissing" in failures(store(listOf(marked, hardBinding))))
        val soft = assertion("c2pa.soft-binding", map("alg" to t("com.example.mark"), "blocks" to arr()))
        assertTrue("assertion.action.softBindingMissing" !in failures(store(listOf(marked, hardBinding, soft))))
    }

    @Test
    fun relatedAssertionsNameOtherAssertionsOfTheManifest() {
        val green = assertion("c2pa.environmental-sustainability", map("carbon_kgco2e" to map("value" to C2paCbor.int(1))))
        val ok = actions(created("parameters" to map("relatedAssertions" to arr(hashedUri(green)))))
        assertEquals(emptyList(), failures(store(listOf(ok, hardBinding, green))))
        val wrongHash = actions(created("parameters" to map("relatedAssertions" to arr(hashedUri(green, ByteArray(32))))))
        assertTrue("hashedURI.mismatch" in failures(store(listOf(wrongHash, hardBinding, green))))
        val empty = actions(created("parameters" to map("relatedAssertions" to arr())))
        assertTrue("assertion.action.malformed" in failures(store(listOf(empty, hardBinding))))
    }

    @Test
    fun undeclaredAndMalformedAssertionsAreRejected() {
        val extra = assertion("c2pa.metadata", map("dc:title" to t("x")))
        assertTrue("assertion.undeclared" in failures(store(listOf(actions(created()), hardBinding), stored = listOf(extra))))
        val broken = superbox(cborUuid, "c2pa.thumbnail.claim", box("cbor", byteArrayOf(0xBF.toByte(), 0x61)))
        assertTrue("assertion.cbor.invalid" in failures(store(listOf(actions(created()), hardBinding, broken))))
        val meta = assertion("c2pa.metadata", map("metadata" to map(
            "processStart" to C2paCbor.tag(0, t("2026-12-02T00:00:00Z")), "processEnd" to map("value" to t("2026-12-01T00:00:00Z")),
        )))
        assertTrue("assertion.metadata.malformed" in failures(store(listOf(actions(created()), hardBinding, meta))))
        val stamp = assertion("c2pa.time-stamp", map())
        assertTrue("assertion.timestamp.malformed" in failures(store(listOf(actions(created()), hardBinding, stamp))))
    }

    @Test
    fun externalDataIsCheckedForShapeOnly() {
        val half = assertion("c2pa.external-reference", map("location" to map("url" to t("https://example.com/log"), "alg" to t("sha256"))))
        assertTrue("assertion.external-reference.malformed" in failures(store(listOf(actions(created()), hardBinding), gathered = listOf(half))))
        val binding = assertion("c2pa.external-reference", map("label" to t("c2pa.hash.data"), "location" to map("url" to t("https://example.com/b"))))
        assertTrue("assertion.external-reference.malformed" in failures(store(listOf(actions(created()), hardBinding), gathered = listOf(binding))))
        val log = assertion("c2pa.external-reference", map(
            "location" to map("url" to t("https://example.com/log"), "alg" to t("sha256"), "hash" to C2paCbor.bstr(ByteArray(32)),
                "data_types" to arr(map("type" to t("c2pa.types.audit-log")))),
            "description" to t("Audit log"),
        ))
        val bytes = store(listOf(actions(created()), hardBinding), gathered = listOf(log))
        assertEquals(emptyList(), failures(bytes))
        val d = C2paManifests.declarations(C2paManifests.read(bytes)!!.active!!).single()
        assertTrue("Audit log" in d.lines && d.lines.any { "c2pa.types.audit-log" in it }, d.toString())
    }

    @Test
    fun linkedResourcesAreSkippedAndPathsChecked() {
        val external = assertion("c2pa.linked-resource-integrity", map("resources" to map("externalResources" to arr(
            map("url" to t("https://example.com/main.js"), "alg" to t("sha256"), "hash" to C2paCbor.bstr(ByteArray(32)), "dc:format" to t("text/javascript")),
        )), "allURIsIncluded" to TRUE))
        val ok = statuses(store(listOf(actions(created()), hardBinding, external)))
        val skipped = ok.single { it.code == "assertion.linkedResourceIntegrity.skipped" }
        assertTrue(skipped.informational)
        assertEquals("https://example.com/main.js", skipped.resourceUrl)
        assertTrue(ok.none { it.failsIntegrity }, ok.toString())
        assertTrue("assertion.linkedResourceIntegrity.notCreated" in failures(store(listOf(actions(created()), hardBinding), gathered = listOf(external))))
        val traversal = assertion("c2pa.linked-resource-integrity", map("resources" to map(
            "relativeResources" to arr(map("uri" to t("textures/%2e%2e/secret.png"), "hash" to C2paCbor.bstr(ByteArray(32)))), "alg" to t("sha256"),
        )))
        assertTrue("assertion.linkedResourceIntegrity.invalidURI" in failures(store(listOf(actions(created()), hardBinding, traversal))))
        val noAlg = assertion("c2pa.linked-resource-integrity", map("resources" to map(
            "relativeResources" to arr(map("uri" to t("a.png"), "hash" to C2paCbor.bstr(ByteArray(32)))),
        )))
        assertTrue("assertion.linkedResourceIntegrity.malformed" in failures(store(listOf(actions(created()), hardBinding, noAlg))))
    }

    // ---------------------------------------------------------------- redactions

    private val earlierLabel = "urn:c2pa:0b5e1c7a-0000-4000-8000-00000000000a"

    /**
     * An earlier manifest A with an AI disclosure and the active manifest B that opens A as its parent. [bRedacts] makes
     * B redact A's disclosure (the box is then removed from A's store, its claim unchanged); [aRedacts] makes A claim to
     * redact B's disclosure, whose content in B is then changed.
     */
    private fun redactionStore(bRedacts: Boolean, aRedacts: Boolean): ByteArray {
        val a = earlierLabel
        val b = manifestLabel
        val disclosure = assertion("c2pa.ai-disclosure", map("modelType" to t("c2pa.types.model.pytorch"), "modelName" to t("Hidden")))
        val aExtra: List<Pair<String, ByteArray>> =
            if (aRedacts) listOf("redacted_assertions" to arr(t("self#jumbf=/c2pa/$b/c2pa.assertions/c2pa.ai-disclosure"))) else emptyList()
        val aBox = manifest(a, listOf(actions(created()), hardBinding, disclosure), claimExtra = aExtra)
        val aStored = if (bRedacts) replaceAssertions(aBox, manifest(a, listOf(actions(created()), hardBinding), claimExtra = aExtra)) else aBox
        val parentRef = map("url" to t("self#jumbf=/c2pa/$a"), "hash" to C2paCbor.bstr(sha256(aStored.copyOfRange(8, aStored.size))))
        val parent = assertion("c2pa.ingredient.v3", map("dc:title" to t("a.jpg"), "relationship" to t("parentOf"), "activeManifest" to parentRef))
        val opened = actions(map("action" to t("c2pa.opened"), "parameters" to map("ingredients" to arr(hashedUri(parent)))))
        val own = assertion("c2pa.ai-disclosure", map("modelType" to t("c2pa.types.model.pytorch"), "modelName" to t("Signed")))
        val bExtra: List<Pair<String, ByteArray>> =
            if (bRedacts) listOf("redacted_assertions" to arr(t("self#jumbf=/c2pa/$a/c2pa.assertions/c2pa.ai-disclosure"))) else emptyList()
        val bClaimed = manifest(b, listOf(opened, parent, hardBinding, own), claimExtra = bExtra)
        val bBox = if (aRedacts) {
            val changed = assertion("c2pa.ai-disclosure", map("modelType" to t("c2pa.types.model.pytorch"), "modelName" to t("Changed")))
            replaceAssertions(bClaimed, manifest(b, listOf(opened, parent, hardBinding, changed), claimExtra = bExtra))
        } else bClaimed
        return superbox("6332706100110010800000aa00389b71", "c2pa", aStored, bBox)
    }

    /** The manifest box [claimed] with the assertion store of [other]: its own description, claim and signature. */
    private fun replaceAssertions(claimed: ByteArray, other: ByteArray): ByteArray {
        fun parts(m: ByteArray): List<ByteArray> {
            val out = ArrayList<ByteArray>()
            var i = 8
            while (i < m.size) {
                val n = java.nio.ByteBuffer.wrap(m, i, 4).int
                out.add(m.copyOfRange(i, i + n))
                i += n
            }
            return out
        }
        val c = parts(claimed)
        val o = parts(other)
        // The parts are the description box, the assertion store, the claim and the signature, if any.
        val body = ArrayList<ByteArray>()
        body.add(c[0])
        body.add(o[1])
        body.addAll(c.drop(2))
        return box("jumb", C2paCbor.concat(body))
    }

    private fun statusesOf(bytes: ByteArray, label: String, unsigned: String? = null): List<C2paStatus> {
        val s = C2paManifests.read(bytes)!!
        val verified = s.manifests.map { it.label }.filter { it != unsigned }.toSet()
        val m = s.manifest(label)!!
        return C2paManifests.assertionStatuses(s, m, verified) + C2paValidation.check(s, m, m === s.active, verified)
    }

    @Test
    fun laterSignedClaimRedactsItsIngredient() {
        val bytes = redactionStore(bRedacts = true, aRedacts = false)
        val codes = statusesOf(bytes, earlierLabel)
        assertTrue(codes.any { it.code == "assertion.redacted" && it.informational }, codes.toString())
        assertTrue(codes.none { it.failsIntegrity }, codes.toString())
        // When the redacting claim's signature does not verify, the removed box is missing.
        val unsigned = statusesOf(bytes, earlierLabel, unsigned = manifestLabel)
        assertTrue(unsigned.any { it.code == "assertion.missing" }, unsigned.toString())
    }

    @Test
    fun earlierClaimCannotRedactALaterOne() {
        val codes = statusesOf(redactionStore(bRedacts = false, aRedacts = true), manifestLabel)
        assertTrue(codes.any { it.code == "assertion.hashedURI.mismatch" }, codes.toString())
        assertTrue(codes.none { it.code == "assertion.redacted" }, codes.toString())
    }

    // ---------------------------------------------------------------- claim signature algorithms

    private fun certificate(keys: java.security.KeyPair, alg: String): ByteArray {
        val name = X500Name("CN=C2PA test signer")
        val b = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(1700000000000), Date(1900000000000), name, keys.public)
        return b.build(JcaContentSignerBuilder(alg).setProvider(bc).build(keys.private)).encoded
    }

    private fun cose(alg: Int, cert: ByteArray, sign: (ByteArray) -> ByteArray): (ByteArray) -> ByteArray = { claim ->
        val protected = C2paCbor.rawMap(listOf(C2paCbor.int(1) to C2paCbor.int(alg), C2paCbor.int(33) to C2paCbor.bstr(cert)))
        val sig = sign(C2paManifests.toBeSigned(protected, claim))
        C2paCbor.tag(18, C2paCbor.array(listOf(C2paCbor.bstr(protected), C2paCbor.map(emptyList()), C2paCbor.NULL, C2paCbor.bstr(sig))))
    }

    private suspend fun inspect(bytes: ByteArray): DocumentReport = DocumentInspector.inspect(bytes, "test.c2pa", trust, null, at)

    @Test
    fun mlDsaClaimSignatureVerifies() = runBlocking<Unit> {
        val keys = KeyPairGenerator.getInstance("ML-DSA-44", bc).generateKeyPair()
        val signer = cose(-48, certificate(keys, "ML-DSA-44")) { tbs ->
            Signature.getInstance("ML-DSA-44", bc).run { initSign(keys.private); update(tbs); sign() }
        }
        val r = inspect(store(listOf(actions(created()), hardBinding), sign = signer))
        val codes = r.c2pa!!.manifests.single().statuses.map { it.code }
        assertTrue("claimSignature.validated" in codes, codes.toString())
        assertEquals("ML-DSA-44", r.signatures.single().algorithm)
    }

    @Test
    fun espAlgorithmIsBoundToItsCurve() = runBlocking<Unit> {
        val keys = KeyPairGenerator.getInstance("EC", bc).apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
        val signer = cose(-9, certificate(keys, "SHA384withECDSA")) { tbs ->
            val der = Signature.getInstance("SHA256withECDSA", bc).run { initSign(keys.private); update(tbs); sign() }
            val seq = org.bouncycastle.asn1.ASN1Sequence.getInstance(der)
            fun fixed(i: Int) = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(48, (seq.getObjectAt(i) as org.bouncycastle.asn1.ASN1Integer).value)
            fixed(0) + fixed(1)
        }
        val r = inspect(store(listOf(actions(created()), hardBinding), sign = signer))
        val mismatch = r.c2pa!!.manifests.single().statuses.single { it.code == "claimSignature.mismatch" }
        assertTrue("ESP256" in mismatch.explanation.orEmpty(), mismatch.toString())
    }
}
