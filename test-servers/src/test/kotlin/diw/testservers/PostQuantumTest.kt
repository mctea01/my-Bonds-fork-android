package diw.testservers

import diw.wallet.core.did.DidKeys
import diw.wallet.core.did.DidResolver
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.jose.Jwe
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.jose.jwkThumbprint
import diw.wallet.core.oid4vp.PresentationPolicy
import diw.wallet.core.oid4vp.RequestResolver
import diw.wallet.core.oid4vp.RequestValidator
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.util.ProtocolException
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.http.URLBuilder
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tagged
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.PublicKey
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.fromHex
import org.multipaz.webtoken.buildJwt
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** ML-DSA (FIPS 204) in the places signatures appear: keys, DIDs, certificates and request objects, in the form of RFC 9964. */
class PostQuantumTest {
    private val mlDsa = KeyAlgorithm.entries.filter { it.curve == null }
    private val client = HttpClient(MockEngine { error("No network expected") })

    private fun resource(name: String): JsonObject =
        Json.parseToJsonElement(javaClass.getResourceAsStream("/post-quantum/$name")!!.readBytes().decodeToString()).jsonObject

    /** Multipaz finds ML-DSA and ML-KEM by names Bouncy Castle no longer has; the bridge in core supplies them. */
    @Test
    fun multipazFindsThePostQuantumAlgorithms() = runBlocking<Unit> {
        assertEquals(setOf(Algorithm.ML_DSA_44, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87), Crypto.supportedMlDsaAlgorithms.toSet())
        assertTrue(mlDsa.size == 3 && mlDsa.all { it.supported })
        // Exactly one source may define each name: a Bouncy Castle that has them again makes the bridge redundant.
        for (name in listOf("mldsa/MLDSASigner", "mlkem/MLKEMGenerator")) {
            val found = javaClass.classLoader.getResources("org/bouncycastle/pqc/crypto/$name.class").toList()
            assertEquals(1, found.size, "delete the bridge in core/src/jvmCommonMain/kotlin/org: $found")
        }
        val kem = Crypto.createMlKemPrivateKey(Algorithm.ML_KEM_768)
        val sent = Crypto.kemEncapsulate(kem.publicKey)
        assertEquals(sent.sharedSecret, Crypto.kemDecapsulate(kem, sent.ciphertext))
    }

    /** The metadata for native executables names classes that exist. */
    @Test
    fun nativeImageMetadataNamesExistingClasses() {
        val file = assertNotNull(javaClass.getResourceAsStream("/META-INF/native-image/diw-wallet/post-quantum/reachability-metadata.json"))
        val types = Json.parseToJsonElement(file.readBytes().decodeToString()).jsonObject["reflection"]!!.jsonArray
        types.forEach { Class.forName(it.jsonObject["type"]!!.jsonPrimitive.content) }
        assertTrue(types.size > 10)
    }

    /** Keys, thumbprints and signatures made by the authors of RFC 9964, not by this library. */
    @Test
    fun rfc9964ExamplesVerify() = runBlocking<Unit> {
        val vectors = resource("rfc9964.json")
        for (v in vectors["jose"]!!.jsonArray) {
            val jwk = v.jsonObject["jwk"]!!.jsonObject
            val jwt = v.jsonObject["jws"]!!.jsonPrimitive.content
            val algorithm = assertNotNull(KeyAlgorithm.fromJose(jwk["alg"]!!.jsonPrimitive.content))
            assertEquals(jwk["kid"]!!.jsonPrimitive.content, jwkThumbprint(jwk), algorithm.jose)
            val key = VerificationKey.fromJwk(jwk)
            assertEquals(algorithm, KeyAlgorithm.of(key.publicKey!!))
            val (header, payload, signature) = jwt.split('.')
            val data = "$header.$payload".encodeToByteArray()
            val bytes = java.util.Base64.getUrlDecoder().decode(signature)
            assertTrue(key.verify(algorithm.jose, data, bytes), algorithm.jose)
            assertTrue(!key.verify(algorithm.jose, data + 1, bytes), "${algorithm.jose}: other data")
            // The parameter set is part of the key: a header naming another one is refused.
            assertTrue(mlDsa.filter { it != algorithm }.none { runBlocking { runCatching { key.verify(it.jose, data, bytes) }.getOrDefault(false) } })
        }
        val cose = vectors["cose"]!!.jsonObject
        val key = Cbor.decode(cose["key"]!!.jsonPrimitive.content.fromHex()).asCoseKey.publicKey
        assertEquals(KeyAlgorithm.ML_DSA_44, KeyAlgorithm.of(key))
        val sign1 = (Cbor.decode(cose["sign1"]!!.jsonPrimitive.content.fromHex()) as Tagged).also { assertEquals(18L, it.tagNumber) }.taggedItem.asCoseSign1
        assertEquals(-48L, sign1.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber)
        Cose.coseSign1Check(key, null, sign1, Algorithm.ML_DSA_44)
        val changed = CoseSign1(sign1.protectedHeaders, sign1.unprotectedHeaders, sign1.signature, sign1.payload!! + 1)
        assertFails { Cose.coseSign1Check(key, null, changed, Algorithm.ML_DSA_44) }
    }

    /** Every algorithm of the table, so one added later is covered: JWS, COSE, and the key in each written form. */
    @Test
    fun everyDeviceKeyAlgorithmRoundTrips() = runBlocking<Unit> {
        val resolver = DidResolver(client)
        for (a in KeyAlgorithm.entries) {
            val key = a.createPrivateKey()
            val pub = key.publicKey
            assertEquals(a, KeyAlgorithm.of(pub))
            assertEquals(pub, PublicKey.fromJwk(pub.toJwk()))
            assertEquals(pub, a.decodePublicKey(a.encodePublicKey(pub)))
            assertEquals(a, KeyAlgorithm.ofMulticodec(a.multicodec.toLong()))
            val did = DidKeys.didKey(pub)
            assertEquals(pub, resolver.resolveKey(did, DidKeys.verificationMethod(did)).key.publicKey, "did:key ${a.jose}")
            for (d in listOf(DidKeys.didJwk(pub), DidKeys.didKeyJwkJcs(pub))) {
                assertEquals(pub, resolver.resolveKey(d, DidKeys.verificationMethod(d)).key.publicKey, "$a ${d.take(20)}")
            }
            val jwt = buildJwt(type = "test+jwt", key = AsymmetricKey.anonymous(key)) { put("n", 1) }
            Jws.parse(jwt).verify(VerificationKey.of(pub))
            assertFails { Jws.parse(jwt).verify(VerificationKey.of(a.createPrivateKey().publicKey)) }
        }
        // mldsa-44-pub, mldsa-65-pub and mldsa-87-pub in the multicodec table.
        assertEquals(listOf(0x1210, 0x1211, 0x1212), listOf(KeyAlgorithm.ML_DSA_44, KeyAlgorithm.ML_DSA_65, KeyAlgorithm.ML_DSA_87).map { it.multicodec })
        assertNull(KeyAlgorithm.fromJose("ML-DSA-65-ES256"), "composite signatures are a draft and not in the table")
    }

    /** A chain signed with ML-DSA up to its root is judged like any other. */
    @Test
    fun certificateChainsAreValidated() = runBlocking<Unit> {
        val pki = TestPki.create()
        val w = WalletFixture().init(pki)
        val chain = pki.postQuantumSigner.certChain.certificates
        assertEquals("DIW TEST ML-DSA IACA", w.trust.match(TrustRole.ISSUER, chain)?.metadata?.displayName)
        assertEquals("DIW TEST ML-DSA IACA", w.trust.match(TrustRole.ISSUER, chain + pki.postQuantumIacaCert)?.metadata?.displayName)
        // The same names from another root: the signature decides.
        val other = TestPki.create()
        assertNull(w.trust.match(TrustRole.ISSUER, other.postQuantumSigner.certChain.certificates))
        assertIs<VerificationKey.MlDsa>(VerificationKey.fromCertificate(chain.first()))
    }

    /** The keys survive the directory a development server keeps them in, including one written before they existed. */
    @Test
    fun testPkiKeepsItsPostQuantumIssuer() = runBlocking<Unit> {
        val dir = java.nio.file.Files.createTempDirectory("diw-pki").toFile()
        try {
            val first = TestPki.create(dir)
            assertEquals(first.postQuantumIacaCert, TestPki.create(dir).postQuantumIacaCert)
            dir.listFiles()!!.filter { "ml-dsa" in it.name }.forEach { it.delete() }
            val upgraded = TestPki.create(dir)
            assertEquals(first.iacaCert, upgraded.iacaCert)
            val jwt = buildJwt(type = "test+jwt", key = TestPki.create(dir).postQuantumSigner) { put("n", 1) }
            Jws.parse(jwt).verify(VerificationKey.fromCertificate(upgraded.postQuantumSigner.certChain.certificates.first()))
        } finally {
            dir.deleteRecursively()
        }
    }

    /** A verifier may sign its request with ML-DSA; a changed request is refused. */
    @Test
    fun requestObjectsSignedWithMlDsaAreAccepted() = runBlocking<Unit> {
        val key = KeyAlgorithm.ML_DSA_65.createPrivateKey()
        val did = DidKeys.didJwk(key.publicKey)
        val clientId = "decentralized_identifier:$did"
        suspend fun request(signer: AsymmetricKey) = buildJwt(type = "oauth-authz-req+jwt", key = signer) {
            put("client_id", clientId)
            put("response_type", "vp_token")
            put("response_mode", "direct_post")
            put("response_uri", "https://verifier.example/callback")
            put("nonce", "a-nonce-that-is-long-enough")
            putJsonObject("dcql_query") { putJsonArray("credentials") { } }
        }
        val policy = PresentationPolicy()
        val validator = RequestValidator(TrustRegistry(EphemeralStorage(), EnvironmentPolicy()), DidResolver(client, false), policy, false)
        suspend fun validate(jwt: String) = validator.validate(
            RequestResolver(client, policy, false).fromUri(URLBuilder("openid4vp://").apply {
                parameters.append("client_id", clientId); parameters.append("request", jwt)
            }.buildString()),
        )
        val kid = DidKeys.verificationMethod(did)
        assertEquals("decentralized_identifier", validate(request(AsymmetricKey.NamedExplicit(kid, key))).verifier.clientId.prefix.wire)
        val stranger = KeyAlgorithm.ML_DSA_65.createPrivateKey()
        assertFailsWith<ProtocolException> { validate(request(AsymmetricKey.NamedExplicit(kid, stranger))) }
    }

    /** What the wallet publishes about itself comes from the table, and claims no post-quantum encryption. */
    @Test
    fun advertisedAlgorithmsFollowTheTable() = runBlocking<Unit> {
        assertTrue(KeyAlgorithm.joseNames.containsAll(mlDsa.map { it.jose }))
        assertTrue(KeyAlgorithm.coseIdentifiers.containsAll(listOf(-7, -48, -49, -50)))
        assertEquals(KeyAlgorithm.ES256.jose, KeyAlgorithm.joseNames.first(), "the most interoperable one first")
        assertEquals(listOf("ECDH-ES"), Jwe.algorithms)
        // An ML-KEM key in a verifier's JWKS is skipped, not mistaken for one of ours.
        val kem = Crypto.createMlKemPrivateKey(Algorithm.ML_KEM_768).publicKey.toJwk()
        assertNull(Jwe.recipient(listOf(kem)))
        val ec = JsonObject(Jwe.default.createKey().publicKey.toJwk() + ("kid" to JsonPrimitive("ec")))
        assertEquals("ec", Jwe.recipient(listOf(kem, ec))?.kid)
        assertNull(Jwe.methodOf(KeyAlgorithm.ML_DSA_65.createPrivateKey()))
    }
}
