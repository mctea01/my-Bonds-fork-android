package diw.testservers.w3c

import diw.testservers.TestPki
import diw.wallet.core.jose.signJws
import org.multipaz.storage.ephemeral.EphemeralStorage
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.verifier.CheckStatus
import diw.wallet.core.verifier.PresentationVerifier
import diw.wallet.core.verifier.VerifierSession
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.mdoc.util.MdocUtil
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Clock

/** A jwt_vc_json credential whose issuer key comes from x5c needs no DID resolver: a verifier without one still checks it. */
class JwtVcX509IssuerTest {
    @Test fun anX5cIssuedCredentialIsVerifiedWithoutADidResolver() = runBlocking<Unit> {
        val pki = TestPki.create()
        val root = pki.readerRootCert
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val cert = MdocUtil.generateReaderCertificate(
            readerRootKey = pki.readerRoot,
            readerKey = key.publicKey,
            subject = X500Name.fromName("CN=Issuer test,C=TW"),
            dnsName = "issuer.example.invalid",
            serial = ASN1Integer.fromRandom(128),
            validFrom = root.validityNotBefore,
            validUntil = root.validityNotAfter,
        )
        val now = Clock.System.now().epochSeconds
        val credential = signJws(
            buildJsonObject {
                put("alg", "ES256"); put("typ", "JWT")
                putJsonArray("x5c") { listOf(cert, root).forEach { add(Base64.encode(it.encoded.toByteArray())) } }
            },
            buildJsonObject {
                put("iss", "https://issuer.example.invalid"); put("nbf", now - 60); put("exp", now + 86_400)
                putJsonObject("vc") {
                    putJsonArray("@context") { add("https://www.w3.org/2018/credentials/v1") }
                    putJsonArray("type") { add("VerifiableCredential"); add("EmployeeCard") }
                    put("issuer", "https://issuer.example.invalid")
                    putJsonObject("credentialSubject") { put("name", "Test") }
                }
            },
            AsymmetricKey.AnonymousExplicit(key, Algorithm.ES256),
        )
        val dcql = Json.parseToJsonElement(
            """{"credentials":[{"id":"card","format":"jwt_vc_json","require_cryptographic_holder_binding":false,"claims":[{"path":["credentialSubject","name"]}]}]}""",
        ).jsonObject
        val session = VerifierSession("nonce-0123456789abcdef", "x509_san_dns:verifier.example", "direct_post", dcql)
        val verifier = PresentationVerifier(TrustRegistry(EphemeralStorage(), EnvironmentPolicy()), org.multipaz.documenttype.DocumentTypeRepository(), null)
        val result = verifier.verifyDirectPost(mapOf("vp_token" to buildJsonObject { putJsonArray("card") { add(credential) } }.toString()), session)
        val c = result.credentials.single()
        assertEquals("card", c.queryId)
        assertEquals(CheckStatus.PASS, c.checks.single { it.name == "signature and holder binding" }.status, c.checks.toString())
        assertEquals(CheckStatus.PASS, c.checks.single { it.name == "requested claims" }.status, c.checks.toString())
        // The test root is not an issuer anchor, so trust is the only failing check.
        assertEquals(listOf("issuer trust"), c.checks.filter { it.status == CheckStatus.FAIL }.map { it.name })
    }
}
