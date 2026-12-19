package diw.testservers

import diw.wallet.core.did.DidKeys
import diw.wallet.core.did.DidResolver
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.document.derived.DerivedDocument
import diw.wallet.core.document.derived.OpenPgpJwsSigner
import diw.wallet.core.document.derived.SelfIssuedSignature
import diw.wallet.core.document.derived.TravelDocumentPhotoId
import diw.wallet.core.document.pgp.OpenPgp
import diw.wallet.core.document.pgp.OpenPgpTapSigner
import diw.wallet.core.document.pgp.OpenPgpTrust
import diw.wallet.core.document.pgp.OpenPgpTrustedKey
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.SignerSource
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.holder.HolderKey
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.verifier.CheckStatus
import diw.wallet.core.verifier.PresentationVerifier
import diw.wallet.core.verifier.VerifierSession
import diw.wallet.core.verifier.declaration.CertificateJwsSigner
import diw.wallet.core.verifier.declaration.JwsSigner
import diw.wallet.core.zktls.WebProofCredentials
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respondError
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.putJsonArray
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.multipaz.cbor.Cbor
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X509Cert
import org.multipaz.sdjwt.SdJwt
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Credentials the wallet issues itself, signed with the holder's own key instead of the wallet's
 * (docs/design/self-issued-keys.md): an X.509 certificate (RS256, ES256 with x5c) or an OpenPGP card (an OpenPGP
 * detached signature as the JWS signature). The verifier checks the signature, rates the signer as a document signer
 * or by the OpenPGP list, never above T2, and refuses a credential whose signature or issuer does not match.
 */
class SelfIssuedKeysTest {
    private val bc = BouncyCastleProvider()
    private val now = Date()

    private fun rsa(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun cert(subject: String, issuer: String, key: KeyPair, signer: PrivateKey, ca: Boolean, digitalSignature: Boolean = true, issuerKey: java.security.PublicKey = rootKey.public): X509CertificateHolder {
        val b = JcaX509v3CertificateBuilder(X500Name(issuer), BigInteger.valueOf(System.nanoTime()), Date(now.time - 86_400_000), Date(now.time + 86_400_000L * 365), X500Name(subject), key.public)
        val ext = org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils()
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(key.public))
        b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(issuerKey))
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        b.addExtension(Extension.keyUsage, true, KeyUsage(when {
            ca -> KeyUsage.keyCertSign or KeyUsage.cRLSign
            digitalSignature -> KeyUsage.digitalSignature or KeyUsage.nonRepudiation
            else -> KeyUsage.keyEncipherment
        }))
        return b.build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(signer))
    }

    private val rootKey = rsa()
    private val root = cert("CN=Test Citizen Root,C=TW", "CN=Test Citizen Root,C=TW", rootKey, rootKey.private, true, issuerKey = rootKey.public)

    private fun signer(key: KeyPair, holder: X509CertificateHolder): DocumentSigner = object : DocumentSigner {
        override val certificateChain = listOf(holder.encoded)
        override val keyType = if (key.private.algorithm == "RSA") SignerKeyType.RSA else SignerKeyType.EC_P256
        override val source = SignerSource.PKCS12
        override suspend fun sign(data: ByteArray): ByteArray =
            Signature.getInstance(if (keyType == SignerKeyType.RSA) "SHA256withRSA" else "SHA256withECDSA").run { initSign(key.private); update(data); sign() }
    }

    private suspend fun registry(anchored: Boolean): TrustRegistry = TrustRegistry(EphemeralStorage(), EnvironmentPolicy()).also {
        if (anchored) it.addAnchor(TrustRole.DOCUMENT, TrustEnvironment.USER, X509Cert(ByteString(root.encoded)), "Test Citizen Root", official = false, source = "test")
    }

    private fun pgpTrust(vararg keys: OpenPgpTrustedKey) = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant) = TrustDecision.unknown("no X.509 here")
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
        override suspend fun openPgpKeys(): List<OpenPgpTrustedKey> = keys.toList()
    }

    private val resolver = DidResolver(HttpClient(MockEngine { respondError(HttpStatusCode.ServiceUnavailable) }))
    private val clientId = "x509_san_dns:verifier.example"
    private val nonce = "nonce-0123456789abcdef"

    private class Issued(val compact: String, val credentialKey: org.multipaz.crypto.EcPrivateKey)

    private suspend fun issue(signer: JwsSigner, vct: String = DerivedCredentials.VCT, document: DerivedDocument? = DerivedDocument("00".repeat(32), "application/pdf", 10)): Issued {
        val credentialKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val disclosures = DerivedCredentials.disclosures(listOf(
            diw.wallet.core.document.derived.DerivedClaim(DerivedCredentials.CLAIM_TITLE, "在學證明"),
            diw.wallet.core.document.derived.DerivedClaim("name", "林測試"),
        ))
        val compact = DerivedCredentials.sdJwtVc(signer, credentialKey.publicKey, document, emptyList(), disclosures, vct = vct)
        return Issued(compact, credentialKey)
    }

    private fun session(vct: String = DerivedCredentials.VCT) = VerifierSession(nonce, clientId, "direct_post", Json.parseToJsonElement(
        """{"credentials":[{"id":"doc","format":"dc+sd-jwt","meta":{"vct_values":["$vct"]},"claims":[{"path":["name"]}]}]}""",
    ).jsonObject)

    private suspend fun present(issued: Issued, compact: String = issued.compact): Map<String, String> {
        val token = SdJwt.fromCompactSerialization(compact).filter(listOf(JsonArray(listOf(JsonPrimitive("name"))))).present(
            signingKey = AsymmetricKey.anonymous(issued.credentialKey, Algorithm.ES256),
            nonce = nonce, audience = clientId, creationTime = Clock.System.now(),
        ).compactSerialization
        return mapOf("vp_token" to buildJsonObject { putJsonArray("doc") { add(token) } }.toString())
    }

    private fun verifier(registry: TrustRegistry, documentTrust: DocumentTrustSource? = null) =
        PresentationVerifier(registry, org.multipaz.documenttype.DocumentTypeRepository(), null, didResolver = resolver, documentTrust = documentTrust)

    private fun header(compact: String): JsonObject =
        Json.parseToJsonElement(compact.substringBefore('.').fromBase64Url().decodeToString()).jsonObject

    private fun payload(compact: String): JsonObject =
        Json.parseToJsonElement(compact.substringBefore('~').split('.')[1].fromBase64Url().decodeToString()).jsonObject

    @Test
    fun x509SignedCredentialIsRatedAsADocumentSigner() = runBlocking<Unit> {
        for (key in listOf(rsa(), p256())) {
            val leaf = cert("CN=林測試,C=TW", "CN=Test Citizen Root,C=TW", key, rootKey.private, false)
            val jws = CertificateJwsSigner(signer(key, leaf))
            val issued = issue(jws)
            val h = header(issued.compact)
            assertEquals(if (key.private.algorithm == "RSA") "RS256" else "ES256", (h["alg"] as JsonPrimitive).content)
            assertTrue("x5c" in h && "kid" !in h, h.toString())
            assertEquals(SelfIssuedSignature.x509Issuer(leaf.encoded), (payload(issued.compact)["iss"] as JsonPrimitive).content)
            assertTrue(SelfIssuedSignature.ownKey(issued.compact))

            // Anchored as a document signer: T2, never official, labelled self-issued.
            val anchored = verifier(registry(true)).verifyDirectPost(present(issued), session())
            assertTrue(anchored.passed, anchored.toString())
            val c = anchored.credentials.single()
            assertEquals(TrustTier.T2, c.issuerTrust.tier, c.toString())
            assertFalse(c.issuerTrust.official)
            assertTrue(TrustLabel.SELF_ISSUED in c.issuerTrust.labels)
            assertTrue(c.derived)
            assertEquals("林測試", c.claims["name"])
            assertTrue(c.checks.single { it.name == "signature and holder binding" }.detail.contains("X.509"), c.checks.toString())

            // Not anchored: still the holder's statement, T3.
            val plain = verifier(registry(false)).verifyDirectPost(present(issued), session())
            assertTrue(plain.passed, plain.toString())
            assertEquals(TrustTier.T3, plain.credentials.single().issuerTrust.tier)

            // An identity bundle stands for no file and can be signed with the same key.
            val bundle = issue(jws, diw.wallet.core.document.derived.IdentityBundle.VCT, document = null)
            assertEquals(null, payload(bundle.compact)["document"])
            val bundled = verifier(registry(true)).verifyDirectPost(present(bundle), session(diw.wallet.core.document.derived.IdentityBundle.VCT))
            val b = bundled.credentials.single()
            assertEquals(CheckStatus.PASS, b.checks.single { it.name == "signature and holder binding" }.status, b.toString())
            assertEquals(TrustTier.T2, b.issuerTrust.tier, b.toString())

            // A verifier without DID resolution still checks the holder's own key.
            val noDid = PresentationVerifier(registry(true), org.multipaz.documenttype.DocumentTypeRepository(), null)
                .verifyDirectPost(present(issued), session())
            assertTrue(noDid.passed, noDid.toString())
            assertEquals(TrustTier.T2, noDid.credentials.single().issuerTrust.tier)
        }
    }

    @Test
    fun tamperedX509CredentialIsRefused() = runBlocking<Unit> {
        val key = p256()
        val leaf = cert("CN=林測試,C=TW", "CN=Test Citizen Root,C=TW", key, rootKey.private, false)
        val issued = issue(CertificateJwsSigner(signer(key, leaf)))
        val v = verifier(registry(true))
        // Another payload under the same signature.
        val parts = issued.compact.substringBefore('~').split('.')
        val changed = Json.parseToJsonElement(parts[1].fromBase64Url().decodeToString()).jsonObject.let { p ->
            JsonObject(p + ("vct" to JsonPrimitive(DerivedCredentials.VCT)) + ("iat" to JsonPrimitive(1)))
        }
        val forged = parts[0] + "." + changed.toString().encodeToByteArray().toBase64Url() + "." + parts[2] + issued.compact.substring(issued.compact.indexOf('~'))
        assertFalse(v.verifyDirectPost(present(issued, forged), session()).passed)
        // A certificate other than the one iss names.
        val otherKey = p256()
        val other = cert("CN=Someone Else,C=TW", "CN=Test Citizen Root,C=TW", otherKey, rootKey.private, false)
        assertFailsWith<ProtocolException> {
            val swapped = issue(CertificateJwsSigner(signer(otherKey, other)))
            val jwt = swapped.compact.substringBefore('~').split('.')
            val p = JsonObject(payload(swapped.compact) + ("iss" to JsonPrimitive(SelfIssuedSignature.x509Issuer(leaf.encoded))))
            SelfIssuedSignature.check(jwt[0] + "." + p.toString().encodeToByteArray().toBase64Url() + "." + jwt[2], null)
        }
        // A credential that is not self-issued may not be signed with a holder's key.
        val foreign = issue(CertificateJwsSigner(signer(key, leaf)), vct = "urn:example:other")
        val r = verifier(registry(true)).verifyDirectPost(present(foreign), session("urn:example:other"))
        assertFalse(r.passed)
    }

    @Test
    fun certificateThatMayNotSignIsT4() = runBlocking<Unit> {
        val key = p256()
        val leaf = cert("CN=林測試,C=TW", "CN=Test Citizen Root,C=TW", key, rootKey.private, false, digitalSignature = false)
        val issued = issue(CertificateJwsSigner(signer(key, leaf)))
        val r = verifier(registry(true)).verifyDirectPost(present(issued), session())
        val c = r.credentials.single()
        assertEquals(TrustTier.T4, c.issuerTrust.tier, c.toString())
        assertEquals(CheckStatus.FAIL, c.checks.single { it.name == "issuer trust" }.status)
    }

    @Test
    fun openPgpCardSignsTheCredential() = runBlocking<Unit> {
        for (kind in listOf(SimKey.ED25519, SimKey.RSA2048, SimKey.P256_ECDSA)) {
            val sim = OpenPgpCardSim(kind, null)
            val card = OpenPgpTapSigner(sim.reader(), sim.pin)
            card.load(x509 = false)
            val fingerprint = OpenPgp.hex(sim.sigFingerprint).uppercase()
            val certificate = sim.certificate.getEncoded(true)
            val issued = issue(OpenPgpJwsSigner(fingerprint, certificate) { data -> card.signDetached(data) })
            val h = header(issued.compact)
            assertEquals(SelfIssuedSignature.ALG_OPENPGP, (h["alg"] as JsonPrimitive).content)
            assertEquals(fingerprint, (h["kid"] as JsonPrimitive).content)
            assertEquals("openpgp4fpr:$fingerprint", (payload(issued.compact)["iss"] as JsonPrimitive).content)

            // The JWS signature is an OpenPGP detached signature over the signing input.
            val jwt = issued.compact.substringBefore('~')
            val input = jwt.substringBeforeLast('.').encodeToByteArray()
            val packet = jwt.substringAfterLast('.').fromBase64Url()
            assertTrue(OpenPgp.keyBodies(certificate).any { OpenPgp.verifyDetached(it, input, packet) }, "$kind")

            val verified = verifier(registry(false), pgpTrust(OpenPgpTrustedKey(certificate, "Chu", OpenPgpTrust.VERIFIED))).verifyDirectPost(present(issued), session())
            assertTrue(verified.passed, "$kind $verified")
            assertEquals(TrustTier.T2, verified.credentials.single().issuerTrust.tier, "$kind")
            assertTrue(TrustLabel.SELF_ISSUED in verified.credentials.single().issuerTrust.labels)

            // A verifier that does not list the key judges it by the certificate the credential carries: unverified.
            val unlisted = verifier(registry(false)).verifyDirectPost(present(issued), session())
            assertTrue(unlisted.passed, "$kind $unlisted")
            assertEquals(TrustTier.T3, unlisted.credentials.single().issuerTrust.tier, "$kind")

            val distrusted = verifier(registry(false), pgpTrust(OpenPgpTrustedKey(certificate, "Chu", OpenPgpTrust.DISTRUSTED))).verifyDirectPost(present(issued), session())
            assertFalse(distrusted.passed, "$kind")

            // Another fingerprint in iss than the key that signed.
            val other = OpenPgpCardSim(kind, null)
            val p = JsonObject(payload(issued.compact) + ("iss" to JsonPrimitive("openpgp4fpr:" + OpenPgp.hex(other.sigFingerprint).uppercase())))
            val parts = jwt.split('.')
            val forged = parts[0] + "." + p.toString().encodeToByteArray().toBase64Url() + "." + parts[2]
            assertFailsWith<ProtocolException> { SelfIssuedSignature.check(forged, pgpTrust(OpenPgpTrustedKey(certificate, "Chu", OpenPgpTrust.VERIFIED))) }
        }
    }

    /** Bonds "any card" (k=a) between two wallets checks a credential signed with the holder's own key the same way. */
    @Test
    fun bondsOfflineAcceptsTheHoldersOwnKey() = runBlocking<Unit> {
        val key = rsa()
        val leaf = cert("CN=林測試,C=TW", "CN=Test Citizen Root,C=TW", key, rootKey.private, false)
        val issued = issue(CertificateJwsSigner(signer(key, leaf)))
        val anchored = registry(true)
        val documentTrust = object : DocumentTrustSource {
            override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant) = anchored.decide(role, chain, at)
            override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
        }
        val req = diw.wallet.core.profile.bonds.BondsPresentationRequest.generate("查驗", diw.wallet.core.profile.bonds.BondsCredentialSource.ANY)
        val jws = diw.wallet.core.profile.bonds.BondsOfflinePresentation.presentSdJwtVc(
            req, issued.compact, AsymmetricKey.anonymous(issued.credentialKey, Algorithm.ES256), issued.credentialKey.publicKey, setOf("name"),
        )
        val r = diw.wallet.core.profile.bonds.BondsOfflineVerifier(resolver, documentTrust = documentTrust).verify(jws, req)
        assertEquals("林測試", r.claims["name"])
        assertEquals(TrustTier.T2, r.issuerTrust?.tier)
        assertTrue(TrustLabel.SELF_ISSUED in r.issuerTrust!!.labels)
        assertEquals(null, r.issuerChain)

        // Not a self-issued type: a holder's own key cannot issue it.
        val other = issue(CertificateJwsSigner(signer(key, leaf)), vct = "https://example.test/vct/other")
        val otherJws = diw.wallet.core.profile.bonds.BondsOfflinePresentation.presentSdJwtVc(
            req, other.compact, AsymmetricKey.anonymous(other.credentialKey, Algorithm.ES256), other.credentialKey.publicKey, setOf("name"),
        )
        assertFailsWith<ProtocolException> { diw.wallet.core.profile.bonds.BondsOfflineVerifier(resolver, documentTrust = documentTrust).verify(otherJws, req) }
    }

    @Test
    fun walletKeyStaysAsBefore() = runBlocking<Unit> {
        val area = SoftwareSecureArea.create(EphemeralStorage())
        val info = area.createKey(null, SoftwareCreateKeySettings.Builder().build())
        val wallet = HolderKey(area, info, shared = true, did = DidKeys.didKey(info.ecPublicKey))
        val issued = issue(SelfIssuedSignature.wallet(wallet))
        assertFalse(SelfIssuedSignature.ownKey(issued.compact))
        assertEquals(wallet.did, (payload(issued.compact)["iss"] as JsonPrimitive).content)
        val r = verifier(registry(true)).verifyDirectPost(present(issued), session())
        assertTrue(r.passed, r.toString())
        assertEquals(TrustTier.T3, r.credentials.single().issuerTrust.tier)
    }

    @Test
    fun webRecordCanBeSignedByTheHolder() = runBlocking<Unit> {
        val key = rsa()
        val leaf = cert("CN=林測試,C=TW", "CN=Test Citizen Root,C=TW", key, rootKey.private, false)
        val credentialKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val source = WebProofCredentials.Source("example.test", 443, "test-profile", "測試網頁", false, Clock.System.now().epochSeconds, emptyList(), null)
        val compact = WebProofCredentials.issueRecord(
            CertificateJwsSigner(signer(key, leaf)), credentialKey.publicKey.toJwk(), source, WebProofCredentials.METHOD_DEVICE,
            listOf(diw.wallet.core.document.derived.DerivedClaim("name", "林測試")),
        )
        val r = verifier(registry(true)).verifyDirectPost(present(Issued(compact, credentialKey)), session(WebProofCredentials.VCT_RECORD))
        assertTrue(r.passed, r.toString())
        assertEquals(TrustTier.T2, r.credentials.single().issuerTrust.tier)
    }

    @Test
    fun photoIdSignedWithTheHoldersP256Certificate() = runBlocking<Unit> {
        val key = p256()
        val leaf = cert("CN=林測試,C=TW", "CN=Test Citizen Root,C=TW", key, rootKey.private, false)
        val mrz = "P<TWNLIN<<CHE<CHUAN".padEnd(44, '<') + "3123456780TWN9001155M3001017" + "A123456789<<<<" + "24"
        fun tlv(tag: ByteArray, value: ByteArray) = tag + (if (value.size < 128) byteArrayOf(value.size.toByte()) else byteArrayOf(0x81.toByte(), value.size.toByte())) + value
        val dg1 = tlv(byteArrayOf(0x61), tlv(byteArrayOf(0x5F, 0x1F), mrz.encodeToByteArray()))
        val dump = diw.wallet.core.document.mrtd.MrtdDump(files = mapOf("DG1" to kotlin.io.encoding.Base64.encode(dg1)), access = "BAC", readAt = 0)
        val at = Clock.System.now()
        val elements = assertNotNull(TravelDocumentPhotoId.elements(dump, at))
        val device = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val signed = Cbor.decode(TravelDocumentPhotoId.issuerSigned(signer(key, leaf), listOf(leaf.encoded), elements, device, at, TravelDocumentPhotoId.validUntil(dump, at)).toByteArray())
        val sign1 = signed["issuerAuth"].asCoseSign1
        val chain = sign1.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!.asX509CertChain.certificates
        assertEquals(1, chain.size)
        assertFalse(TravelDocumentPhotoId.walletCertificate(chain))
        Cose.coseSign1Check(chain.first().ecPublicKey, null, sign1, Algorithm.ES256)
        // An RSA certificate cannot sign an mdoc.
        val rsaKey = rsa()
        val rsaLeaf = cert("CN=林測試,C=TW", "CN=Test Citizen Root,C=TW", rsaKey, rootKey.private, false)
        assertFailsWith<SigningException> {
            TravelDocumentPhotoId.issuerSigned(signer(rsaKey, rsaLeaf), listOf(rsaLeaf.encoded), elements, device, at, TravelDocumentPhotoId.validUntil(dump, at))
        }
        // The wallet's own Photo ID certificate is recognised as such.
        val area = SoftwareSecureArea.create(EphemeralStorage())
        val info = area.createKey(null, SoftwareCreateKeySettings.Builder().build())
        val wallet = HolderKey(area, info, shared = true, did = DidKeys.didKey(info.ecPublicKey))
        assertTrue(TravelDocumentPhotoId.walletCertificate(listOf(TravelDocumentPhotoId.certificate(wallet, at, TravelDocumentPhotoId.validUntil(dump, at)))))
        // The verifier side: own chain anchored as a document signer is T2, self-issued.
        val decision = SelfIssuedSignature.decision(registry(true).decide(TrustRole.DOCUMENT, chain), "林測試")
        assertEquals(TrustTier.T2, decision.tier)
        assertTrue(TrustLabel.SELF_ISSUED in decision.labels)
    }
}
