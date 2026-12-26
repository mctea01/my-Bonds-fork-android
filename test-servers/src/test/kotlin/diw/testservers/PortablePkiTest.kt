package diw.testservers

import diw.wallet.core.pki.Ber
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.CmsSignedData
import diw.wallet.core.pki.CmsSigner
import diw.wallet.core.pki.Crl
import diw.wallet.core.pki.CrlReason
import diw.wallet.core.pki.Names
import diw.wallet.core.pki.OcspResponse
import diw.wallet.core.pki.Signatures
import diw.wallet.core.pki.TimeStampToken
import diw.wallet.core.pki.TimeStamps
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder
import org.bouncycastle.cert.ocsp.CertificateID
import org.bouncycastle.cert.ocsp.CertificateStatus
import org.bouncycastle.cert.ocsp.OCSPRespBuilder
import org.bouncycastle.cert.ocsp.RespID
import org.bouncycastle.cert.ocsp.RevokedStatus
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.CMSSignedDataStreamGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.bouncycastle.tsp.TSPAlgorithms
import org.bouncycastle.tsp.TimeStampRequestGenerator
import org.bouncycastle.tsp.TimeStampResponseGenerator
import org.bouncycastle.tsp.TimeStampTokenGenerator
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.util.Date
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The pure Kotlin PKI code (signatures, CMS, RFC 3161, OCSP, CRL) that iOS uses, checked against what Bouncy Castle
 * produces and accepts on the JVM.
 */
class PortablePkiTest {
    private val bc = BouncyCastleProvider()
    private val random = Random(20261218)
    private val now = Date()

    private fun keys(alg: String, spec: Any): KeyPair = KeyPairGenerator.getInstance(alg, bc).apply {
        when (spec) {
            is Int -> if (spec > 0) initialize(spec)
            is String -> initialize(ECGenParameterSpec(spec))
        }
    }.generateKeyPair()

    private fun cert(subject: String, key: KeyPair, issuer: String = subject, issuerKey: KeyPair = key, sigAlg: String = "SHA256withRSA", tsa: Boolean = false, ca: Boolean = false): X509CertificateHolder {
        val b = JcaX509v3CertificateBuilder(X500Name(issuer), BigInteger(64, java.util.Random(random.nextLong())).add(BigInteger.ONE), Date(now.time - 86_400_000), Date(now.time + 86_400_000L * 365), X500Name(subject), key.public)
        b.addExtension(Extension.subjectKeyIdentifier, false, JcaX509ExtensionUtils().createSubjectKeyIdentifier(key.public))
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        if (tsa) b.addExtension(Extension.extendedKeyUsage, true, ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
        return b.build(JcaContentSignerBuilder(sigAlg).setProvider(bc).build(issuerKey.private))
    }

    private fun sign(alg: String, key: KeyPair, data: ByteArray, pss: PSSParameterSpec? = null): ByteArray = Signature.getInstance(alg, bc).run {
        if (pss != null) setParameter(pss)
        initSign(key.private); update(data); sign()
    }

    private class Case(val name: String, val keys: KeyPair, val jca: String, val algorithm: ByteArray, val pss: PSSParameterSpec? = null)

    private fun algId(oid: String, params: org.bouncycastle.asn1.ASN1Encodable? = null) = AlgorithmIdentifier(ASN1ObjectIdentifier(oid), params).encoded

    private fun cases(): List<Case> {
        val rsa = keys("RSA", 2048)
        val rsa3072 = keys("RSA", 3072)
        val pss = PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)
        val pssParams = org.bouncycastle.asn1.pkcs.RSASSAPSSparams(
            AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256),
            AlgorithmIdentifier(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_mgf1, AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
            org.bouncycastle.asn1.ASN1Integer(32), org.bouncycastle.asn1.ASN1Integer(1),
        )
        val pss512 = PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1)
        val pss512Params = org.bouncycastle.asn1.pkcs.RSASSAPSSparams(
            AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512),
            AlgorithmIdentifier(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_mgf1, AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512)),
            org.bouncycastle.asn1.ASN1Integer(64), org.bouncycastle.asn1.ASN1Integer(1),
        )
        return listOf(
            Case("RSA SHA-1", rsa, "SHA1withRSA", algId("1.2.840.113549.1.1.5", org.bouncycastle.asn1.DERNull.INSTANCE)),
            Case("RSA SHA-256", rsa, "SHA256withRSA", algId("1.2.840.113549.1.1.11", org.bouncycastle.asn1.DERNull.INSTANCE)),
            Case("RSA SHA-384", rsa3072, "SHA384withRSA", algId("1.2.840.113549.1.1.12")),
            Case("RSA SHA-512", rsa, "SHA512withRSA", algId("1.2.840.113549.1.1.13", org.bouncycastle.asn1.DERNull.INSTANCE)),
            Case("RSA SHA3-256", rsa, "SHA3-256withRSA", algId("2.16.840.1.101.3.4.3.14")),
            Case("RSA-PSS SHA-256", rsa, "RSASSA-PSS", algId("1.2.840.113549.1.1.10", pssParams), pss),
            Case("RSA-PSS SHA-512 3072", rsa3072, "RSASSA-PSS", algId("1.2.840.113549.1.1.10", pss512Params), pss512),
            Case("ECDSA P-256", keys("EC", "secp256r1"), "SHA256withECDSA", algId("1.2.840.10045.4.3.2")),
            Case("ECDSA P-384", keys("EC", "secp384r1"), "SHA384withECDSA", algId("1.2.840.10045.4.3.3")),
            Case("ECDSA P-521", keys("EC", "secp521r1"), "SHA512withECDSA", algId("1.2.840.10045.4.3.4")),
            Case("ECDSA P-521 SHA-256", keys("EC", "secp521r1"), "SHA256withECDSA", algId("1.2.840.10045.4.3.2")),
            Case("ECDSA secp256k1", keys("EC", "secp256k1"), "SHA256withECDSA", algId("1.2.840.10045.4.3.2")),
            Case("ECDSA brainpoolP256r1", keys("EC", "brainpoolP256r1"), "SHA256withECDSA", algId("1.2.840.10045.4.3.2")),
            Case("ECDSA brainpoolP384r1", keys("EC", "brainpoolP384r1"), "SHA384withECDSA", algId("1.2.840.10045.4.3.3")),
            Case("ECDSA brainpoolP512r1", keys("EC", "brainpoolP512r1"), "SHA512withECDSA", algId("1.2.840.10045.4.3.4")),
            Case("SM2 SM3", keys("EC", "sm2p256v1"), "SM3withSM2", algId("1.2.156.10197.1.501")),
        )
    }

    @Test
    fun signaturesMatchBouncyCastle() {
        for (c in cases()) {
            val spki = c.keys.public.encoded
            repeat(4) { round ->
                val data = random.nextBytes(random.nextInt(0, 3000))
                val sig = sign(c.jca, c.keys, data, c.pss)
                assertEquals(true, Signatures.verify(spki, c.algorithm, data, sig), "${c.name} round $round")
                val other = data + byteArrayOf(1)
                assertEquals(false, Signatures.verify(spki, c.algorithm, other, sig), "${c.name} other data")
                val bad = sig.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 0x10).toByte() }
                assertEquals(false, Signatures.verify(spki, c.algorithm, data, bad), "${c.name} altered signature")
            }
        }
    }

    @Test
    fun cmsKeyAlgorithmsTakeTheSignerDigest() {
        // CMS signers often name only the key algorithm (rsaEncryption, ecPublicKey) and the digest separately.
        val rsa = keys("RSA", 2048)
        val ec = keys("EC", "secp384r1")
        val data = random.nextBytes(500)
        assertEquals(true, Signatures.verify(rsa.public.encoded, algId("1.2.840.113549.1.1.1", org.bouncycastle.asn1.DERNull.INSTANCE), data, sign("SHA384withRSA", rsa, data), "2.16.840.1.101.3.4.2.2"))
        assertEquals(true, Signatures.verify(ec.public.encoded, algId("1.2.840.10045.2.1"), data, sign("SHA256withECDSA", ec, data), "2.16.840.1.101.3.4.2.1"))
        val hash = MessageDigest.getInstance("SHA-256").digest(data)
        assertEquals(true, Signatures.verifyDigest(rsa.public.encoded, algId("1.2.840.113549.1.1.11"), "2.16.840.1.101.3.4.2.1", hash, sign("SHA256withRSA", rsa, data)))
        assertEquals(false, Signatures.verifyDigest(rsa.public.encoded, algId("1.2.840.113549.1.1.11"), "2.16.840.1.101.3.4.2.3", hash, sign("SHA256withRSA", rsa, data)))
        // An unknown algorithm is reported as unsupported, not as a bad signature.
        assertNull(Signatures.verify(rsa.public.encoded, algId("1.2.3.4"), data, ByteArray(256)))
    }

    @Test
    fun certificatesAndNames() {
        val rootKey = keys("RSA", 2048)
        val root = cert("CN=Portable Root,O=測試機構,C=TW", rootKey, ca = true)
        val leafKey = keys("EC", "secp256r1")
        val leaf = cert("CN=Leaf\\, Signer+SERIALNUMBER=A123,OU=Unit,O=測試機構,C=TW", leafKey, issuer = "CN=Portable Root,O=測試機構,C=TW", issuerKey = rootKey)
        val r = Cert.parse(root.encoded)
        val l = Cert.parse(leaf.encoded)
        assertTrue(r.selfSigned)
        assertTrue(l.issuedBy(r))
        assertFalse(r.issuedBy(l))
        assertEquals(leaf.serialNumber.toString(16), l.serialHex)
        assertEquals(leaf.subject.toString(), Names.text(l.subject))
        assertEquals(root.subject.toString(), Names.text(r.subject))
        assertEquals("Portable Root", Names.cn(r.subject))
        assertTrue(l.validAt(kotlin.time.Clock.System.now()))
        // The same name in another string type still matches (RFC 5280 7.1).
        val printable = X500Name("CN=portable  root,O=測試機構,C=TW").encoded
        assertTrue(Names.equal(printable, r.subject))
        // A certificate naming its issuer in another case still chains to the anchor (as JDK PKIX and OpenSSL accept).
        val lower = Cert.parse(cert("CN=Lower Leaf,C=TW", leafKey, issuer = "CN=portable root,O=測試機構,C=TW", issuerKey = rootKey).encoded)
        assertTrue(lower.issuedBy(r))
        assertEquals(1, Cert.allIn(("-----BEGIN CERTIFICATE-----\n" + java.util.Base64.getMimeEncoder().encodeToString(root.encoded) + "\n-----END CERTIFICATE-----\n").toByteArray()).size)
    }

    private fun signerInfo(key: KeyPair, cert: X509CertificateHolder, alg: String, ski: Boolean = false) =
        JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().setProvider(bc).build()).let { b ->
            if (ski) b.build(JcaContentSignerBuilder(alg).setProvider(bc).build(key.private), JcaX509ExtensionUtils().createSubjectKeyIdentifier(cert.subjectPublicKeyInfo).keyIdentifier)
            else b.build(JcaContentSignerBuilder(alg).setProvider(bc).build(key.private), cert)
        }

    @Test
    fun cmsSignedDataInDerAndBer() {
        val content = random.nextBytes(4000)
        for ((alg, key) in listOf("SHA256withRSA" to keys("RSA", 2048), "SHA384withECDSA" to keys("EC", "secp384r1"), "SM3withSM2" to keys("EC", "sm2p256v1"))) {
            val c = cert("CN=CMS $alg", key, sigAlg = alg)
            for (ski in listOf(false, true)) for (encapsulate in listOf(false, true)) {
                val gen = CMSSignedDataGenerator()
                gen.addSignerInfoGenerator(signerInfo(key, c, alg, ski))
                gen.addCertificates(JcaCertStore(listOf(c)))
                val der = gen.generate(CMSProcessableByteArray(content), encapsulate).encoded
                // The stream generator writes BER with indefinite lengths and a constructed OCTET STRING.
                val stream = CMSSignedDataStreamGenerator().apply {
                    addSignerInfoGenerator(signerInfo(key, c, alg, ski))
                    addCertificates(JcaCertStore(listOf(c)))
                }
                val bos = ByteArrayOutputStream()
                stream.open(bos, encapsulate).use { it.write(content) }
                val ber = bos.toByteArray()
                for ((label, bytes) in listOf("DER" to der, "BER" to ber, "padded" to der + ByteArray(300))) {
                    val sd = CmsSignedData.parse(bytes)
                    val name = "$alg $label ski=$ski encapsulated=$encapsulate"
                    assertEquals(1, sd.signers.size, name)
                    val cc = Cert.parse(sd.certificates.single())
                    val s = sd.signers.single()
                    assertTrue(s.matches(cc), name)
                    if (encapsulate) assertContentEquals(content, sd.content, name)
                    val signed = sd.content ?: content
                    assertEquals(CmsSigner.Outcome.VALID, s.verify(cc, signed), name)
                    assertEquals(CmsSigner.Outcome.DIGEST_MISMATCH, s.verify(cc, signed + byteArrayOf(0)), name)
                    val digest = MessageDigest.getInstance(if (alg == "SM3withSM2") "SM3" else alg.substringBefore("with").replace("SHA", "SHA-"), bc).digest(content)
                    assertEquals(CmsSigner.Outcome.VALID, s.verify(cc, null, digest), name)
                    assertNotNull(s.signingTime, name)
                }
            }
        }
        assertTrue(Ber.normalize(byteArrayOf(0x30, 0x80.toByte(), 0x02, 0x01, 0x05, 0, 0)).contentEquals(byteArrayOf(0x30, 3, 2, 1, 5)))
    }

    @Test
    fun cmsWithoutSignedAttributes() {
        val key = keys("RSA", 2048)
        val c = cert("CN=Direct", key)
        val content = random.nextBytes(1234)
        val gen = CMSSignedDataGenerator()
        gen.addSignerInfoGenerator(JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().setProvider(bc).build())
            .setDirectSignature(true).build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(key.private), c))
        gen.addCertificates(JcaCertStore(listOf(c)))
        val sd = CmsSignedData.parse(gen.generate(CMSProcessableByteArray(content), false).encoded)
        val s = sd.signers.single()
        assertNull(s.signedAttributesEncoded)
        val cc = Cert.parse(c.encoded)
        assertEquals(CmsSigner.Outcome.VALID, s.verify(cc, content))
        assertEquals(CmsSigner.Outcome.SIGNATURE_MISMATCH, s.verify(cc, content + byteArrayOf(1)))
        assertEquals(CmsSigner.Outcome.VALID, s.verify(cc, null, MessageDigest.getInstance("SHA-256").digest(content)))
    }

    @Test
    fun rfc3161TokensAndResponses() {
        val tsaKey = keys("RSA", 2048)
        val tsa = cert("CN=Portable TSA", tsaKey, tsa = true)
        val data = random.nextBytes(777)
        for (essV2 in listOf(true, false)) {
            val gen = TimeStampTokenGenerator(
                JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().setProvider(bc).build())
                    .build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(tsaKey.private), tsa),
                JcaDigestCalculatorProviderBuilder().setProvider(bc).build().get(AlgorithmIdentifier(if (essV2) NISTObjectIdentifiers.id_sha256 else OIWObjectIdentifiers.idSHA1)),
                ASN1ObjectIdentifier("1.2.3.4.2"),
            ).apply { addCertificates(JcaCertStore(listOf(tsa))) }
            val req = TimeStampRequestGenerator().apply { setCertReq(true) }.generate(TSPAlgorithms.SHA256, MessageDigest.getInstance("SHA-256").digest(data), BigInteger.valueOf(42))
            val resp = TimeStampResponseGenerator(gen, TSPAlgorithms.ALLOWED).generate(req, BigInteger.valueOf(7), now).encoded
            val token = TimeStamps.tokenOf(resp)
            val t = TimeStampToken.parse(token)
            assertEquals("1.2.3.4.2", t.info.policy)
            assertEquals("2.16.840.1.101.3.4.2.1", t.info.hashAlgorithm)
            assertContentEquals(MessageDigest.getInstance("SHA-256").digest(data), t.info.imprint)
            assertEquals(now.time / 1000, t.info.genTime.epochSeconds)
            assertEquals("2a", Names.serialHex(t.info.nonce!!))
            val c = assertNotNull(t.tsaCertificate())
            assertNull(t.validate(c), "ESS v2=$essV2")
            assertContentEquals(token, TimeStamps.tokenOf(token))
        }
        // Another certificate is not the one the ESS attribute names, even with the same subject and key.
        val gen = TimeStampTokenGenerator(
            JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().setProvider(bc).build())
                .build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(tsaKey.private), tsa),
            JcaDigestCalculatorProviderBuilder().setProvider(bc).build().get(AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
            ASN1ObjectIdentifier("1.2.3.4.2"),
        )
        val t = TimeStampToken.parse(gen.generate(TimeStampRequestGenerator().generate(TSPAlgorithms.SHA256, ByteArray(32)), BigInteger.ONE, now).encoded)
        assertNull(t.tsaCertificate())
        val twin = cert("CN=Portable TSA", tsaKey, tsa = true)
        assertEquals("certificate hash does not match certID hash.", t.validate(Cert.parse(twin.encoded)))
        assertNull(t.validate(Cert.parse(tsa.encoded)))
    }

    @Test
    fun timeStampRequestsAndResponses() {
        val digest = random.nextBytes(32)
        for (nonce in listOf(random.nextBytes(8), byteArrayOf(0x80.toByte(), 1, 2, 3, 4, 5, 6, 7), byteArrayOf(0, 0, 1, 2, 3, 4, 5, 6))) {
            val ours = diw.wallet.core.document.SignedFileInspection.timestampRequestForDigest(digest, nonce)
            val theirs = TimeStampRequestGenerator().apply { setCertReq(true) }.generate(TSPAlgorithms.SHA256, digest, BigInteger(1, nonce)).encoded
            assertContentEquals(theirs, ours)
        }
        val gen = TimeStampResponseGenerator(TimeStampTokenGenerator(
            JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().setProvider(bc).build())
                .build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(keys("RSA", 2048).private), cert("CN=TSA", keys("RSA", 2048), tsa = true)),
            JcaDigestCalculatorProviderBuilder().setProvider(bc).build().get(AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
            ASN1ObjectIdentifier("1.2.3.4.2"),
        ), TSPAlgorithms.ALLOWED)
        val refused = gen.generateFailResponse(org.bouncycastle.asn1.cmp.PKIStatus.REJECTION, org.bouncycastle.asn1.cmp.PKIFailureInfo.badAlg, "policy refused").encoded
        val e = kotlin.runCatching { diw.wallet.core.document.SignedFileInspection.timestampToken(refused) }.exceptionOrNull()
        assertTrue(e is IllegalStateException && e.message!!.endsWith("policy refused"), e.toString())
        assertTrue(diw.wallet.core.document.SignedFileInspection.isTimestamp(refused))
    }

    @Test
    fun ocspAndCrl() {
        val caKey = keys("RSA", 2048)
        val ca = cert("CN=Portable CA", caKey, ca = true)
        val good = cert("CN=Good", keys("EC", "secp256r1"), issuer = "CN=Portable CA", issuerKey = caKey)
        val bad = cert("CN=Revoked", keys("EC", "secp256r1"), issuer = "CN=Portable CA", issuerKey = caKey)
        val revokedAt = Date((now.time - 3_600_000) / 1000 * 1000)
        val digests = JcaDigestCalculatorProviderBuilder().setProvider(bc).build()
        val b = BasicOCSPRespBuilder(RespID(ca.subject))
        b.addResponse(CertificateID(digests.get(CertificateID.HASH_SHA1), ca, good.serialNumber), CertificateStatus.GOOD)
        b.addResponse(CertificateID(digests.get(CertificateID.HASH_SHA1), ca, bad.serialNumber), RevokedStatus(revokedAt, org.bouncycastle.asn1.x509.CRLReason.keyCompromise))
        val basic = b.build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(caKey.private), arrayOf(ca), now)
        val wrapped = OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic).encoded
        val caC = Cert.parse(ca.encoded)
        val goodC = Cert.parse(good.encoded)
        val badC = Cert.parse(bad.encoded)
        for (raw in listOf(wrapped, basic.encoded)) {
            val o = OcspResponse.parse(raw)
            assertTrue(o.signedBy(caC))
            assertFalse(o.signedBy(goodC))
            assertEquals(1, o.certificates.size)
            assertEquals(now.time / 1000, o.producedAt.epochSeconds)
            val g = o.responses.single { it.matches(goodC, caC) }
            assertEquals(OcspResponse.Status.Good, g.status)
            val r = o.responses.single { it.matches(badC, caC) }.status as OcspResponse.Status.Revoked
            assertEquals(revokedAt.time / 1000, r.time.epochSeconds)
            assertEquals(CrlReason.KEY_COMPROMISE, r.reason)
            assertFalse(o.responses.any { it.matches(goodC, goodC) })
        }
        val crl = X509v2CRLBuilder(ca.subject, now).apply {
            setNextUpdate(Date(now.time + 86_400_000))
            addCRLEntry(bad.serialNumber, revokedAt, org.bouncycastle.asn1.x509.CRLReason.superseded)
            addCRLEntry(BigInteger.valueOf(99), revokedAt, org.bouncycastle.asn1.x509.CRLReason.unspecified)
        }.build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(caKey.private)).encoded
        val pem = ("-----BEGIN X509 CRL-----\n" + java.util.Base64.getMimeEncoder().encodeToString(crl) + "\n-----END X509 CRL-----\n").toByteArray()
        for (raw in listOf(crl, pem)) {
            val c = Crl.parse(raw)
            assertTrue(c.signedBy(caC))
            assertFalse(c.signedBy(goodC))
            assertTrue(Names.equal(c.issuer, caC.subject))
            assertEquals(2, c.size)
            assertNull(c.entry(goodC.serial))
            val e = assertNotNull(c.entry(badC.serial))
            assertEquals(revokedAt.time / 1000, e.date.epochSeconds)
            assertEquals(CrlReason.SUPERSEDED, e.reason)
            assertNotNull(c.nextUpdate)
        }
    }

    @Test
    fun keysOfEveryCurve() {
        for (curve in listOf("secp256r1", "secp384r1", "secp521r1", "secp256k1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1", "sm2p256v1")) {
            val k = keys("EC", curve)
            val parsed = Signatures.key(k.public.encoded)
            assertTrue(parsed is Signatures.Key.Ec, curve)
            val oid = SubjectPublicKeyInfo.getInstance(k.public.encoded).algorithm.parameters.toString()
            assertEquals(oid, parsed.curveOid, curve)
        }
        val rsa = Signatures.key(keys("RSA", 3072).public.encoded)
        assertTrue(rsa is Signatures.Key.Rsa && rsa.bits == 3072)
        // Ed25519 (RFC 8419) is checked through the crypto chain.
        val ed = keys("Ed25519", 0)
        assertTrue(Signatures.key(ed.public.encoded) is Signatures.Key.Ed25519)
        val edAlg = org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.ASN1ObjectIdentifier(Signatures.ED25519)).encoded
        val message = "RFC 8419".encodeToByteArray()
        val edSig = java.security.Signature.getInstance("Ed25519", bc).run { initSign(ed.private); update(message); sign() }
        assertEquals(true, Signatures.verify(ed.public.encoded, edAlg, message, edSig))
        assertEquals(false, Signatures.verify(ed.public.encoded, edAlg, message + 1, edSig))
        // CMSObjectIdentifiers is referenced so that the TSTInfo content type constant stays in step with Bouncy Castle.
        assertEquals(CMSObjectIdentifiers.signedData.id, CmsSignedData.SIGNED_DATA)
        assertEquals(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_ct_TSTInfo.id, CmsSignedData.TST_INFO)
    }
    @Test
    fun zeroPaddedContentsKeepOnlyTheFirstObject() {
        // adbe.x509.rsa_sha1 keeps the signature in a DER OCTET STRING, CMS in a SEQUENCE; both are padded with zeros.
        val signature = ByteArray(300) { (it * 7 + 1).toByte() }
        val octets = org.bouncycastle.asn1.DEROctetString(signature).encoded
        val sequence = org.bouncycastle.asn1.DERSequence(org.bouncycastle.asn1.DEROctetString(signature)).encoded
        for (der in listOf(octets, sequence)) {
            val padded = der + ByteArray(512)
            kotlin.test.assertContentEquals(der, diw.wallet.core.document.SignedFileInspection.trimDer(padded))
        }
        val parsed = diw.wallet.core.x509.Der.parse(diw.wallet.core.document.SignedFileInspection.trimDer(octets + ByteArray(64)))
        kotlin.test.assertContentEquals(signature, parsed.content)
    }
}
