package diw.testservers

import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.DocumentSigning
import diw.wallet.core.document.sign.SELF_ISSUED_PURPOSES
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.SignerSource
import diw.wallet.core.pki.DerWriter
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.bc.BcX509ExtensionUtils
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import java.math.BigInteger
import java.net.URLEncoder
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Date
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Instant

/**
 * The common DER writer, the wallet's self-issued certificates and ASiC-E containers made by common code, checked
 * against Bouncy Castle's encoders and verifiers.
 */
class PortableSigningTest {
    private val bc = BouncyCastleProvider()

    @Test
    fun derWriterMatchesBouncyCastle() {
        val random = Random(7)
        // Times around the UTCTime and GeneralizedTime boundary, leap days and before 1970.
        val seconds = listOf(
            -631_152_000L, -631_152_001L, 0L, 951_782_400L, 2_524_607_999L, 2_524_608_000L, 1_798_761_599L,
            -2_208_988_800L, 4_102_444_800L, 253_402_300_799L,
        ) + List(200) { random.nextLong(-3_000_000_000L, 8_000_000_000L) }
        for (s in seconds) {
            val expected = Time(Date(s * 1000)).toASN1Primitive().getEncoded(ASN1Encoding.DER)
            assertContentEquals(expected, DerWriter.time(Instant.fromEpochSeconds(s)), "time $s")
        }
        for (oid in listOf("1.2.840.113549.1.9.16.2.47", "2.16.840.1.101.3.4.2.1", "0.4.0.19122.1.5", "2.999.1234567890123", "1.3.6.1.4.1.311.60.2.1.3")) {
            assertContentEquals(ASN1ObjectIdentifier(oid).getEncoded(ASN1Encoding.DER), DerWriter.oid(oid), oid)
        }
        repeat(300) {
            val magnitude = random.nextBytes(random.nextInt(0, 40)).also { b -> if (b.isNotEmpty() && random.nextBoolean()) b[0] = 0 }
            assertContentEquals(ASN1Integer(BigInteger(1, magnitude)).getEncoded(ASN1Encoding.DER), DerWriter.integer(magnitude))
        }
        repeat(200) {
            val elements = List(random.nextInt(1, 8)) { DEROctetString(random.nextBytes(random.nextInt(0, 200))) }
            val expected = DERSet(elements.toTypedArray<ASN1Encodable>()).getEncoded(ASN1Encoding.DER)
            assertContentEquals(expected, DerWriter.setOf(elements.map { it.getEncoded(ASN1Encoding.DER) }))
        }
        // Lengths in every form.
        for (n in listOf(0, 1, 127, 128, 255, 256, 65_535, 65_536, 1_000_000)) {
            val v = ByteArray(n) { 7 }
            assertContentEquals(DEROctetString(v).getEncoded(ASN1Encoding.DER), DerWriter.octetString(v), "length $n")
        }
    }

    private class KeySigner(private val algorithm: String, private val key: java.security.PrivateKey, override val keyType: SignerKeyType, var chain: List<ByteArray>) : DocumentSigner {
        override val certificateChain: List<ByteArray> get() = chain
        override val source = SignerSource.WALLET
        override suspend fun sign(data: ByteArray): ByteArray = Signature.getInstance(algorithm).run { initSign(key); update(data); sign() }
    }

    private suspend fun selfIssued(type: SignerKeyType, name: String, purposes: List<String> = SELF_ISSUED_PURPOSES): Pair<KeySigner, X509CertificateHolder> {
        val pair = if (type == SignerKeyType.RSA) KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        else KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val signer = KeySigner(if (type == SignerKeyType.RSA) "SHA256withRSA" else "SHA256withECDSA", pair.private, type, emptyList())
        val der = DocumentSigning.selfIssuedCertificate(pair.public.encoded, name, { signer.sign(it) }, type, 365, purposes)
        signer.chain = listOf(der)
        return signer to X509CertificateHolder(der)
    }

    @Test
    fun selfIssuedCertificatesMatchBouncyCastle() = runBlocking<Unit> {
        for (type in listOf(SignerKeyType.RSA, SignerKeyType.EC_P256)) {
            val (_, cert) = selfIssued(type, "王小明, 測試=1")
            assertContentEquals(ASN1Primitive.fromByteArray(cert.encoded).getEncoded(ASN1Encoding.DER), cert.encoded, "DER")
            assertTrue(cert.isSignatureValid(JcaContentVerifierProviderBuilder().setProvider(bc).build(cert)))
            assertEquals(cert.subject, cert.issuer)
            assertEquals("王小明  測試 1", cert.subject.getRDNs(BCStyle.CN).single().first.value.toString())
            assertEquals("DIW MY WALLET self-issued", cert.subject.getRDNs(BCStyle.O).single().first.value.toString())
            assertEquals(3, cert.versionNumber)
            assertTrue(cert.serialNumber.signum() > 0)
            val days = (cert.notAfter.time - cert.notBefore.time) / 86_400_000.0
            assertTrue(days > 365 && days < 365.01, days.toString())
            val spki = SubjectPublicKeyInfo.getInstance(cert.subjectPublicKeyInfo)
            val ids = BcX509ExtensionUtils()
            assertEquals(ids.createSubjectKeyIdentifier(spki), org.bouncycastle.asn1.x509.SubjectKeyIdentifier.fromExtensions(cert.extensions))
            assertEquals(ids.createAuthorityKeyIdentifier(spki), org.bouncycastle.asn1.x509.AuthorityKeyIdentifier.fromExtensions(cert.extensions))
            assertTrue(cert.getExtension(Extension.basicConstraints).isCritical)
            assertTrue(!org.bouncycastle.asn1.x509.BasicConstraints.fromExtensions(cert.extensions).isCA)
            assertTrue(cert.getExtension(Extension.keyUsage).isCritical)
            assertEquals(KeyUsage(KeyUsage.digitalSignature or KeyUsage.nonRepudiation), KeyUsage.fromExtensions(cert.extensions))
            val eku = org.bouncycastle.asn1.x509.ExtendedKeyUsage.fromExtensions(cert.extensions)
            assertEquals(SELF_ISSUED_PURPOSES, eku.usages.map { it.id })
            assertTrue(!cert.getExtension(Extension.extendedKeyUsage).isCritical)
        }
        val (_, none) = selfIssued(SignerKeyType.EC_P256, "x", purposes = emptyList())
        assertEquals(null, none.getExtension(Extension.extendedKeyUsage))
    }

    @Test
    fun asicContainerFromCommonCode() = runBlocking<Unit> {
        val (signer, cert) = selfIssued(SignerKeyType.EC_P256, "ASiC")
        val names = listOf("中文 檔案+(1).txt", "dir/a&b.pdf", "plain.xml")
        val files = names.mapIndexed { i, n -> n to "內容 $i".encodeToByteArray() }
        val asice = DocumentSigning.buildAsic(files, signer, null)
        // mimetype first and stored, as EN 319 162-1 A.1 asks.
        assertEquals("mimetype", String(asice, 30, 8))
        assertEquals(0, (asice[8].toInt() and 0xFF) or ((asice[9].toInt() and 0xFF) shl 8))
        val entries = DocumentSigning.unzip(asice)
        assertEquals(listOf("mimetype") + names + listOf("META-INF/ASiCManifest001.xml", "META-INF/signature001.p7s"), entries.keys.toList())
        val manifest = entries.getValue("META-INF/ASiCManifest001.xml")
        val text = manifest.decodeToString()
        for (n in names) {
            val uri = URLEncoder.encode(n, "UTF-8").replace("+", "%20").replace("%2F", "/").replace("&", "&amp;")
            assertTrue("URI=\"$uri\"" in text, "$n as $uri in $text")
        }
        val sd = CMSSignedData(CMSProcessableByteArray(manifest), entries.getValue("META-INF/signature001.p7s"))
        assertTrue(sd.signerInfos.signers.single().verify(JcaSimpleSignerInfoVerifierBuilder().setProvider(bc).build(cert)))
    }
}
