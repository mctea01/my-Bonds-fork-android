package diw.wallet.core.document

import diw.wallet.core.document.mrtd.BerTlv
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.mrtd.MrtdOids
import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRole
import kotlinx.serialization.json.put
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.tsp.TimeStampRequestGenerator
import org.bouncycastle.tsp.TimeStampTokenGenerator
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.X509Cert
import org.multipaz.webtoken.buildJwt
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Date
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Checks that this runtime can verify the signatures documents carry, through the same provider and code the
 * inspector uses: a travel document security object signed with each algorithm issuing states use, and an RFC 3161
 * time stamp, and a signature by each kind of device key. Every key and value is made up on the spot. A runtime that cannot load the provider's algorithms (a
 * native executable built without their reflection metadata) fails here instead of calling genuine documents invalid.
 */
object CryptoSelfCheck {
    data class Result(val name: String, val passed: Boolean, val detail: String? = null)

    /** Signature algorithms of document signers: the JCA name and how its key is made. */
    private val ALGORITHMS = listOf(
        "SHA256withRSA" to ("RSA" to null),
        "SHA256withRSAandMGF1" to ("RSA" to null),
        "SHA256withECDSA" to ("EC" to "secp256r1"),
        "SHA384withECDSA" to ("EC" to "secp384r1"),
        "SHA256withECDSA" to ("EC" to "brainpoolP256r1"),
        "SHA512withECDSA" to ("EC" to "brainpoolP512r1"),
    )

    private object NoTrust : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision = TrustDecision.unknown("self check")
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
    }

    private fun keys(kind: String, curve: String?): KeyPair = KeyPairGenerator.getInstance(kind, Bc.provider).apply {
        if (curve != null) initialize(ECGenParameterSpec(curve)) else initialize(2048)
    }.generateKeyPair()

    private fun cert(name: String, key: KeyPair, algorithm: String, timeStamping: Boolean = false): X509CertificateHolder {
        val now = System.currentTimeMillis()
        val b = JcaX509v3CertificateBuilder(X500Name(name), BigInteger.valueOf(now), Date(now - 86_400_000L), Date(now + 86_400_000L), X500Name(name), key.public)
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        if (timeStamping) b.addExtension(Extension.extendedKeyUsage, true, ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
        return b.build(JcaContentSignerBuilder(algorithm).setProvider(Bc.provider).build(key.private))
    }

    /** A made-up chip: DG1 and a security object over it signed with [algorithm]. */
    private fun chip(algorithm: String, kind: String, curve: String?): ByteArray {
        val mrz = "P<UTOERIKSSON<<ANNA<MARIA".padEnd(44, '<') + "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
        val dg1 = BerTlv.encode(0x61, BerTlv.encode(0x5F1F, mrz.encodeToByteArray()))
        val hashes = ASN1EncodableVector().apply {
            add(DERSequence(arrayOf(ASN1Integer(1), DEROctetString(DocCrypto.digest("SHA-256", dg1)))))
        }
        val lso = DERSequence(arrayOf(ASN1Integer(0), AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), DERSequence(hashes))).encoded
        val key = keys(kind, curve)
        val signer = cert("C=UT,CN=Self Check Document Signer", key, algorithm)
        val gen = CMSSignedDataGenerator()
        gen.addSignerInfoGenerator(JcaSignerInfoGeneratorBuilder(Bc.digestProvider()).build(JcaContentSignerBuilder(algorithm).setProvider(Bc.provider).build(key.private), signer))
        gen.addCertificates(JcaCertStore(listOf(signer)))
        val sod = BerTlv.encode(0x77, gen.generate(CMSProcessableByteArray(ASN1ObjectIdentifier(MrtdOids.LDS_SECURITY_OBJECT), lso), true).encoded)
        val files = mapOf(LdsFile.DG1.name to Base64.encode(dg1), LdsFile.SOD.name to Base64.encode(sod))
        return MrtdDump(files = files, access = "self-check", readAt = Clock.System.now().epochSeconds).encode()
    }

    private suspend fun passiveAuthentication(algorithm: String, kind: String, curve: String?): Result {
        val name = "security object $algorithm" + (curve?.let { " $it" } ?: "")
        return try {
            val report = DocumentInspector.inspect(chip(algorithm, kind, curve), null, NoTrust)
            val signature = report.signatures.firstOrNull()
            val matched = report.travelDocument?.matched.orEmpty()
            if (signature?.integrity == Check.PASS && 1 in matched) Result(name, true)
            else Result(name, false, signature?.problems?.joinToString("; ") ?: "no signature")
        } catch (e: Throwable) {
            Result(name, false, e::class.simpleName + ": " + e.message)
        }
    }

    private suspend fun timestamp(): Result {
        val name = "RFC 3161 time stamp SHA256withRSA"
        return try {
            val key = keys("RSA", null)
            val tsa = cert("C=UT,CN=Self Check TSA", key, "SHA256withRSA", timeStamping = true)
            val digest = DocCrypto.digest("SHA-256", "self check".encodeToByteArray())
            val request = TimeStampRequestGenerator().apply { setCertReq(true) }.generate(NISTObjectIdentifiers.id_sha256, digest)
            val generator = TimeStampTokenGenerator(
                JcaSignerInfoGeneratorBuilder(Bc.digestProvider()).build(JcaContentSignerBuilder("SHA256withRSA").setProvider(Bc.provider).build(key.private), tsa),
                Bc.digestProvider().get(AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
                ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1"),
            )
            generator.addCertificates(JcaCertStore(listOf(tsa)))
            val token = generator.generate(request, BigInteger.ONE, Date()).encoded
            val info = DocumentInspector.verifyTimestampDigest(token, digest, NoTrust)
            if (info.imprint == Check.PASS && info.signature == Check.PASS) Result(name, true) else Result(name, false, info.problems.joinToString("; "))
        } catch (e: Throwable) {
            Result(name, false, e::class.simpleName + ": " + e.message)
        }
    }

    /**
     * A signature with a new key of each device key algorithm, made and verified the way proofs and presentations are.
     * Post-quantum ones are found by reflection, so a stripped or native build may lack them.
     */
    suspend fun deviceKeys(): List<Result> = KeyAlgorithm.entries.map { algorithm ->
        val name = "device key ${algorithm.jose}"
        try {
            check(algorithm.supported) { "not implemented by the crypto library of this build" }
            val key = algorithm.createPrivateKey()
            val jwt = buildJwt(type = "self-check+jwt", key = AsymmetricKey.anonymous(key)) { put("n", 1) }
            Jws.parse(jwt).verify(VerificationKey.of(key.publicKey))
            Result(name, true)
        } catch (e: Throwable) {
            Result(name, false, e::class.simpleName + ": " + e.message)
        }
    }

    /** Every check, in order; all must pass. */
    suspend fun run(): List<Result> =
        ALGORITHMS.map { (algorithm, key) -> passiveAuthentication(algorithm, key.first, key.second) } + timestamp() + deviceKeys()
}
