package diw.wallet.core.document

import diw.wallet.core.pki.Cert
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRole
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.cms.SignedData
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.security.Provider
import java.util.Base64
import java.util.Date
import kotlin.time.Instant

/** BouncyCastle as an instance (never registered), for every algorithm including SM2 and SM3. */
internal object Bc {
    val provider: Provider by lazy { BouncyCastleProvider() }

    fun contentVerifier(holder: X509CertificateHolder) = JcaContentVerifierProviderBuilder().setProvider(provider).build(holder)
    fun digestProvider() = JcaDigestCalculatorProviderBuilder().setProvider(provider).build()

    fun parse(der: ByteArray): ASN1Primitive = ASN1InputStream(der).use { it.readObject() }

    fun holder(der: ByteArray): X509CertificateHolder? = runCatching { X509CertificateHolder(der) }.getOrNull()

    /** The http(s) caIssuers URLs of [h]'s Authority Information Access extension. */
    fun caIssuers(h: X509CertificateHolder): List<String> = runCatching {
        val aia = AuthorityInformationAccess.fromExtensions(h.extensions) ?: return emptyList()
        aia.accessDescriptions.filter { it.accessMethod == AccessDescription.id_ad_caIssuers }
            .mapNotNull { d -> d.accessLocation.takeIf { it.tagNo == GeneralName.uniformResourceIdentifier }?.name?.toString() }
            .filter { it.startsWith("http://") || it.startsWith("https://") }
    }.getOrDefault(emptyList())

    private fun rdn(h: X509CertificateHolder, oid: ASN1ObjectIdentifier): String? =
        h.subject.getRDNs(oid).firstOrNull()?.first?.value?.toString()

    fun cn(h: X509CertificateHolder): String? = rdn(h, BCStyle.CN)
    fun org(h: X509CertificateHolder): String? = rdn(h, BCStyle.O)
    fun country(h: X509CertificateHolder): String? = rdn(h, BCStyle.C)

    /** DER certificates of a certificate, a PKCS#7 certs-only bundle, or PEM text. */
    fun certificates(data: ByteArray): List<ByteArray> {
        val text = runCatching { data.decodeToString() }.getOrNull()
        if (text != null && "-----BEGIN CERTIFICATE-----" in text) {
            return Regex("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+)-----END CERTIFICATE-----").findAll(text)
                .mapNotNull { runCatching { Base64.getMimeDecoder().decode(it.groupValues[1]) }.getOrNull() }.toList()
        }
        holder(data)?.let { return listOf(it.encoded) }
        return runCatching {
            val ci = ContentInfo.getInstance(parse(data))
            val sd = SignedData.getInstance(ci.content)
            sd.certificates?.map { it.toASN1Primitive().encoded }.orEmpty()
        }.getOrDefault(emptyList())
    }
}

/**
 * The JVM entry points of [PkiCore] for code that holds Bouncy Castle certificates (XML, OFD, C2PA, CAWG, approval
 * signatures): chains, trust and revocation are decided by the common code, so every platform reports the same.
 */
internal class PkiSupport(trust: DocumentTrustSource) {
    val core = PkiCore(trust)

    fun certInfo(h: X509CertificateHolder): CertInfo = core.certInfo(h.cert())

    fun cn(name: X500Name): String? = name.getRDNs(BCStyle.CN).firstOrNull()?.first?.value?.toString()

    fun keyDescription(h: X509CertificateHolder): String = core.keyDescription(h.cert())

    fun rsaBits(h: X509CertificateHolder): Int = core.rsaBits(h.cert())

    fun selfSigned(h: X509CertificateHolder) = h.cert().selfSigned

    /** The chain from [leaf] towards a root (see [PkiCore.buildChain]). */
    suspend fun buildChain(leaf: X509CertificateHolder, pool: List<X509CertificateHolder>): List<X509CertificateHolder> =
        core.buildChain(leaf.cert(), pool.map { it.cert() }).map { X509CertificateHolder(it.der) }

    fun caIssuers(h: X509CertificateHolder): List<String> = Bc.caIssuers(h)

    suspend fun decide(role: TrustRole, chain: List<X509CertificateHolder>, at: Instant): TrustDecision = core.decide(role, chain.map { it.cert() }, at)

    /** Embedded revocation data for [cert] (issued by [issuer]): revoked (with when) or good, from OCSP or a CRL. */
    fun revocation(cert: X509CertificateHolder, issuer: X509CertificateHolder?, ocsps: List<ByteArray>, crls: List<ByteArray>): PkiCore.Revocation? =
        core.revocation(cert.cert(), issuer?.cert(), ocsps, crls)

    suspend fun onlineCrl(cert: X509CertificateHolder, issuer: X509CertificateHolder?, role: TrustRole, now: Instant): PkiCore.OnlineCrl? =
        core.onlineCrl(cert.cert(), issuer?.cert(), role, now)

    companion object {
        fun day(epochSeconds: Long): String = PkiCore.day(epochSeconds)

        fun validAt(h: X509CertificateHolder, at: Instant): Boolean = h.isValidOn(Date(at.toEpochMilliseconds()))

        fun summary(d: TrustDecision): TrustSummary = TrustSummary.of(d)

        /** A chain that reaches no enabled anchor is reported with the UNKNOWN_ANCHOR label (tier T3, unidentified). */
        fun unknownAnchor(d: TrustDecision) = PkiCore.unknownAnchor(d)
    }
}

/** The common-code certificate of a Bouncy Castle holder. */
internal fun X509CertificateHolder.cert(): Cert = Cert.parse(encoded)

internal fun X509CertificateHolder.toCertificate(): Certificate = toASN1Structure()
