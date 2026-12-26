package diw.wallet.core.document

import diw.wallet.core.pki.TimeStamps
import diw.wallet.core.trust.TrustRole
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import kotlin.time.Instant

/**
 * The JVM entry points of [CmsCore] for code that holds Bouncy Castle certificates: CMS signatures and RFC 3161
 * time stamps are verified by the common code, so Android, the desktop and iOS report the same.
 */
internal class CmsChecks(pki: PkiSupport) {
    val core = CmsCore(pki.core)

    suspend fun verify(
        cms: ByteArray,
        content: ByteArray?,
        format: SignatureFormat,
        label: String,
        now: Instant,
        extraCerts: List<ByteArray> = emptyList(),
        extraOcsps: List<ByteArray> = emptyList(),
        extraCrls: List<ByteArray> = emptyList(),
        claimedTimeOverride: Long? = null,
        fallbackClaimed: Long? = null,
        contentSha256: ByteArray? = null,
        role: TrustRole = TrustRole.DOCUMENT,
    ): List<SignatureInfo> = core.verify(cms, content, format, label, now, extraCerts, extraOcsps, extraCrls, claimedTimeOverride, fallbackClaimed, contentSha256, role)

    /** Trust, validity and revocation of a signer whose signature has been checked. */
    suspend fun evaluate(
        format: SignatureFormat,
        label: String,
        algorithm: String?,
        signer: X509CertificateHolder?,
        pool: List<X509CertificateHolder>,
        integrity: Check,
        claimed: Long?,
        timestamp: TimestampInfo?,
        ocsps: List<ByteArray>,
        crls: List<ByteArray>,
        now: Instant,
        problems: MutableList<String>,
        notes: MutableList<String>,
        coversWhole: Boolean? = null,
        role: TrustRole = TrustRole.DOCUMENT,
    ): SignatureInfo = core.evaluate(format, label, algorithm, signer?.cert(), pool.map { it.cert() }, integrity, claimed, timestamp, ocsps, crls, now,
        problems, notes, coversWhole, role)

    /** Verifies an RFC 3161 token whose message imprint should be the hash of [covered] (or is [coveredSha256]). */
    suspend fun timestamp(token: ByteArray, covered: ByteArray, coveredSha256: ByteArray? = null): TimestampInfo = core.timestamp(token, covered, coveredSha256)

    fun failed(format: SignatureFormat, label: String, problem: String) = core.failed(format, label, problem)

    companion object {
        /**
         * The SignedData of [cms] in Bouncy Castle form, read leniently: only its first object counts, so the padding
         * of a PDF /Contents and stray end-of-contents markers after a BER encoding are ignored.
         */
        fun signedData(cms: ByteArray, content: ByteArray?): CMSSignedData {
            val ci = ContentInfo.getInstance(Bc.parse(cms))
            return if (content != null) CMSSignedData(CMSProcessableByteArray(content), ci) else CMSSignedData(ci)
        }

        /** The token inside a TimeStampResp, or the token itself. */
        fun tokenOf(bytes: ByteArray): ByteArray = TimeStamps.tokenOf(bytes)

        val SHA256: AlgorithmIdentifier = AlgorithmIdentifier(org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256)
    }
}
