package diw.wallet.core.pki

import diw.wallet.core.x509.Der
import kotlin.time.Instant

/** The TSTInfo of an RFC 3161 time-stamp token (2.4.2). */
class TstInfo(
    val policy: String,
    val hashAlgorithm: String,
    val imprint: ByteArray,
    val serial: ByteArray,
    val genTime: Instant,
    val nonce: ByteArray?,
    /** The TSA name, when the token names one: the text of a directoryName or the value of another GeneralName. */
    val tsaName: String?,
) {
    companion object {
        fun parse(der: ByteArray): TstInfo {
            val f = Der.parse(der).children()
            var i = 1
            val policy = f[i++].oid()
            val mi = f[i++].children()
            val hash = mi[0].children()[0].oid()
            val imprint = mi[1].content
            val serial = f[i++].content
            val genTime = f[i++].time()
            var nonce: ByteArray? = null
            var tsa: String? = null
            while (i < f.size) {
                val e = f[i++]
                when {
                    e.isUniversal(Der.INTEGER) -> nonce = e.content
                    e.isContext(0) -> tsa = runCatching {
                        val gn = e.inner()
                        if (gn.isContext(4)) Names.text(gn.inner().encoded) else gn.content.decodeToString()
                    }.getOrNull()
                }
            }
            return TstInfo(policy, hash, imprint, serial, genTime, nonce, tsa)
        }
    }
}

/** RFC 3161 time-stamp tokens: a SignedData whose content is a TSTInfo, signed by the TSA. */
class TimeStampToken private constructor(val signedData: CmsSignedData, val info: TstInfo) {
    val signer: CmsSigner get() = signedData.signers.first()

    /** The TSA certificate among the token's certificates (and [extra]). */
    fun tsaCertificate(extra: List<Cert> = emptyList()): Cert? =
        (signedData.certificates.mapNotNull { Cert.orNull(it) } + extra).firstOrNull { signer.matches(it) }

    /**
     * Validates the token with [tsa] as Bouncy Castle's TimeStampToken.validate does: the signature, the ESS signing
     * certificate attribute naming this certificate, the certificate's validity at genTime and its extended key usage
     * (only id-kp-timeStamping, critical; RFC 3161 2.3). Returns null when valid, or the reason.
     */
    fun validate(tsa: Cert): String? {
        val content = signedData.content ?: return "no content"
        when (signer.verify(tsa, content, contentType = CmsSignedData.TST_INFO)) {
            CmsSigner.Outcome.VALID -> Unit
            CmsSigner.Outcome.DIGEST_MISMATCH -> return "message-digest attribute value does not match calculated value"
            CmsSigner.Outcome.DIGEST_MISSING -> return "the message-digest signed attribute type MUST be present when there are any signed attributes present"
            CmsSigner.Outcome.CONTENT_TYPE_MISMATCH -> return "content-type attribute value does not match eContentType"
            CmsSigner.Outcome.CONTENT_TYPE_MISSING -> return "The content-type attribute type MUST be present whenever signed attributes are present in signed-data"
            CmsSigner.Outcome.SIGNATURE_MISMATCH -> return "signature not valid"
            CmsSigner.Outcome.UNSUPPORTED -> return "unsupported algorithm"
        }
        val v2 = signer.signed(CmsSigner.SIGNING_CERTIFICATE_V2)
        val v1 = signer.signed(CmsSigner.SIGNING_CERTIFICATE)
        val attr = v2 ?: v1 ?: return "no signing certificate attribute found, time stamp invalid."
        val (alg, hash) = EssCertId.first(attr.first ?: return "bad signing certificate attribute", v2 != null) ?: return "bad signing certificate attribute"
        val expected = Digests.digest(alg, tsa.der) ?: return "unknown hash algorithm in signing certificate attribute"
        if (!expected.contentEquals(hash)) return "certificate hash does not match certID hash."
        EssCertId.issuerSerial(attr.first!!, v2 != null)?.let { (_, serial) ->
            if (!Names.sameSerial(serial, tsa.serial)) return "certificate serial number does not match certID for signature."
        }
        if (!tsa.validAt(info.genTime)) return "certificate not valid when time stamp created."
        val eku = tsa.extension("2.5.29.37") ?: return "Certificate must have an ExtendedKeyUsage extension."
        val purposes = runCatching { Der.parse(eku).children().map { it.oid() } }.getOrDefault(emptyList())
        if (purposes != listOf("1.3.6.1.5.5.7.3.8")) return "ExtendedKeyUsage not solely time stamping."
        if (!TimeStamps.ekuCritical(tsa.der)) return "Certificate must have an ExtendedKeyUsage extension marked as critical."
        return null
    }

    companion object {
        fun parse(token: ByteArray): TimeStampToken {
            val sd = CmsSignedData.parse(token)
            require(sd.contentType == CmsSignedData.TST_INFO) { "ContentInfo object not for a time stamp." }
            require(sd.signers.size == 1) { "Time-stamp token not signed by exactly one signer." }
            return TimeStampToken(sd, TstInfo.parse(sd.content ?: throw IllegalArgumentException("Time-stamp token without content")))
        }
    }
}

object TimeStamps {
    /** The token inside a TimeStampResp (RFC 3161 2.4.2), or [bytes] itself when it is not a response. */
    fun tokenOf(bytes: ByteArray): ByteArray = runCatching {
        val f = Der.parse(Ber.normalize(bytes)).children()
        // TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo OPTIONAL }.
        if (f[0].isUniversal(Der.SEQUENCE) && f.size > 1 && f[1].isUniversal(Der.SEQUENCE)) f[1].encoded else bytes
    }.getOrDefault(bytes)

    /** Whether the extended key usage extension of the certificate [der] is marked critical. */
    fun ekuCritical(der: ByteArray): Boolean = runCatching {
        val tbs = Der.parse(der).children()[0].children()
        val exts = tbs.firstOrNull { it.isContext(3) }?.inner()?.children() ?: return false
        val e = exts.firstOrNull { it.children()[0].oid() == "2.5.29.37" } ?: return false
        val f = e.children()
        f.size == 3 && f[1].isUniversal(Der.BOOLEAN) && f[1].bool()
    }.getOrDefault(false)
}
