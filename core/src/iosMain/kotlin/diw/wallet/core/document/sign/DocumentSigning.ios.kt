package diw.wallet.core.document.sign

import diw.wallet.core.document.ApprovalSignatures
import diw.wallet.core.document.IosZip
import diw.wallet.core.document.XmlDsig
import diw.wallet.core.document.official.ApprovalPoint
import diw.wallet.core.document.pdf.PdfSignOptions
import diw.wallet.core.i18n.ct
import diw.wallet.core.x509.X509Details
import kotlin.time.Clock

/**
 * iOS: XAdES (B-B, B-T) and the signing points of official approval files are signed by the common code; signing
 * PAdES, CAdES, ASiC and OFD and building validation data need the CMS and PDF code of the JVM targets and are not
 * available yet, and each call says so. ZIP containers and certificate summaries work.
 */
actual object DocumentSigning {
    private fun unsupported(feature: String): Nothing = throw SigningException(ct("core_ios_unsupported", feature))

    actual suspend fun signPdf(pdf: ByteArray, signer: DocumentSigner, options: PdfSignOptions, timestamper: Timestamper?): ByteArray = unsupported("PAdES")

    actual fun verifyDetached(cms: ByteArray, content: ByteArray, certificate: ByteArray): Unit = unsupported("CMS")

    actual suspend fun signCades(content: ByteArray, signer: DocumentSigner, detached: Boolean, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray = unsupported("CAdES")

    actual suspend fun buildAsic(files: List<Pair<String, ByteArray>>, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray = unsupported("ASiC")

    /** XAdES B-B and B-T through the common [XmlDsig]; B-LT and B-LTA need validation data, not collected on iOS yet. */
    actual suspend fun signXml(xml: ByteArray, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray {
        if (validation != null || archive) unsupported("XAdES B-LT / B-LTA")
        notSm2(signer)
        return XmlDsig.signEnveloped(xml, signer, Clock.System.now(), timestamper?.let { t -> { data: ByteArray -> t.timestamp(data) } })
    }

    actual suspend fun extendPdf(pdf: ByteArray, validation: HttpFetch, timestamper: Timestamper?): PdfExtension = unsupported("PAdES B-LT / B-LTA")

    actual suspend fun collectValidation(chain: List<ByteArray>, fetch: HttpFetch, known: List<ByteArray>): ValidationData = unsupported("OCSP / CRL")

    actual suspend fun timestampValidation(token: ByteArray, fetch: HttpFetch, known: List<ByteArray>): ValidationData = unsupported("OCSP / CRL")

    actual suspend fun signApproval(approval: ByteArray?, files: List<Pair<String, ByteArray>>, signer: DocumentSigner, point: ApprovalPoint): ByteArray {
        notSm2(signer)
        return ApprovalSignatures.sign(approval, files, signer, point)
    }

    private fun notSm2(signer: DocumentSigner) {
        if (signer.keyType == SignerKeyType.SM2) throw SigningException(ct("core_sm2_key_only_ofd"))
    }

    actual suspend fun signOfd(ofd: ByteArray, signer: DocumentSigner, timestamper: Timestamper?, seal: OfdSealOptions?): ByteArray = unsupported("OFD")

    actual fun ofdSealInfo(eseal: ByteArray): OfdSealInfo? = null

    actual fun sm2Pkcs12(subjectName: String, password: String, validDays: Int): ByteArray = unsupported("SM2")

    actual fun unzip(bytes: ByteArray): Map<String, ByteArray> = IosZip.read(bytes)

    actual fun zip(files: List<Pair<String, ByteArray>>): ByteArray = IosZip.write(files)

    actual fun pkcs12Signer(p12: ByteArray, password: String): DocumentSigner = unsupported("PKCS #12")

    actual suspend fun selfIssuedCertificate(
        publicKeyDer: ByteArray,
        subjectName: String,
        sign: suspend (ByteArray) -> ByteArray,
        keyType: SignerKeyType,
        validDays: Int,
        purposes: List<String>,
    ): ByteArray = unsupported("X.509")

    actual fun certificateSummary(der: ByteArray): Pair<String, String>? = runCatching {
        val d = X509Details.parse(der)
        (d.subject.first("2.5.4.3") ?: d.subject.text) to d.serialHex.trimStart('0').ifEmpty { "0" }
    }.getOrNull()
}
