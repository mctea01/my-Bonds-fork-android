package diw.wallet.core.document.sign

import diw.wallet.core.document.IosZip
import diw.wallet.core.document.official.ApprovalPoint
import diw.wallet.core.document.pdf.PdfSignOptions
import diw.wallet.core.i18n.ct
import diw.wallet.core.x509.X509Details

/**
 * iOS: signing documents (PAdES, CAdES, XAdES, ASiC, OFD, approval points) and building validation data need the CMS
 * and PDF code of the JVM targets and are not available yet; each call says so. ZIP containers and certificate
 * summaries work.
 */
actual object DocumentSigning {
    private fun unsupported(feature: String): Nothing = throw SigningException(ct("core_ios_unsupported", feature))

    actual suspend fun signPdf(pdf: ByteArray, signer: DocumentSigner, options: PdfSignOptions, timestamper: Timestamper?): ByteArray = unsupported("PAdES")

    actual fun verifyDetached(cms: ByteArray, content: ByteArray, certificate: ByteArray): Unit = unsupported("CMS")

    actual suspend fun signCades(content: ByteArray, signer: DocumentSigner, detached: Boolean, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray = unsupported("CAdES")

    actual suspend fun buildAsic(files: List<Pair<String, ByteArray>>, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray = unsupported("ASiC")

    actual suspend fun signXml(xml: ByteArray, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray = unsupported("XAdES")

    actual suspend fun extendPdf(pdf: ByteArray, validation: HttpFetch, timestamper: Timestamper?): PdfExtension = unsupported("PAdES B-LT / B-LTA")

    actual suspend fun collectValidation(chain: List<ByteArray>, fetch: HttpFetch, known: List<ByteArray>): ValidationData = unsupported("OCSP / CRL")

    actual suspend fun timestampValidation(token: ByteArray, fetch: HttpFetch, known: List<ByteArray>): ValidationData = unsupported("OCSP / CRL")

    actual suspend fun signApproval(approval: ByteArray?, files: List<Pair<String, ByteArray>>, signer: DocumentSigner, point: ApprovalPoint): ByteArray = unsupported(".si")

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
