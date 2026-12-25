package diw.wallet.core.document.sign

import diw.wallet.core.document.ApprovalSignatures
import diw.wallet.core.document.IosZip
import diw.wallet.core.document.official.ApprovalPoint
import diw.wallet.core.document.pdf.PdfSignOptions
import diw.wallet.core.i18n.ct
import diw.wallet.core.x509.X509Details

/**
 * iOS: PAdES, CAdES, ASiC-E and XAdES at every baseline level, the validation data (OCSP, CRL) and the wallet's
 * self-issued certificates come from the common [SigningCore], the same code as on the other platforms. OFD
 * signatures, SM2 key files and PKCS#12 keys still need the JVM targets, and each such call says so.
 */
actual object DocumentSigning {
    private fun unsupported(feature: String): Nothing = throw SigningException(ct("core_ios_unsupported", feature))

    actual suspend fun signPdf(pdf: ByteArray, signer: DocumentSigner, options: PdfSignOptions, timestamper: Timestamper?): ByteArray =
        SigningCore.signPdf(pdf, signer, options, timestamper)

    actual fun verifyDetached(cms: ByteArray, content: ByteArray, certificate: ByteArray) = SigningCore.verifyDetached(cms, content, certificate)

    actual suspend fun signCades(content: ByteArray, signer: DocumentSigner, detached: Boolean, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray =
        SigningCore.signCades(content, signer, detached, timestamper, validation, archive)

    actual suspend fun buildAsic(files: List<Pair<String, ByteArray>>, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray =
        SigningCore.buildAsic(files, signer, timestamper, validation, archive) { entries, stored -> IosZip.write(entries, stored) }

    actual suspend fun signXml(xml: ByteArray, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray =
        SigningCore.signXml(xml, signer, timestamper, validation, archive)

    actual suspend fun extendPdf(pdf: ByteArray, validation: HttpFetch, timestamper: Timestamper?): PdfExtension =
        SigningCore.extendPdf(pdf, validation, timestamper)

    actual suspend fun collectValidation(chain: List<ByteArray>, fetch: HttpFetch, known: List<ByteArray>): ValidationData =
        SigningCore.collectValidation(chain, fetch, known)

    actual suspend fun timestampValidation(token: ByteArray, fetch: HttpFetch, known: List<ByteArray>): ValidationData =
        SigningCore.timestampValidation(token, fetch, known)

    actual suspend fun signApproval(approval: ByteArray?, files: List<Pair<String, ByteArray>>, signer: DocumentSigner, point: ApprovalPoint): ByteArray {
        SigningCore.notSm2(signer)
        return ApprovalSignatures.sign(approval, files, signer, point)
    }

    actual suspend fun signOfd(ofd: ByteArray, signer: DocumentSigner, timestamper: Timestamper?, seal: OfdSealOptions?): ByteArray =
        OfdSigning.sign(ofd, signer, timestamper, seal = seal)

    actual fun ofdSealInfo(eseal: ByteArray): OfdSealInfo? = OfdSeals.info(eseal)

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
    ): ByteArray = SigningCore.selfIssuedCertificate(publicKeyDer, subjectName, sign, keyType, validDays, purposes)

    actual fun certificateSummary(der: ByteArray): Pair<String, String>? = runCatching {
        val d = X509Details.parse(der)
        (d.subject.first("2.5.4.3") ?: d.subject.text) to d.serialHex.trimStart('0').ifEmpty { "0" }
    }.getOrNull()
}
