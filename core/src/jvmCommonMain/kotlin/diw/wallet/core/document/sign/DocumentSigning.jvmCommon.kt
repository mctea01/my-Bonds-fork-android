package diw.wallet.core.document.sign

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.ApprovalSignatures
import diw.wallet.core.document.Bc
import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.Zip
import diw.wallet.core.document.official.ApprovalPoint
import diw.wallet.core.document.pdf.PdfSignOptions
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509CertificateHolder
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

/**
 * JVM and Android: the CMS, PAdES, CAdES, ASiC and XAdES signatures, the validation data and the self-issued
 * certificates come from the common [SigningCore]; OFD signatures, SM2 key files and PKCS#12 keys use Bouncy Castle.
 */
actual object DocumentSigning {
    /**
     * CMS SignedData with one signer: content type, message digest and ESS signing-certificate-v2 attributes (plus
     * signing time unless [pades]), and a signature time stamp when [timestamper] is given. [validation] adds the
     * chains and revocation data (baseline LT) and [archive] then an archive-time-stamp-v3 over all of it (B-LTA).
     */
    suspend fun cms(
        content: ByteArray, signer: DocumentSigner, encapsulate: Boolean, pades: Boolean, timestamper: Timestamper?,
        validation: HttpFetch? = null, archive: Boolean = false,
    ): ByteArray = SigningCore.cms(content, signer, encapsulate, pades, timestamper, validation, archive)

    actual fun verifyDetached(cms: ByteArray, content: ByteArray, certificate: ByteArray) = SigningCore.verifyDetached(cms, content, certificate)

    actual suspend fun signPdf(pdf: ByteArray, signer: DocumentSigner, options: PdfSignOptions, timestamper: Timestamper?): ByteArray =
        SigningCore.signPdf(pdf, signer, options, timestamper)

    actual suspend fun extendPdf(pdf: ByteArray, validation: HttpFetch, timestamper: Timestamper?): PdfExtension =
        SigningCore.extendPdf(pdf, validation, timestamper)

    actual suspend fun signCades(content: ByteArray, signer: DocumentSigner, detached: Boolean, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray =
        SigningCore.signCades(content, signer, detached, timestamper, validation, archive)

    actual suspend fun collectValidation(chain: List<ByteArray>, fetch: HttpFetch, known: List<ByteArray>): ValidationData =
        SigningCore.collectValidation(chain, fetch, known)

    actual suspend fun timestampValidation(token: ByteArray, fetch: HttpFetch, known: List<ByteArray>): ValidationData =
        SigningCore.timestampValidation(token, fetch, known)

    actual suspend fun buildAsic(files: List<Pair<String, ByteArray>>, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray =
        SigningCore.buildAsic(files, signer, timestamper, validation, archive) { entries, stored -> Zip.write(entries, stored) }

    actual suspend fun signXml(xml: ByteArray, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray =
        SigningCore.signXml(xml, signer, timestamper, validation, archive)

    actual suspend fun signApproval(approval: ByteArray?, files: List<Pair<String, ByteArray>>, signer: DocumentSigner, point: ApprovalPoint): ByteArray {
        SigningCore.notSm2(signer)
        return ApprovalSignatures.sign(approval, files, signer, point)
    }

    actual fun unzip(bytes: ByteArray): Map<String, ByteArray> = Zip.read(bytes)

    actual fun zip(files: List<Pair<String, ByteArray>>): ByteArray = Zip.write(files)

    actual suspend fun signOfd(ofd: ByteArray, signer: DocumentSigner, timestamper: Timestamper?, seal: OfdSealOptions?): ByteArray =
        OfdSigning.sign(ofd, signer, timestamper, seal = seal)

    actual fun ofdSealInfo(eseal: ByteArray): OfdSealInfo? = OfdSeals.info(eseal)

    /** The common writer ([Pkcs12.sm2]), so every platform makes the same file. */
    actual fun sm2Pkcs12(subjectName: String, password: String, validDays: Int): ByteArray = Pkcs12.sm2(subjectName, password, validDays)

    /**
     * The common reader and signer ([Pkcs12]) first; a file or key it does not take (ML-DSA or Ed25519 keys, ciphers
     * such as SM4) through the JCA KeyStore and Bouncy Castle.
     */
    actual fun pkcs12Signer(p12: ByteArray, password: String): DocumentSigner = try {
        Pkcs12.signer(p12, password)
    } catch (e: SigningException) {
        keyStoreSigner(p12, password, e)
    }

    private fun keyStoreSigner(p12: ByteArray, password: String, first: SigningException): DocumentSigner {
        val ks = try {
            KeyStore.getInstance("PKCS12", Bc.provider).apply { load(ByteArrayInputStream(p12), password.toCharArray()) }
        } catch (e: Exception) {
            throw first
        }
        val alias = ks.aliases().toList().firstOrNull { ks.isKeyEntry(it) } ?: throw SigningException(ct("core_p12_no_key"))
        val key = ks.getKey(alias, password.toCharArray()) as? PrivateKey ?: throw SigningException(ct("core_p12_no_key"))
        val chain = ks.getCertificateChain(alias)?.map { it as X509Certificate } ?: throw SigningException(ct("core_p12_no_cert"))
        // Software keys sign with Bouncy Castle (SM2 with SM3, ML-DSA, PSS); every signature is checked against the certificate.
        return JcaDocumentSigner(key, chain, SignerSource.PKCS12, Bc.provider)
    }

    actual suspend fun selfIssuedCertificate(
        publicKeyDer: ByteArray,
        subjectName: String,
        sign: suspend (ByteArray) -> ByteArray,
        keyType: SignerKeyType,
        validDays: Int,
        purposes: List<String>,
    ): ByteArray = SigningCore.selfIssuedCertificate(publicKeyDer, subjectName, sign, keyType, validDays, purposes)

    actual fun certificateSummary(der: ByteArray): Pair<String, String>? = runCatching {
        val h = X509CertificateHolder(der)
        val cn = h.subject.getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN).firstOrNull()?.first?.value?.toString() ?: h.subject.toString()
        cn to h.serialNumber.toString(16)
    }.getOrNull()
}
