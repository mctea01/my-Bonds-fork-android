package diw.wallet.core.document

import diw.wallet.core.document.c2pa.C2paContainers
import diw.wallet.core.document.c2pa.C2paFetch
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.document.ofd.OfdStamp
import diw.wallet.core.document.pgp.OpenPgpInspection
import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.CmsSignedData
import kotlin.time.Instant

/**
 * iOS: PDF signatures (PAdES, PDF PKCS#7, document time stamps), CMS files (.p7s, .p7m) and RFC 3161 tokens are
 * checked by the common code ([SignedFileInspection], [CmsCore]) as on the other platforms, and so are XML signatures
 * (XMLDSig, XAdES, the signing points of official approval files), ASiC-E and ASiC-S containers and OpenPGP files
 * ([OpenPgpInspection]), the content credentials of C2PA and CAWG ([C2paInspection]), and OFD electronic seals and
 * digital signatures with GM/T 0010 SignedData ([OfdInspection], [GmSignedData]).
 */
actual object DocumentInspector {
    actual suspend fun inspect(
        bytes: ByteArray,
        fileName: String?,
        trust: DocumentTrustSource,
        detachedContent: ByteArray?,
        now: Instant,
        related: Map<String, ByteArray>,
        externalData: C2paFetch?,
    ): DocumentReport {
        val base = DocumentReport(
            format = DocumentFormat.OTHER,
            sha256 = DocCryptoUtil.hex(DocCrypto.digest("SHA-256", bytes)),
            size = bytes.size.toLong(),
            checkedAt = now.epochSeconds,
        )
        val format = sniff(bytes, fileName)
        val core = CmsCore(PkiCore(trust))
        val mediaType = fileName?.let(C2paContainers::mediaTypeFor)
        return try {
            val report = when (format) {
                DocumentFormat.PDF -> SignedFileInspection.pdf(bytes, base, core, now)
                DocumentFormat.CMS_SIGNED -> if (GmSignedData.isGm(bytes)) GmSignedData.report(bytes, detachedContent, fileName, base, core, now)
                else if (CmsSignedData.orNull(bytes) == null) unsupported(bytes, base, format)
                else SignedFileInspection.cms(bytes, detachedContent, fileName, base, core, now) { sniff(it, null) }
                DocumentFormat.TIMESTAMP -> SignedFileInspection.timestampFile(bytes, detachedContent, base, core)
                DocumentFormat.XML -> SignedFileInspection.xml(bytes, fileName, base, core, now, related)
                DocumentFormat.IMAGE -> C2paInspection.contentCredentials(bytes, base.copy(format = format), core.pki, core, trust, now, external = externalData, mediaType = mediaType)
                DocumentFormat.TEXT, DocumentFormat.JSON, DocumentFormat.OTHER ->
                    if (C2paManifests.isSidecar(bytes)) C2paInspection.contentCredentials(bytes, base.copy(format = format), core.pki, core, trust, now, detachedContent, externalData, mediaType)
                    else base.copy(format = format)
                DocumentFormat.OFD, DocumentFormat.ASIC_E, DocumentFormat.ZIP -> container(bytes, base, core, now)
                DocumentFormat.OPENPGP -> OpenPgpInspection.inspect(bytes, detachedContent, base, trust, now)
                else -> unsupported(bytes, base, format)
            }
            // Other containers of C2PA (PDF, ZIP and Office files, SVG, audio and video), as on the JVM.
            if (report.c2pa == null && format != DocumentFormat.IMAGE && C2paContainers.detect(bytes) != null) {
                C2paInspection.contentCredentials(bytes, report, core.pki, core, trust, now, external = externalData, mediaType = mediaType)
            } else report
        } catch (e: Exception) {
            base.copy(format = format, problems = listOf(ct("core_file_unreadable") + (e.message ?: e::class.simpleName)))
        }
    }

    /** OFD packages, ASiC-E and ASiC-S through the common checks ([OfdInspection], [Asic]), other ZIP files as a list of entries. */
    private suspend fun container(bytes: ByteArray, base: DocumentReport, core: CmsCore, now: Instant): DocumentReport {
        val files = IosZip.read(bytes)
        val entries = files.keys.toList()
        return when {
            "OFD.xml" in files -> OfdInspection.report(files, base, core, now)
            Asic.isAsic(files) -> base.copy(format = DocumentFormat.ASIC_E, signatures = Asic.verify(files, core, now), entries = entries.filter { !it.startsWith("META-INF/") && it != "mimetype" })
            else -> base.copy(format = DocumentFormat.ZIP, entries = entries, notes = listOf(ct("core_zip_entries", entries.size)))
        }
    }

    private fun unsupported(bytes: ByteArray, base: DocumentReport, format: DocumentFormat): DocumentReport = base.copy(
        format = format,
        entries = if (bytes.size > 4 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte()) runCatching { IosZip.read(bytes).keys.toList() }.getOrDefault(emptyList()) else emptyList(),
        problems = listOf(ct("core_ios_unsupported", ct("core_ios_feature_signature_check"))),
    )

    actual suspend fun inspectWithheldPdf(bytes: ByteArray, byteRange: IntArray, sha256: ByteArray, trust: DocumentTrustSource, now: Instant): DocumentReport =
        SignedFileInspection.withheldPdf(bytes, byteRange, sha256, trust, now)

    actual suspend fun verifyTimestamp(token: ByteArray, data: ByteArray, trust: DocumentTrustSource): TimestampInfo =
        CmsCore(PkiCore(trust)).timestamp(CmsCore.tokenOf(token), data)

    actual suspend fun verifyTimestampDigest(token: ByteArray, sha256: ByteArray, trust: DocumentTrustSource): TimestampInfo =
        CmsCore(PkiCore(trust)).timestamp(CmsCore.tokenOf(token), ByteArray(0), sha256)

    actual fun timestampRequest(data: ByteArray): ByteArray = SignedFileInspection.timestampRequestForDigest(DocCrypto.digest("SHA-256", data))

    actual fun timestampToken(response: ByteArray): ByteArray = SignedFileInspection.timestampToken(response)

    actual fun encapsulatedContent(cms: ByteArray): ByteArray? =
        if (GmSignedData.isGm(cms)) GmSignedData.parse(cms).content else SignedFileInspection.encapsulatedContent(cms)

    actual fun ofdStamps(bytes: ByteArray): List<OfdStamp> = runCatching { OfdInspection.stamps(IosZip.read(bytes)) }.getOrDefault(emptyList())

    private fun sniff(b: ByteArray, name: String?): DocumentFormat {
        fun starts(vararg m: Int) = b.size >= m.size && m.indices.all { (b[it].toInt() and 0xFF) == m[it] }
        val ext = name?.substringAfterLast('.', "")?.lowercase()
        val head = runCatching { b.copyOfRange(0, minOf(b.size, 256)).decodeToString().trimStart('\uFEFF', ' ', '\r', '\n', '\t') }.getOrDefault("")
        return when {
            starts(0x25, 0x50, 0x44, 0x46) -> DocumentFormat.PDF
            starts(0x50, 0x4B, 3, 4) -> when (ext) {
                "ofd" -> DocumentFormat.OFD
                "asice", "sce" -> DocumentFormat.ASIC_E
                "docx", "xlsx", "pptx", "odt", "ods", "odp" -> DocumentFormat.OFFICE
                else -> DocumentFormat.ZIP
            }
            // OpenPGP armor is text and binary OpenPGP starts with a packet tag (high bit set), as on the JVM.
            OpenPgpInspection.detect(b, name) -> DocumentFormat.OPENPGP
            // Every format the wallet knows (TIFF and HEIC included), as on the JVM; UIKit decodes what Skia cannot.
            diw.wallet.core.document.image.ImageKind.of(b) != null -> DocumentFormat.IMAGE
            head.startsWith("<") -> DocumentFormat.XML
            head.startsWith("{") -> DocumentFormat.JSON
            b.isNotEmpty() && b[0] == 0x30.toByte() && GmSignedData.isGm(b) -> DocumentFormat.CMS_SIGNED
            b.isNotEmpty() && b[0] == 0x30.toByte() && CmsSignedData.orNull(b) != null ->
                if (SignedFileInspection.isTimestamp(b)) DocumentFormat.TIMESTAMP else DocumentFormat.CMS_SIGNED
            b.isNotEmpty() && b[0] == 0x30.toByte() && SignedFileInspection.isTimestamp(b) -> DocumentFormat.TIMESTAMP
            ext in setOf("p7s", "p7m", "p7b") -> DocumentFormat.CMS_SIGNED
            ext in setOf("tsr", "tst") -> DocumentFormat.TIMESTAMP
            ext == "txt" -> DocumentFormat.TEXT
            else -> DocumentFormat.OTHER
        }
    }
}
