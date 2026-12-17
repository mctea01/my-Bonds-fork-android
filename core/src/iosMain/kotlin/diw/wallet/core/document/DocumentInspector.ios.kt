package diw.wallet.core.document

import diw.wallet.core.document.c2pa.C2paFetch
import diw.wallet.core.document.ofd.OfdStamp
import diw.wallet.core.i18n.ct
import diw.wallet.core.ios.iosUnsupported
import kotlin.time.Instant

/**
 * iOS: checking signatures (PAdES, CAdES, XAdES, ASiC, OFD, OpenPGP, C2PA) and time stamps needs the CMS and PDF code
 * of the JVM targets and is not available yet. A file is still recognised and kept, and its report says plainly that
 * its signatures were not checked on this device.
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
    ): DocumentReport = DocumentReport(
        format = sniff(bytes, fileName),
        sha256 = DocCryptoUtil.hex(DocCrypto.digest("SHA-256", bytes)),
        size = bytes.size.toLong(),
        entries = if (bytes.size > 4 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte()) runCatching { IosZip.read(bytes).keys.toList() }.getOrDefault(emptyList()) else emptyList(),
        problems = listOf(ct("core_ios_unsupported", ct("core_ios_feature_signature_check"))),
        checkedAt = now.epochSeconds,
    )

    actual suspend fun inspectWithheldPdf(bytes: ByteArray, byteRange: IntArray, sha256: ByteArray, trust: DocumentTrustSource, now: Instant): DocumentReport =
        inspect(bytes, null, trust, null, now, emptyMap(), null)

    actual suspend fun verifyTimestamp(token: ByteArray, data: ByteArray, trust: DocumentTrustSource): TimestampInfo = iosUnsupported("RFC 3161")

    actual suspend fun verifyTimestampDigest(token: ByteArray, sha256: ByteArray, trust: DocumentTrustSource): TimestampInfo = iosUnsupported("RFC 3161")

    actual fun timestampRequest(data: ByteArray): ByteArray = iosUnsupported("RFC 3161")

    actual fun timestampToken(response: ByteArray): ByteArray = iosUnsupported("RFC 3161")

    actual fun encapsulatedContent(cms: ByteArray): ByteArray? = null

    actual fun ofdStamps(bytes: ByteArray): List<OfdStamp> = emptyList()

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
            starts(0xFF, 0xD8, 0xFF) || starts(0x89, 0x50, 0x4E, 0x47) || starts(0x47, 0x49, 0x46) ||
                (starts(0x52, 0x49, 0x46, 0x46) && b.size > 12 && b[8] == 'W'.code.toByte()) -> DocumentFormat.IMAGE
            head.startsWith("<") -> DocumentFormat.XML
            head.startsWith("{") -> DocumentFormat.JSON
            head.startsWith("-----BEGIN PGP") -> DocumentFormat.OPENPGP
            ext in setOf("p7s", "p7m", "p7b") -> DocumentFormat.CMS_SIGNED
            ext in setOf("tsr", "tst") -> DocumentFormat.TIMESTAMP
            ext == "txt" -> DocumentFormat.TEXT
            else -> DocumentFormat.OTHER
        }
    }
}
