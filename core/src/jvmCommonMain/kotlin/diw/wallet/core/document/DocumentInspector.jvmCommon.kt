package diw.wallet.core.document

import diw.wallet.core.i18n.ct
import diw.wallet.core.i18n.CoreText
import diw.wallet.core.document.c2pa.AiProvenanceReader
import diw.wallet.core.document.c2pa.C2paContainers
import diw.wallet.core.document.c2pa.C2paExternal
import diw.wallet.core.document.c2pa.C2paFetch
import diw.wallet.core.document.c2pa.C2paLive
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.document.c2pa.C2paStore
import diw.wallet.core.document.image.ImageKind
import diw.wallet.core.document.image.TiffDecoder
import diw.wallet.core.document.derived.ChinaInvoice
import diw.wallet.core.document.ofd.OfdPackage
import diw.wallet.core.document.ofd.OfdStamp
import diw.wallet.core.document.ofd.OfdText
import diw.wallet.core.document.official.OfficialDocuments
import diw.wallet.core.document.opencerts.OpenAttestationDocument
import diw.wallet.core.document.pdf.PdfDates
import diw.wallet.core.document.pdf.PdfException
import diw.wallet.core.document.pdf.PdfFile
import diw.wallet.core.document.pdf.PdfSignatureField
import diw.wallet.core.document.pdf.PdfSignatures
import diw.wallet.core.document.pgp.OpenPgpInspection
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.cms.EnvelopedData
import org.bouncycastle.asn1.cms.KeyTransRecipientInfo
import org.bouncycastle.asn1.cms.RecipientInfo
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.tsp.TimeStampRequestGenerator
import org.bouncycastle.tsp.TimeStampResponse
import java.math.BigInteger
import java.security.Signature
import java.util.Base64
import kotlin.time.Instant

actual object DocumentInspector {
    private const val SIGNED_DATA = "1.2.840.113549.1.7.2"
    private const val ENVELOPED_DATA = "1.2.840.113549.1.7.3"
    private const val TST_INFO = "1.2.840.113549.1.9.16.1.4"

    actual suspend fun inspect(
        bytes: ByteArray,
        fileName: String?,
        trust: DocumentTrustSource,
        detachedContent: ByteArray?,
        now: Instant,
        related: Map<String, ByteArray>,
        externalData: C2paFetch?,
    ): DocumentReport {
        val pki = PkiSupport(trust)
        val checks = CmsChecks(pki)
        val base = DocumentReport(DocumentFormat.OTHER, DocCryptoUtil.hex(DocCrypto.digest("SHA-256", bytes)), bytes.size.toLong(), checkedAt = now.epochSeconds)
        val (data, decodedNote) = unwrapText(bytes)
        return try {
            val format = sniff(data, fileName)
            val report = when (format) {
                DocumentFormat.PDF -> SignedFileInspection.pdf(data, base, checks.core, now)
                DocumentFormat.CMS_SIGNED -> cms(data, detachedContent, fileName, base, checks, now)
                DocumentFormat.CMS_ENVELOPED -> enveloped(data, fileName, base)
                DocumentFormat.TIMESTAMP -> timestampFile(data, detachedContent, base, checks)
                DocumentFormat.XML -> xml(data, fileName, base, checks, now, related)
                DocumentFormat.OFD, DocumentFormat.ASIC_E, DocumentFormat.ZIP -> container(data, base, checks, now)
                DocumentFormat.OPENCERTS -> openCerts(data, base)
                DocumentFormat.EMRTD -> MrtdInspection.inspect(data, base, checks, pki, now)
                DocumentFormat.OPENPGP -> OpenPgpInspection.inspect(data, detachedContent, base, trust, now)
                DocumentFormat.OFFICE -> base.copy(format = DocumentFormat.OFFICE, notes = officeNotes(data, fileName))
                DocumentFormat.IMAGE -> contentCredentials(data, base.copy(format = DocumentFormat.IMAGE, notes = listOfNotNull(imageNote(data))), pki, checks, trust, now, external = externalData, mediaType = fileName?.let(C2paContainers::mediaTypeFor))
                else -> if (C2paManifests.isSidecar(data)) contentCredentials(data, base.copy(format = format), pki, checks, trust, now, detachedContent, externalData, fileName?.let(C2paContainers::mediaTypeFor))
                    else base.copy(format = format, notes = listOfNotNull(certificateNote(data)))
            }.let { r ->
                // Other containers of C2PA (PDF, ZIP and Office files, SVG, audio and video): the store next to the
                // format's own findings, with the claim signature after the document's signatures.
                if (r.c2pa == null && format != DocumentFormat.IMAGE && C2paContainers.detect(data) != null) contentCredentials(data, r, pki, checks, trust, now, external = externalData, mediaType = fileName?.let(C2paContainers::mediaTypeFor)) else r
            }
            if (decodedNote != null) report.copy(notes = listOf(decodedNote) + report.notes) else report
        } catch (e: Exception) {
            base.copy(format = sniff(data, fileName), problems = listOf(ct("core_file_unreadable") + (e.message ?: e.javaClass.simpleName)))
        }
    }

    /** Base64 or PEM text wrapping binary data (such as the .asdt transcript token): the decoded bytes. */
    private fun unwrapText(bytes: ByteArray): Pair<ByteArray, String?> {
        if (bytes.size > 8 * 1024 * 1024 || bytes.isEmpty()) return bytes to null
        val text = runCatching { bytes.decodeToString(throwOnInvalidSequence = true) }.getOrNull()?.trim() ?: return bytes to null
        val pem = Regex("-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\\s]+)-----END \\1-----").find(text)
        if (pem != null && pem.groupValues[1] in setOf("PKCS7", "CMS", "PKCS #7 SIGNED DATA")) {
            return Base64.getMimeDecoder().decode(pem.groupValues[2]) to ct("core_file_pem_decoded")
        }
        if (text.length >= 64 && text.all { it.isLetterOrDigit() || it in "+/=\r\n " }) {
            val decoded = runCatching { Base64.getMimeDecoder().decode(text) }.getOrNull()
            if (decoded != null && decoded.isNotEmpty() && decoded[0] == 0x30.toByte()) return decoded to ct("core_file_base64_decoded")
        }
        return bytes to null
    }

    fun sniff(b: ByteArray, name: String?): DocumentFormat {
        val ext = name?.substringAfterLast('.', "")?.lowercase()
        // A CMS/DER container must be recognised before the PDF magic-byte scan. An opaque PKCS#7 SignedData that
        // encapsulates a PDF (an S/MIME-signed .pdf.p7m, as SSL.com sends) carries "%PDF-" only a few dozen header
        // bytes in, so isPdf would otherwise classify the whole signed file as a plain (unsigned) PDF and the CMS
        // signature would never be checked. No PDF, ZIP, CFB or image starts with a DER SEQUENCE (0x30), so testing
        // the DER container types first is safe for every other format.
        if (b.isNotEmpty() && b[0] == 0x30.toByte()) {
            val oid = runCatching { ASN1ObjectIdentifier.getInstance(ASN1Sequence.getInstance(Bc.parse(b)).getObjectAt(0)).id }.getOrNull()
            when (oid) {
                SIGNED_DATA -> return if (runCatching { CmsChecks.signedData(b, null).signedContentTypeOID == TST_INFO }.getOrDefault(false)) DocumentFormat.TIMESTAMP else DocumentFormat.CMS_SIGNED
                GmSignedData.GM_SIGNED_DATA -> return DocumentFormat.CMS_SIGNED
                ENVELOPED_DATA -> return DocumentFormat.CMS_ENVELOPED
            }
            if (runCatching { TimeStampResponse(b) }.isSuccess) return DocumentFormat.TIMESTAMP
            return DocumentFormat.OTHER
        }
        // OpenPGP armor is text and binary OpenPGP starts with a packet tag (high bit set), never a PDF or ZIP header.
        if (OpenPgpInspection.detect(b, name)) return DocumentFormat.OPENPGP
        if (PdfFile.isPdf(b)) return DocumentFormat.PDF
        if (Zip.isZip(b)) {
            val files = runCatching { Zip.read(b) }.getOrNull() ?: return DocumentFormat.ZIP
            return when {
                "OFD.xml" in files -> DocumentFormat.OFD
                Asic.isAsic(files) -> DocumentFormat.ASIC_E
                officePackage(files) != null -> DocumentFormat.OFFICE
                else -> DocumentFormat.ZIP
            }
        }
        if (b.size > 8 && b.copyOfRange(0, 8).contentEquals(CFB_MAGIC)) return DocumentFormat.OFFICE
        ImageKind.of(b)?.let { kind -> if (kind != ImageKind.BMP && kind != ImageKind.ICO || ImageKind.ofExtension(name ?: "") == kind) return DocumentFormat.IMAGE }
        val head = b.copyOfRange(0, minOf(b.size, 512)).decodeToString().removePrefix("﻿").trimStart()
        return when {
            head.startsWith("<") -> DocumentFormat.XML
            head.startsWith("{") -> {
                if (diw.wallet.core.document.mrtd.MrtdDump.detect(b)) DocumentFormat.EMRTD
                else if (OpenAttestationDocument.parse(b) != null) DocumentFormat.OPENCERTS else DocumentFormat.JSON
            }
            ext in setOf("txt", "csv", "md") -> DocumentFormat.TEXT
            else -> DocumentFormat.OTHER
        }
    }

    /** The OLE compound file signature (MS-CFB 2.2): Word 97-2003 and other older Office files. */
    private val CFB_MAGIC = byteArrayOf(0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte(), 0xA1.toByte(), 0xB1.toByte(), 0x1A, 0xE1.toByte())

    /** The kind of Office package [files] are (OOXML with [Content_Types].xml, or ODF by its mimetype), or null. */
    private fun officePackage(files: Map<String, ByteArray>): String? {
        files["[Content_Types].xml"]?.decodeToString()?.let { types ->
            return when {
                "wordprocessingml" in types -> ct("core_office_word")
                "spreadsheetml" in types -> ct("core_office_excel")
                "presentationml" in types -> ct("core_office_powerpoint")
                else -> ct("core_office_ooxml")
            }
        }
        val mime = files["mimetype"]?.decodeToString()?.trim() ?: return null
        if (!mime.startsWith("application/vnd.oasis.opendocument")) return null
        return when {
            mime.endsWith(".text") -> ct("core_odf_text")
            mime.endsWith(".spreadsheet") -> ct("core_odf_spreadsheet")
            mime.endsWith(".presentation") -> ct("core_odf_presentation")
            else -> ct("core_odf_document")
        }
    }

    /** What an Office file is, and whether it carries Office's own signatures (kept with the file, not verified). */
    private fun officeNotes(b: ByteArray, name: String?): List<String> {
        val ext = name?.substringAfterLast('.', "")?.lowercase()
        if (!Zip.isZip(b)) {
            val kind = when (ext) {
                "xls" -> ct("core_office_excel_97")
                "ppt" -> ct("core_office_powerpoint_97")
                else -> ct("core_office_word_97")
            }
            return listOf(ct("core_office_ole_kept", kind))
        }
        val files = runCatching { Zip.read(b) }.getOrNull() ?: return listOf(ct("core_office_document"))
        val kind = officePackage(files) ?: ct("core_office_document")
        val notes = mutableListOf(ct("core_office_kept", kind))
        if ((ext == "doc" || ext == "xls" || ext == "ppt") && files.containsKey("[Content_Types].xml")) {
            notes.add(ct("core_office_ext_mismatch", ext))
        }
        if (files.keys.any { it.startsWith("_xmlsignatures/") } || files.containsKey("META-INF/documentsignatures.xml")) {
            notes.add(ct("core_office_signature_unchecked"))
        }
        return notes
    }

    /** The kind of picture, and for a TIFF its pages and coding (page images of official documents are CCITT G4 scans). */
    private fun imageNote(b: ByteArray): String? {
        val kind = ImageKind.of(b) ?: return null
        if (kind != ImageKind.TIFF) return ct("core_image_kind", kind.title)
        val pages = runCatching { TiffDecoder.directories(b) }.getOrNull() ?: return ct("core_tiff_unreadable")
        return ct("core_tiff_pages", pages.size, pages.first().describe())
    }

    /**
     * Adds the C2PA manifest store of a file (any container of C2paContainers, or a sidecar .c2pa file), when it has
     * one, and what the file declares about AI generation and watermarks (C2PA actions, soft bindings, XMP), which is
     * read without detecting anything. A file of another format without a store is returned unchanged.
     */
    private suspend fun contentCredentials(
        b: ByteArray, report: DocumentReport, pki: PkiSupport, checks: CmsChecks, trust: DocumentTrustSource, now: Instant,
        /** The file a sidecar manifest was made for, when the holder has it: the data hash is checked over it. */
        sidecarAsset: ByteArray? = null,
        external: C2paFetch? = null,
        /** The media type by the file name: the comment syntax structured text may use around its manifest. */
        mediaType: String? = null,
    ): DocumentReport {
        // A live media stream (an initialization segment and media segments, or one segment): every part is checked.
        val stream = if (sidecarAsset != null) null else runCatching { C2paLive.split(b) }.getOrNull()?.takeIf { C2paLive.isLive(it) }
        if (stream != null) {
            val (info, signature) = C2paLiveInspection(pki, checks, trust).inspect(stream, now, external)
            val live = info.live!!
            val note = ct("core_c2pa_live_present", live.parts.count { !it.init }, live.failedParts)
            val problems = if (signature == null && live.failedParts > 0) listOf(ct("core_c2pa_live_failed", live.failedParts, live.parts.size)) else emptyList()
            return report.copy(c2pa = info, signatures = report.signatures + listOfNotNull(signature), title = report.title ?: info.manifests.firstOrNull()?.title,
                notes = report.notes + note, problems = report.problems + problems)
        }
        val store = runCatching { C2paManifests.read(b, mediaType) }.getOrNull()?.let { s ->
            if (s.asset == null && sidecarAsset != null) C2paStore(s.container, s.root, s.manifests, sidecarAsset, C2paContainers.detect(sidecarAsset)) else s
        }
        if (store == null) {
            // A manifest store kept elsewhere (an HTML link, a text manifest block or checkpoint with a URI) is not fetched.
            C2paContainers.externalReference(b)?.let { return report.copy(notes = report.notes + ct("core_c2pa_external_reference", it)) }
            if (report.format != DocumentFormat.IMAGE) return report
            val ai = if (report.format == DocumentFormat.IMAGE) runCatching { AiProvenanceReader.read(b, null) }.getOrNull() else null
            return report.copy(aiProvenance = ai)
        }
        val (checked, checkedSignature) = C2paSignatures(pki, checks, trust).inspect(store, now)
        val info = C2paExternal.apply(store, checked, external)
        // Retrieved cloud data that does not match its label or fails as an embedded assertion rejects the claim.
        val before = checked.manifests.firstOrNull { it.active }?.statuses.orEmpty().toSet()
        val rejected = info.manifests.firstOrNull { it.active }?.statuses.orEmpty().any { it.failsIntegrity && it !in before }
        val signature = if (rejected && checkedSignature != null) {
            checkedSignature.copy(integrity = Check.FAIL, problems = checkedSignature.problems + ct("core_c2pa_ext_rejected"))
        } else checkedSignature
        val signed = info.manifests.filter { m -> m.statuses.any { it.code == "claimSignature.validated" } }.map { it.label }.toSet()
        val ai = runCatching { AiProvenanceReader.read(store.asset, store, signed) }.getOrNull()
        val note = ct("core_c2pa_present", info.manifests.size, store.container)
        return report.copy(c2pa = info, aiProvenance = ai, signatures = report.signatures + listOfNotNull(signature), title = report.title ?: info.manifests.firstOrNull()?.title, notes = report.notes + note)
    }

    private fun certificateNote(b: ByteArray): String? =
        Bc.holder(b)?.let { ct("core_x509_file", it.subject) }

    // ---- PDF ----

    actual suspend fun inspectWithheldPdf(
        bytes: ByteArray,
        byteRange: IntArray,
        sha256: ByteArray,
        trust: DocumentTrustSource,
        now: Instant,
    ): DocumentReport = SignedFileInspection.withheldPdf(bytes, byteRange, sha256, trust, now)

    /** The DER object at the start of a zero-padded /Contents (BER with indefinite lengths is kept whole). */
    internal fun trimDer(b: ByteArray): ByteArray = SignedFileInspection.trimDer(b)

    // ---- CMS ----

    private suspend fun cms(bytes: ByteArray, detached: ByteArray?, fileName: String?, base: DocumentReport, checks: CmsChecks, now: Instant): DocumentReport {
        val notes = ArrayList<String>()
        if (GmSignedData.isGm(bytes)) {
            val gm = GmSignedData.parse(bytes)
            val content = gm.content ?: detached
            val sigs = gm.signers.mapIndexed { i, s ->
                val cert = gm.signerCertificate(s)
                val problems = ArrayList<String>()
                val integrity = when {
                    cert == null -> { problems.add(ct("core_sig_no_signer_cert")); Check.NOT_CHECKED }
                    content == null -> Check.NOT_CHECKED
                    else -> gm.verify(s, cert, content).also { if (it == Check.FAIL) problems.add(ct("core_sig_value_mismatch")) }
                }
                val n = if (content == null) mutableListOf(ct("core_sig_detached_needs_content")) else mutableListOf()
                checks.evaluate(SignatureFormat.CADES, fileName ?: ct("core_signer_n", i + 1), AlgorithmNames.signature(s.signatureOid, s.digestOid), cert,
                    gm.certificates, integrity, null, null, emptyList(), emptyList(), now, problems, n, coversWhole = content != null)
            }
            return base.copy(format = DocumentFormat.CMS_SIGNED, signatures = sigs, notes = listOf(ct("core_gm_signed_data")))
        }
        return SignedFileInspection.cms(bytes, detached, fileName, base, checks.core, now) { sniff(it, null) }
    }

    private fun enveloped(bytes: ByteArray, fileName: String?, base: DocumentReport): DocumentReport {
        val ci = ContentInfo.getInstance(Bc.parse(bytes))
        val env = EnvelopedData.getInstance(ci.content)
        val recipients = ArrayList<String>()
        val keyAlgs = ArrayList<String>()
        for (r in env.recipientInfos) {
            val ri = RecipientInfo.getInstance(r).info
            if (ri is KeyTransRecipientInfo) {
                val iss = runCatching { org.bouncycastle.asn1.cms.IssuerAndSerialNumber.getInstance(ri.recipientIdentifier.id) }.getOrNull()
                recipients.add(if (iss != null) ct("core_recipient_issuer", iss.name, iss.serialNumber.value.toString(16)) else ct("core_recipient_key_id"))
                keyAlgs.add(algName(ri.keyEncryptionAlgorithm))
            } else recipients.add(ct("core_recipient_other"))
        }
        val eci = env.encryptedContentInfo
        val info = EnvelopeInfo(recipients, algName(eci.contentEncryptionAlgorithm), keyAlgs.distinct(), eci.encryptedContent?.octets?.size ?: 0)
        val notes = ArrayList<String>()
        notes.add(ct("core_enveloped_only"))
        val asdt = fileName?.lowercase()?.endsWith(".asdt") == true || recipients.any { it.contains("www.ris.gov.tw") }
        if (asdt) notes.add(ct("core_asdt_note"))
        return base.copy(format = DocumentFormat.CMS_ENVELOPED, envelope = info, notes = notes)
    }

    private fun algName(a: AlgorithmIdentifier): String = when (a.algorithm.id) {
        "1.2.840.113549.1.1.1" -> "RSA"
        "1.2.840.113549.1.1.7" -> "RSA-OAEP"
        "1.2.840.113549.3.7" -> "3DES-CBC"
        "2.16.840.1.101.3.4.1.2" -> "AES-128-CBC"
        "2.16.840.1.101.3.4.1.22" -> "AES-192-CBC"
        "2.16.840.1.101.3.4.1.42" -> "AES-256-CBC"
        "1.2.156.10197.1.104" -> "SM4-CBC"
        else -> a.algorithm.id
    }

    private suspend fun timestampFile(bytes: ByteArray, detached: ByteArray?, base: DocumentReport, checks: CmsChecks): DocumentReport =
        SignedFileInspection.timestampFile(bytes, detached, base, checks.core)

    // ---- XML, containers, OpenCerts ----

    private suspend fun xml(bytes: ByteArray, fileName: String?, base: DocumentReport, checks: CmsChecks, now: Instant, related: Map<String, ByteArray>): DocumentReport {
        val doc = runCatching { XmlParsing.parse(bytes) }.getOrElse {
            return base.copy(format = DocumentFormat.XML, problems = listOf(ct("core_xml_malformed") + (it.message ?: "")))
        }
        val notes = ArrayList<String>()
        val official = if (doc.documentElement != null) OfficialDocuments.parse(bytes) else null
        val title = official?.let { o ->
            notes.add(ct("core_official_note", o.category?.takeIf { it != o.kind }?.let { c -> ct("core_pair_comma", o.kind, c) } ?: o.kind))
            if (o.kind == "線上簽核") {
                notes.add(ct("core_approval_not_xades"))
            }
            if (o.kind == "線上簽核") ct("core_approval_title", o.steps.size) else (o.subject ?: o.title).take(80)
        }
        val sigs = XmlDsig.verify(bytes, fileName ?: ct("core_xml_signature"), checks, now) +
            if (ApprovalSignatures.isApproval(doc)) ApprovalSignatures.verify(bytes, checks, now, related) else emptyList()
        // Documents are signed on their way through the exchange, not in the file a recipient downloads.
        if (official != null && sigs.isEmpty() && official.kind in OfficialDocuments.SENT_KINDS) notes.add(ct("core_official_unsigned"))
        return base.copy(format = DocumentFormat.XML, title = title, signatures = sigs, notes = notes)
    }

    private suspend fun container(bytes: ByteArray, base: DocumentReport, checks: CmsChecks, now: Instant): DocumentReport {
        val files = Zip.read(bytes)
        val entries = files.keys.toList()
        return when {
            "OFD.xml" in files -> {
                val ofd = OfdSignatures(files, checks)
                val pkg = runCatching { OfdPackage.read(files) }.getOrNull()
                val doc = pkg?.documents?.firstOrNull()
                val title = ofd.title() ?: doc?.let { d -> ChinaInvoice.parse(OfdText.extract(pkg, 1), d.tagValues())?.kind }
                val attachments = pkg?.documents.orEmpty().flatMap { it.attachments }
                val notes = buildList {
                    if (attachments.isNotEmpty()) add(ct("core_ofd_attachments", attachments.joinToString(ct("core_sep_list")) { it.name }))
                    if (pkg != null && pkg.documents.size > 1) add(ct("core_ofd_documents", pkg.documents.size))
                    if (pkg != null && pkg.pages.any { it.repaired }) add(ct("core_ofd_repaired"))
                }
                base.copy(
                    format = DocumentFormat.OFD, title = title, pages = pkg?.pageCount ?: ofd.pageCount(), signatures = ofd.verify(now),
                    entries = entries, signaturePlacements = pkg?.let { ofdPlacements(it, ofd.stamps()) }.orEmpty(), notes = notes,
                )
            }
            Asic.isAsic(files) -> base.copy(format = DocumentFormat.ASIC_E, signatures = Asic.verify(files, checks, now), entries = entries.filter { !it.startsWith("META-INF/") && it != "mimetype" })
            else -> base.copy(format = DocumentFormat.ZIP, entries = entries, notes = listOf(ct("core_zip_entries", entries.size)))
        }
    }

    /** Each seal's place on its page, as fractions of the page (origin top left), for the frames over the preview. */
    private fun ofdPlacements(pkg: OfdPackage, stamps: List<OfdStamp>): List<SignaturePlacementInfo> {
        val pages = pkg.documents.firstOrNull()?.pages.orEmpty()
        return stamps.mapNotNull { st ->
            val page = pages.firstOrNull { it.id == st.pageId } ?: pages.getOrNull(st.pageId.toIntOrNull()?.minus(1) ?: -1) ?: return@mapNotNull null
            val b = page.box
            SignaturePlacementInfo(
                st.label, page.index,
                ((st.boundary.x - b.x) / b.w).toFloat().coerceIn(0f, 1f), ((st.boundary.y - b.y) / b.h).toFloat().coerceIn(0f, 1f),
                ((st.boundary.x + st.boundary.w - b.x) / b.w).toFloat().coerceIn(0f, 1f), ((st.boundary.y + st.boundary.h - b.y) / b.h).toFloat().coerceIn(0f, 1f),
                true,
            )
        }
    }

    actual fun ofdStamps(bytes: ByteArray): List<OfdStamp> = runCatching {
        val files = Zip.read(bytes)
        if ("OFD.xml" !in files) emptyList() else OfdSignatures(files).stamps()
    }.getOrDefault(emptyList())

    private fun openCerts(bytes: ByteArray, base: DocumentReport): DocumentReport {
        val doc = OpenAttestationDocument.parse(bytes) ?: return base.copy(format = DocumentFormat.JSON)
        val info = OpenCertInfo(
            version = doc.version,
            name = doc.name,
            issuers = doc.issuers.mapNotNull { it.name },
            identityProofs = doc.issuers.mapNotNull { i -> i.identityType?.let { t -> t + (i.identityLocation?.let { ct("core_colon_value", it) } ?: "") } },
            fields = doc.fields(),
            integrity = doc.integrity,
            issuerVerified = Check.NOT_CHECKED,
        )
        val notes = listOf(ct("core_opencerts_checked"))
        return base.copy(format = DocumentFormat.OPENCERTS, title = info.name, openCert = info, notes = notes)
    }

    // ---- RFC 3161 ----

    actual suspend fun verifyTimestamp(token: ByteArray, data: ByteArray, trust: DocumentTrustSource): TimestampInfo =
        CmsCore(PkiCore(trust)).timestamp(CmsCore.tokenOf(token), data)

    actual suspend fun verifyTimestampDigest(token: ByteArray, sha256: ByteArray, trust: DocumentTrustSource): TimestampInfo =
        CmsCore(PkiCore(trust)).timestamp(CmsCore.tokenOf(token), ByteArray(0), sha256)

    actual fun timestampRequest(data: ByteArray): ByteArray = timestampRequestForDigest(DocCrypto.digest("SHA-256", data))

    /** A TimeStampReq over an already computed SHA-256 [digest]. */
    fun timestampRequestForDigest(digest: ByteArray): ByteArray = SignedFileInspection.timestampRequestForDigest(digest)

    actual fun timestampToken(response: ByteArray): ByteArray = SignedFileInspection.timestampToken(response)

    actual fun encapsulatedContent(cms: ByteArray): ByteArray? = runCatching {
        if (GmSignedData.isGm(cms)) GmSignedData.parse(cms).content else SignedFileInspection.encapsulatedContent(cms)
    }.getOrNull()
}
