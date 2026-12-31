package diw.wallet.core.document

import diw.wallet.core.i18n.CoreText
import diw.wallet.core.i18n.ct
import diw.wallet.core.document.pdf.PdfDates
import diw.wallet.core.document.pdf.PdfDss
import diw.wallet.core.document.pdf.PdfException
import diw.wallet.core.document.pdf.PdfFile
import diw.wallet.core.document.pdf.PdfSignatureField
import diw.wallet.core.document.pdf.PdfSignatures
import diw.wallet.core.pki.Ber
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.CmsSignedData
import diw.wallet.core.pki.Signatures
import diw.wallet.core.x509.Der
import kotlin.time.Instant

/**
 * The signature checks of PDF files (PAdES, PDF PKCS#7, document time stamps), CMS files (.p7s, .p7m) and RFC 3161
 * tokens, in common code so that every platform reports the same.
 */
object SignedFileInspection {

    // ---- PDF ----

    /** Checks the one PDF signature over [byteRange] of a file whose signed bytes are partly withheld; see DocumentInspector. */
    suspend fun withheldPdf(bytes: ByteArray, byteRange: IntArray, sha256: ByteArray, trust: DocumentTrustSource, now: Instant): DocumentReport {
        require(sha256.size == 32)
        val range = byteRange.map { it.toLong() }
        val core = CmsCore(PkiCore(trust))
        val base = DocumentReport(DocumentFormat.PDF, "", bytes.size.toLong(), checkedAt = now.epochSeconds)
        // Labels as pdf() assigns them; signatures over other ranges read withheld bytes and cannot be checked here.
        val fields = PdfSignatures(PdfFile(bytes)).fields().sortedBy { it.signedLength }
        val index = fields.indexOfFirst { it.byteRange == range }
        val report = pdf(bytes, base, core, now, range to sha256)
        if (index < 0) return report.copy(signatures = emptyList(), problems = report.problems + ct("core_attested_sig_missing"))
        val label = fields[index].fieldName ?: ct("core_signature_n", index + 1)
        return report.copy(signatures = report.signatures.filter { it.label == label })
    }

    suspend fun pdf(bytes: ByteArray, base: DocumentReport, core: CmsCore, now: Instant, withheld: Pair<List<Long>, ByteArray>? = null): DocumentReport {
        val pdf = try { PdfFile(bytes) } catch (e: PdfException) {
            return base.copy(format = DocumentFormat.PDF, problems = listOf(ct("core_pdf_unreadable") + e.message))
        }
        val sigs = PdfSignatures(pdf)
        val notes = ArrayList<String>()
        val problems = ArrayList<String>()
        if (pdf.reconstructed) notes.add(ct("core_pdf_xref_repaired"))
        if (pdf.encrypted) {
            if (pdf.encryptionProblem != null) problems.add(ct("core_pdf_encrypted_password", pdf.encryptionProblem))
            else notes.add(ct("core_pdf_encrypted_empty"))
        }
        val dss = sigs.dss()
        val fields = sigs.fields().sortedBy { it.signedLength }
        val fileEnd = significantEnd(bytes)
        val results = ArrayList<Pair<PdfSignatureField, SignatureInfo>>()
        for ((i, f) in fields.withIndex()) {
            val label = f.fieldName ?: ct("core_signature_n", i + 1)
            val info = pdfSignature(f, bytes, label, dss, core, now, withheld?.takeIf { it.first == f.byteRange }?.second)
            val whole = f.signedLength >= fileEnd
            val (changes, changeProblems) = if (whole) LaterChanges.NONE to emptyList() else sigs.changesAfter(f.signedLength)
            val p = info.problems.toMutableList()
            val n = info.notes.toMutableList()
            var integrity = info.integrity
            if (!f.gapIsContentsOnly) { p.add(ct("core_pdf_byterange_gap")); integrity = Check.FAIL }
            p.addAll(changeProblems)
            // ISO 32000-2 12.8.2.2: a DSS and document time stamps may follow any certification, P=1 included.
            val laterSignature = fields.any { it.signedLength > f.signedLength && it.subFilter != "ETSI.RFC3161" }
            if (f.docMdpPermission == 1 && changes != LaterChanges.NONE && (changes != LaterChanges.SIGNATURES_ONLY || laterSignature)) {
                p.add(ct("core_pdf_docmdp_violated"))
            }
            if (f.docMdpPermission != null) n.add(ct("core_pdf_docmdp", f.docMdpPermission))
            if (!whole && changes == LaterChanges.SIGNATURES_ONLY) n.add(ct("core_pdf_only_sig_updates"))
            results.add(f to info.copy(
                integrity = integrity,
                coversWholeDocument = whole,
                laterChanges = changes,
                claimedTime = info.claimedTime ?: PdfDates.parse(f.claimedTime),
                reason = f.reason,
                location = f.location,
                signerName = f.name?.takeIf { it.isNotBlank() } ?: info.signerName,
                docMdp = f.docMdpPermission,
                problems = p,
                notes = n,
            ))
        }
        // A trusted document time stamp added later proves the earlier signatures existed at its time (PAdES-LTA).
        val docStamps = results.filter { it.first.subFilter == "ETSI.RFC3161" && it.second.timestamp?.trusted == true }
        val upgraded = results.map { (f, info) ->
            if (info.certificateValidity == Check.PASS || info.timestamp?.trusted == true || info.signer == null) return@map f to info
            val later = docStamps.filter { it.first.signedLength > f.signedLength }.minByOrNull { it.first.signedLength } ?: return@map f to info
            val t = later.second.timestamp!!.time
            if (t in info.signer.notBefore..info.signer.notAfter && info.problems.none { it.startsWith(CoreText.prefix("core_cms_cert_revoked")) }) {
                f to info.copy(
                    certificateValidity = Check.PASS,
                    problems = info.problems.filterNot { it == ct("core_cms_cert_not_valid") },
                    notes = info.notes.filterNot { it.startsWith(ct("core_cert_expired_prefix")) } + ct("core_cert_valid_at_doc_tst"),
                )
            } else f to info
        }
        val level = padesLevel(upgraded, dss)
        if (level != null) notes.add(level)
        // Where each signature sits on its page, matched to the SignatureInfo label by field name.
        val labels = upgraded.map { it.second.label }.toSet()
        val placements = sigs.placements().filter { it.fieldName != null && it.fieldName in labels }.map {
            SignaturePlacementInfo(it.fieldName!!, it.page, it.x0, it.y0, it.x1, it.y1, it.visible)
        }
        if (dss != null) notes.add(ct("core_pdf_dss", dss.certificates.size, dss.ocsps.size, dss.crls.size))
        return base.copy(
            format = DocumentFormat.PDF,
            title = sigs.title(),
            pages = sigs.pageCount(),
            encrypted = pdf.encrypted,
            signatures = upgraded.map { it.second },
            signaturePlacements = placements,
            notes = notes,
            problems = problems,
        )
    }

    /** Last byte that is not trailing whitespace or NUL, plus one. */
    private fun significantEnd(b: ByteArray): Long {
        var e = b.size
        while (e > 0 && (b[e - 1].toInt() and 0xFF).let { it == 0 || it == 0x20 || it == 0x0A || it == 0x0D || it == 0x09 || it == 0x0C }) e--
        return e.toLong()
    }

    private fun padesLevel(sigs: List<Pair<PdfSignatureField, SignatureInfo>>, dss: PdfDss?): String? {
        val pades = sigs.filter { it.first.subFilter == "ETSI.CAdES.detached" }
        if (pades.isEmpty()) return null
        val first = pades.first()
        val ownTs = first.second.timestamp != null
        val docTsAfter = sigs.count { it.first.subFilter == "ETSI.RFC3161" && it.first.signedLength > first.first.signedLength }
        val hasLt = (dss != null && (dss.ocsps.isNotEmpty() || dss.crls.isNotEmpty())) || first.second.revocationData
        val level = when {
            hasLt && docTsAfter >= 1 && (ownTs || docTsAfter >= 2) -> "B-LTA"
            hasLt && (ownTs || docTsAfter >= 1) -> "B-LT"
            ownTs || docTsAfter >= 1 -> "B-T"
            else -> "B-B"
        }
        return ct("core_pades_level", level)
    }

    private suspend fun pdfSignature(f: PdfSignatureField, bytes: ByteArray, label: String, dss: PdfDss?, core: CmsCore, now: Instant,
        withheldSha256: ByteArray? = null): SignatureInfo {
        if (withheldSha256 != null) {
            // Parts of the signed bytes are withheld (zkPDF): the proven SHA-256 stands for them. Only SHA-256 CMS.
            if (f.subFilter !in setOf("ETSI.CAdES.detached", "adbe.pkcs7.detached")) {
                return core.failed(SignatureFormat.PADES, label, ct("core_zk_format_unsupported"))
            }
            val format = if (f.subFilter == "ETSI.CAdES.detached") SignatureFormat.PADES else SignatureFormat.PDF_PKCS7
            return core.verify(trimDer(f.contents), null, format, label, now, dss?.certificates.orEmpty(), dss?.ocsps.orEmpty(),
                dss?.crls.orEmpty(), fallbackClaimed = PdfDates.parse(f.claimedTime), contentSha256 = withheldSha256).first()
        }
        val signed = try { f.signedData(bytes) } catch (e: PdfException) {
            return core.failed(SignatureFormat.PADES, label, ct("core_sig_range_invalid") + e.message)
        }
        val contents = trimDer(f.contents)
        val dssCerts = dss?.certificates.orEmpty()
        val dssOcsps = dss?.ocsps.orEmpty()
        val dssCrls = dss?.crls.orEmpty()
        // The /M entry stands for the claimed signing time when the CMS has no signingTime attribute (PDF PKCS#7).
        val m = PdfDates.parse(f.claimedTime)
        return when (f.subFilter) {
            "ETSI.RFC3161" -> timestampSignature(core.timestamp(contents, signed), SignatureFormat.PDF_DOC_TIMESTAMP, label)
            "adbe.pkcs7.sha1" -> {
                val r = core.verify(contents, null, SignatureFormat.PDF_PKCS7_SHA1, label, now, dssCerts, dssOcsps, dssCrls, fallbackClaimed = m).first()
                val inner = CmsSignedData.orNull(contents)?.content
                if (inner == null || !inner.contentEquals(DocCrypto.digest("SHA-1", signed))) {
                    r.copy(integrity = Check.FAIL, problems = r.problems + ct("core_sha1_digest_mismatch"))
                } else r.copy(notes = r.notes + ct("core_weak_sha1_pkcs7"))
            }
            "adbe.x509.rsa_sha1" -> x509RsaSha1(f, signed, contents, label, core, now)
            "ETSI.CAdES.detached" -> core.verify(contents, signed, SignatureFormat.PADES, label, now, dssCerts, dssOcsps, dssCrls, fallbackClaimed = m).first()
            else -> core.verify(contents, signed, SignatureFormat.PDF_PKCS7, label, now, dssCerts, dssOcsps, dssCrls, fallbackClaimed = m).first()
        }
    }

    /**
     * The DER object at the start of a zero-padded /Contents: a SEQUENCE (CMS) or an OCTET STRING (adbe.x509.rsa_sha1).
     * BER with indefinite lengths is kept whole.
     */
    fun trimDer(b: ByteArray): ByteArray {
        if (b.size < 2 || (b[0] != 0x30.toByte() && b[0] != 0x04.toByte())) return b
        val l0 = b[1].toInt() and 0xFF
        if (l0 == 0x80) return b
        val (len, hdr) = when {
            l0 < 0x80 -> l0 to 2
            else -> {
                val n = l0 and 0x7F
                if (n > 4 || b.size < 2 + n) return b
                var v = 0
                for (i in 0 until n) v = (v shl 8) or (b[2 + i].toInt() and 0xFF)
                v to 2 + n
            }
        }
        return if (hdr + len <= b.size) b.copyOfRange(0, hdr + len) else b
    }

    /** sha1WithRSAEncryption with NULL parameters. */
    private val SHA1_WITH_RSA = byteArrayOf(0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00)

    private suspend fun x509RsaSha1(f: PdfSignatureField, signed: ByteArray, contents: ByteArray, label: String, core: CmsCore, now: Instant): SignatureInfo {
        val certs = f.certificates.mapNotNull { Cert.orNull(it) }
        val signer = certs.firstOrNull()
        val value = runCatching { Der.parse(contents).takeIf { it.isUniversal(Der.OCTET_STRING) }?.content }.getOrNull() ?: contents
        val problems = ArrayList<String>()
        val integrity = if (signer == null) { problems.add(ct("core_sig_no_cert")); Check.NOT_CHECKED } else {
            val ok = runCatching { Signatures.verify(signer.spki, SHA1_WITH_RSA, signed, value) == true }.getOrDefault(false)
            if (ok) Check.PASS else { problems.add(ct("core_sig_value_mismatch")); Check.FAIL }
        }
        return core.evaluate(SignatureFormat.PDF_X509, label, "RSA SHA-1", signer, certs, integrity, null, null, emptyList(), emptyList(), now,
            problems, mutableListOf(ct("core_weak_sha1_x509")))
    }

    /** A time-stamp token shown as a signature of its own (document time stamp, .tsr file). */
    fun timestampSignature(ts: TimestampInfo, format: SignatureFormat, label: String): SignatureInfo {
        val integrity = when {
            ts.imprint == Check.FAIL || ts.signature == Check.FAIL -> Check.FAIL
            ts.imprint == Check.PASS && ts.signature == Check.PASS -> Check.PASS
            else -> Check.NOT_CHECKED
        }
        val signerInfo = ts.chain.firstOrNull()
        val validity = when {
            signerInfo == null -> Check.NOT_CHECKED
            ts.time in signerInfo.notBefore..signerInfo.notAfter -> Check.PASS
            else -> Check.FAIL
        }
        return SignatureInfo(
            format = format,
            label = label,
            algorithm = ts.hashAlgorithm,
            signer = signerInfo,
            chain = ts.chain,
            integrity = integrity,
            coversWholeDocument = null,
            claimedTime = ts.time,
            timestamp = ts,
            trust = ts.trust,
            certificateValidity = validity,
            signerName = ts.tsa,
            problems = ts.problems,
            notes = listOf(ct("core_tsa_line", ts.tsa ?: ct("core_unknown"))),
        )
    }

    // ---- CMS and RFC 3161 files ----

    /** A CMS SignedData file (.p7s with [detached] content, .p7m, certs-only .p7b); [sniff] names the format of encapsulated content. */
    suspend fun cms(bytes: ByteArray, detached: ByteArray?, fileName: String?, base: DocumentReport, core: CmsCore, now: Instant,
        sniff: (ByteArray) -> DocumentFormat): DocumentReport {
        val notes = ArrayList<String>()
        val sd = CmsSignedData.parse(bytes)
        val encapsulated = sd.content
        if (sd.signers.isEmpty()) return base.copy(format = DocumentFormat.CMS_SIGNED, notes = listOf(ct("core_p7b_only", sd.certificates.size)))
        val content = encapsulated ?: detached
        if (encapsulated != null) notes.add(ct("core_encapsulated_content", encapsulated.size))
        else if (detached != null) notes.add(ct("core_detached_checked"))
        val sigs = core.verify(bytes, if (encapsulated == null) detached else null, SignatureFormat.CADES, fileName ?: ct("core_cms_signature"), now)
            .map { it.copy(coversWholeDocument = content != null) }
        val inner = encapsulated?.let { sniff(it) }
        if (inner != null && inner != DocumentFormat.OTHER) notes.add(ct("core_inner_file", inner.name))
        return base.copy(format = DocumentFormat.CMS_SIGNED, signatures = sigs, notes = notes)
    }

    /** An RFC 3161 token or response file, checked over [detached] when the user picked the stamped file. */
    suspend fun timestampFile(bytes: ByteArray, detached: ByteArray?, base: DocumentReport, core: CmsCore): DocumentReport {
        val token = CmsCore.tokenOf(bytes)
        val ts = core.timestamp(token, detached ?: ByteArray(0))
        val info = if (detached == null) ts.copy(imprint = Check.NOT_CHECKED, problems = ts.problems.filterNot { it == ct("core_tst_data_mismatch") }) else ts
        val sig = timestampSignature(info, SignatureFormat.RFC3161, ct("core_time_stamp"))
        val notes = if (detached == null) listOf(ct("core_tst_needs_content")) else emptyList()
        return base.copy(format = DocumentFormat.TIMESTAMP, signatures = listOf(sig.copy(coversWholeDocument = detached != null)), notes = notes)
    }

    /** Whether [b] is a CMS SignedData whose content is a TSTInfo, or a TimeStampResp. */
    fun isTimestamp(b: ByteArray): Boolean {
        CmsSignedData.orNull(b)?.let { return it.contentType == CmsSignedData.TST_INFO }
        return runCatching {
            val f = Der.parse(Ber.normalize(b)).children()
            f[0].isUniversal(Der.SEQUENCE) && f[0].children()[0].isUniversal(Der.INTEGER)
        }.getOrDefault(false)
    }

    private fun integer(value: ByteArray): ByteArray {
        var start = 0
        while (start < value.size - 1 && value[start].toInt() == 0) start++
        var v = value.copyOfRange(start, value.size)
        if (v.isEmpty()) v = byteArrayOf(0)
        if (v[0] < 0) v = byteArrayOf(0) + v
        return tlv(0x02, v)
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + Ber.encodeLength(content.size) + content

    /** sha256 AlgorithmIdentifier without parameters (RFC 5754 2), as Bouncy Castle writes it in a TimeStampReq. */
    private val SHA256_ALG = byteArrayOf(0x30, 0x0B, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01)

    /** DER of a TimeStampReq (RFC 3161 2.4.1) for the SHA-256 [digest] with [nonce] and certReq true. */
    fun timestampRequestForDigest(digest: ByteArray, nonce: ByteArray = DocCrypto.randomBytes(8)): ByteArray {
        val imprint = tlv(0x30, SHA256_ALG + tlv(0x04, digest))
        return tlv(0x30, integer(byteArrayOf(1)) + imprint + integer(byteArrayOf(0) + nonce) + byteArrayOf(0x01, 0x01, 0xFF.toByte()))
    }

    /** The token of a TimeStampResp; throws with the TSA's status text when it was not granted. */
    fun timestampToken(response: ByteArray): ByteArray {
        val f = Der.parse(Ber.normalize(response)).children()
        val status = f[0].children()
        val code = status[0].long().toInt()
        val token = f.getOrNull(1)
        if (token == null || code !in 0..1) {
            val text = status.getOrNull(1)?.takeIf { it.isUniversal(Der.SEQUENCE) }?.children()?.joinToString("") { runCatching { it.string() }.getOrDefault("") }
            throw IllegalStateException(ct("core_tsa_refused") + (text ?: ct("core_status_n", code)))
        }
        return token.encoded
    }

    /** Content of an enveloping CMS signature (.p7m), or null when the signature is detached. */
    fun encapsulatedContent(cms: ByteArray): ByteArray? = CmsSignedData.orNull(cms)?.content

    /**
     * An XML file: its XML signatures (XMLDSig, XAdES, detached references from [related]) and, for Taiwan's
     * official documents, the kind of document and the signing points of an online approval file (.si).
     */
    suspend fun xml(bytes: ByteArray, fileName: String?, base: DocumentReport, core: CmsCore, now: Instant, related: Map<String, ByteArray>): DocumentReport {
        val doc = runCatching { XmlParsing.parse(bytes) }.getOrElse {
            return base.copy(format = DocumentFormat.XML, problems = listOf(ct("core_xml_malformed") + (it.message ?: "")))
        }
        val notes = ArrayList<String>()
        val official = if (doc.documentElement != null) diw.wallet.core.document.official.OfficialDocuments.parse(bytes) else null
        val title = official?.let { o ->
            notes.add(ct("core_official_note", o.category?.takeIf { it != o.kind }?.let { c -> ct("core_pair_comma", o.kind, c) } ?: o.kind))
            if (o.kind == "線上簽核") {
                notes.add(ct("core_approval_not_xades"))
            }
            if (o.kind == "線上簽核") ct("core_approval_title", o.steps.size) else (o.subject ?: o.title).take(80)
        }
        val sigs = XmlDsig.verify(bytes, fileName ?: ct("core_xml_signature"), core, now) +
            if (ApprovalSignatures.isApproval(doc)) ApprovalSignatures.verify(bytes, core, now, related) else emptyList()
        // Documents are signed on their way through the exchange, not in the file a recipient downloads.
        if (official != null && sigs.isEmpty() && official.kind in diw.wallet.core.document.official.OfficialDocuments.SENT_KINDS) notes.add(ct("core_official_unsigned"))
        return base.copy(format = DocumentFormat.XML, title = title, signatures = sigs, notes = notes)
    }
}
