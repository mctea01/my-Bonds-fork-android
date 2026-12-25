package diw.wallet.core.document

import diw.wallet.core.document.ofd.OfdBox
import diw.wallet.core.document.ofd.OfdStamp
import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.Names
import diw.wallet.core.x509.Der
import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.UtcOffset
import kotlinx.datetime.toInstant
import kotlin.io.encoding.Base64
import kotlin.time.Instant

/**
 * OFD (GB/T 33190) signatures: electronic seals (GB/T 38540 SES_Signature, version 4 and the GM/T 0031 version
 * 1) and digital signatures (GB/T 35275 SignedData). The signature covers Signature.xml, whose References hold the
 * SM3 (or other) digest of every protected file in the container. The ASN.1 is read by the common DER reader (BER
 * accepted) and signatures are checked through the crypto chain, so every platform reports the same.
 */
internal class OfdSignatures(private val files: Map<String, ByteArray>, private val checker: CmsCore? = null) {
    /** Checks need trust; reading the stamps does not. */
    private val checks: CmsCore get() = checker ?: error("OfdSignatures without CmsCore cannot verify")

    private fun file(path: String, base: String): ByteArray? {
        val p = if (path.startsWith("/")) path.removePrefix("/") else (if (base.isEmpty()) path else "$base/$path")
        return files[normalize(p)]
    }

    private fun normalize(p: String): String {
        val out = ArrayList<String>()
        for (part in p.replace('\\', '/').split('/')) when (part) {
            "", "." -> {}
            ".." -> if (out.isNotEmpty()) out.removeAt(out.size - 1)
            else -> out.add(part)
        }
        return out.joinToString("/")
    }

    private fun dir(path: String) = normalize(path).substringBeforeLast('/', "")

    /** Title of the first document (DocInfo/Title) when present. */
    fun title(): String? = runCatching {
        val ofd = XmlParsing.parse(files["OFD.xml"]!!)
        XmlParsing.descendants(ofd, null, "Title").firstOrNull()?.textContent?.trim()?.ifEmpty { null }
    }.getOrNull()

    fun pageCount(): Int? = runCatching {
        val ofd = XmlParsing.parse(files["OFD.xml"]!!)
        val root = XmlParsing.descendants(ofd, null, "DocRoot").first().textContent.trim()
        val doc = XmlParsing.parse(file(root, "")!!)
        XmlParsing.descendants(doc, null, "Page").size
    }.getOrNull()

    /** One signature listed in a Signatures.xml: its descriptor, type (Seal or Sign), ID and report label. */
    private class Entry(val path: String, val seal: Boolean, val id: String) {
        val label: String get() = (if (seal) ct("core_ofd_seal") else ct("core_ofd_signature")) + if (id.isNotEmpty()) " $id" else ""
    }

    private fun entries(): List<Entry> {
        val ofd = XmlParsing.parse(files["OFD.xml"] ?: return emptyList())
        val out = ArrayList<Entry>()
        for (sigsRef in XmlParsing.descendants(ofd, null, "Signatures")) {
            val path = sigsRef.textContent.trim().ifEmpty { continue }
            val sigsBytes = file(path, "") ?: continue
            val base = dir(path.removePrefix("/"))
            val sigs = runCatching { XmlParsing.parse(sigsBytes) }.getOrNull() ?: continue
            for (s in XmlParsing.descendants(sigs, null, "Signature")) {
                val loc = s.getAttribute("BaseLoc").ifEmpty { continue }
                val type = s.getAttribute("Type").ifEmpty { "Seal" }
                val sigPath = if (loc.startsWith("/")) normalize(loc) else normalize("$base/$loc")
                out.add(Entry(sigPath, type.equals("Seal", true), s.getAttribute("ID")))
            }
        }
        return out
    }

    suspend fun verify(now: Instant): List<SignatureInfo> = entries().map { verifyOne(it.path, it.seal, it.label, now) }

    /**
     * Where each signature's seal shows (its StampAnnot elements) with the seal picture: from the electronic seal
     * inside the signature value (Seal type) or the seal file the descriptor names (Seal/BaseLoc).
     */
    fun stamps(): List<OfdStamp> = entries().flatMap { e ->
        runCatching {
            val xml = files[e.path] ?: return@runCatching emptyList()
            val doc = XmlParsing.parse(xml)
            val base = dir(e.path)
            val annots = XmlParsing.descendants(doc, null, "StampAnnot")
            if (annots.isEmpty()) return@runCatching emptyList()
            val sealBytes = XmlParsing.descendants(doc, null, "Seal").firstOrNull()?.let { s ->
                XmlParsing.descendants(s, null, "BaseLoc").firstOrNull()?.textContent?.trim()?.let { file(it, base) }
            }
            val value = XmlParsing.descendants(doc, null, "SignedValue").firstOrNull()?.textContent?.trim()?.let { file(it, base) }
            val eseal = value?.let { v -> runCatching { sesSeal(v) }.getOrNull() } ?: sealBytes
            val picture = eseal?.let { runCatching { sealPicture(it) }.getOrNull() }
            annots.mapNotNull { a ->
                val box = OfdBox.parse(a.getAttribute("Boundary")) ?: return@mapNotNull null
                OfdStamp(e.label, a.getAttribute("PageRef"), box, OfdBox.parse(a.getAttribute("Clip")), picture?.first, picture?.second, e.path)
            }
        }.getOrDefault(emptyList())
    }

    /** The DER of the electronic seal (SESeal) inside an SES_Signature, or null for another value. */
    private fun sesSeal(der: ByteArray): ByteArray? {
        val ses = GmSignedData.read(der).children()
        val toSign = ses[0].takeIf { it.isUniversal(Der.SEQUENCE) }?.children() ?: return null
        return toSign.getOrNull(1)?.takeIf { it.isUniversal(Der.SEQUENCE) }?.encoded
    }

    /** Type and data of the picture of an electronic seal (SES_ESPictrueInfo in SES_SealInfo, v1 to v5). */
    private fun sealPicture(eseal: ByteArray): Pair<String, ByteArray>? {
        val seal = GmSignedData.read(eseal).children()
        val info = seal[0].children()
        val pic = info.firstOrNull { e ->
            e.isUniversal(Der.SEQUENCE) && e.children().let { it.size >= 2 && it[0].isString && it[1].isUniversal(Der.OCTET_STRING) }
        }?.children() ?: return null
        return pic[0].string().lowercase() to pic[1].content
    }

    private suspend fun verifyOne(sigPath: String, seal: Boolean, label: String, now: Instant): SignatureInfo {
        val format = if (seal) SignatureFormat.OFD_SEAL else SignatureFormat.OFD_SIGN
        val sigXml = files[sigPath] ?: return checks.failed(format, label, ct("core_ofd_no_descriptor", sigPath))
        val base = dir(sigPath)
        val problems = ArrayList<String>()
        val notes = ArrayList<String>()
        val doc = XmlParsing.parse(sigXml)
        val signedInfo = XmlParsing.descendants(doc, null, "SignedInfo").firstOrNull() ?: return checks.failed(format, label, ct("core_ofd_no_signed_info"))

        // Protected files.
        var integrity = Check.PASS
        val refs = XmlParsing.descendants(signedInfo, null, "References").firstOrNull()
        val method = refs?.getAttribute("CheckMethod").orEmpty()
        val digestAlg = when (method.uppercase()) {
            "", "SM3", "1.2.156.10197.1.401" -> "SM3"
            "SHA1", "SHA-1", "1.3.14.3.2.26" -> "SHA-1"
            "SHA256", "SHA-256", "2.16.840.1.101.3.4.2.1" -> "SHA-256"
            "MD5", "1.2.840.113549.2.5" -> "MD5"
            else -> null
        }
        val covered = HashSet<String>()
        if (digestAlg == null) { problems.add(ct("core_digest_unsupported", method)); integrity = Check.NOT_CHECKED }
        else for (r in XmlParsing.descendants(signedInfo, null, "Reference")) {
            val ref = r.getAttribute("FileRef")
            val p = if (ref.startsWith("/")) normalize(ref) else normalize("$base/$ref")
            covered.add(p)
            val data = files[p]
            val expected = runCatching { MIME.decode(XmlParsing.text(XmlParsing.descendants(r, null, "CheckValue").firstOrNull()).orEmpty()) }.getOrNull()
            when {
                data == null -> { problems.add(ct("core_ofd_protected_missing", p)); integrity = Check.FAIL }
                expected == null || !DocCrypto.digest(digestAlg, data).contentEquals(expected) -> { problems.add(ct("core_ofd_file_modified", p)); integrity = Check.FAIL }
            }
        }
        // Content outside the signature: anything not protected, other than signature data added later.
        val unprotected = files.keys.filter { it !in covered && it != sigPath && !it.contains("/Signs/") && !it.startsWith("Signs/") && !it.endsWith("Signatures.xml") }
        if (unprotected.isNotEmpty()) notes.add(ct("core_ofd_uncovered") + unprotected.take(5).joinToString(ct("core_sep_list")) + if (unprotected.size > 5) ct("core_ofd_uncovered_more", unprotected.size) else "")

        val valuePath = XmlParsing.descendants(doc, null, "SignedValue").firstOrNull()?.textContent?.trim()
        val value = valuePath?.let { file(it, base) } ?: return checks.failed(format, label, ct("core_ofd_no_signed_value"))
        val claimed0 = XmlParsing.descendants(signedInfo, null, "SignatureDateTime").firstOrNull()?.textContent?.trim()?.let { parseOfdTime(it) }

        var signer: Cert? = null
        var pool = emptyList<Cert>()
        var claimed = claimed0
        var timestamp: TimestampInfo? = null
        var algorithm: String? = "SM2 SM3"
        if (seal || runCatching { GmSignedData.read(value).children()[0].isUniversal(Der.SEQUENCE) }.getOrDefault(false)) {
            val r = sesSignature(value, sigXml, files.entries.firstOrNull { it.key.endsWith(".esl") && it.key in covered }?.value, problems, notes)
            if (r == null) return checks.failed(format, label, problems.firstOrNull() ?: ct("core_ofd_ses_unparsable"))
            signer = r.signer
            pool = listOfNotNull(r.signer, r.sealCert)
            if (r.integrity != Check.PASS) integrity = if (r.integrity == Check.FAIL) Check.FAIL else if (integrity == Check.PASS) r.integrity else integrity
            claimed = r.time ?: claimed
            algorithm = r.algorithm
            timestamp = r.timestampToken?.let { checks.timestamp(it, r.signatureValue) }
            r.sealName?.let { notes.add(0, ct("core_ofd_seal_name", it)) }
        } else {
            val gm = runCatching { GmSignedData.parse(value) }.getOrNull() ?: return checks.failed(format, label, ct("core_ofd_sig_unparsable"))
            val s = gm.signers.firstOrNull() ?: return checks.failed(format, label, ct("core_ofd_no_signer"))
            signer = gm.signerCertificate(s)
            pool = gm.certificates
            algorithm = AlgorithmNames.signature(s.signatureOid, s.digestOid)
            val content = gm.content ?: sigXml
            if (gm.content != null && !gm.content.contentEquals(sigXml)) { problems.add(ct("core_ofd_content_mismatch")); integrity = Check.FAIL }
            if (signer == null) { problems.add(ct("core_sig_no_signer_cert")); integrity = if (integrity == Check.FAIL) Check.FAIL else Check.NOT_CHECKED }
            else if (gm.verify(s, signer, content) != Check.PASS) { problems.add(ct("core_sig_value_mismatch")); integrity = Check.FAIL }
            if (gm.isGmOids) notes.add(ct("core_ofd_gbt35275")) else notes.add(ct("core_ofd_pkcs7_sign"))
            timestamp = s.timestampToken?.let { checks.timestamp(it, s.signature) }
        }
        return checks.evaluate(
            format = format, label = label, algorithm = algorithm, signer = signer, pool = pool, integrity = integrity,
            claimed = claimed, timestamp = timestamp, ocsps = emptyList(), crls = emptyList(), now = now,
            problems = problems, notes = notes, coversWhole = unprotected.isEmpty(),
        )
    }

    private class SesResult(
        val signer: Cert?,
        val sealCert: Cert?,
        val integrity: Check,
        val time: Long?,
        val algorithm: String,
        val signatureValue: ByteArray,
        val timestampToken: ByteArray?,
        val sealName: String?,
    )

    /** GB/T 38540 (v4) or GM/T 0031 (v1) SES_Signature over the Signature.xml bytes. */
    private fun sesSignature(der: ByteArray, signed: ByteArray, sealFile: ByteArray?, problems: MutableList<String>, notes: MutableList<String>): SesResult? {
        val ses = runCatching { GmSignedData.read(der).children() }.getOrNull() ?: run { problems.add(ct("core_ofd_ses_unparsable_named")); return null }
        val toSignEl = ses[0]
        val toSign = toSignEl.children()
        val v4 = ses.size >= 4 && ses[1].isUniversal(Der.OCTET_STRING)
        val certDer: ByteArray
        val sigOid: String
        val signature: ByteArray
        var token: ByteArray? = null
        val timeEl = toSign[2]
        val time: Long?
        if (v4) {
            certDer = ses[1].content
            sigOid = ses[2].oid()
            signature = bits(ses[3])
            if (ses.size > 4) ses[4].takeIf { it.tagClass == Der.CONTEXT }?.let { t -> token = runCatching { tagged(t) }.getOrNull() }
            time = generalizedTime(timeEl)
        } else {
            certDer = toSign[5].content
            sigOid = toSign[6].oid()
            signature = bits(ses[1])
            time = runCatching { parseOfdTime(bits(timeEl).decodeToString()) }.getOrNull() ?: generalizedTime(timeEl)
        }
        val signer = Cert.orNull(certDer)
        var integrity = Check.PASS
        version(ses, v4)?.let { notes.add(it) }
        val dataHash = runCatching { bits(toSign[3]) }.getOrNull()
        if (dataHash == null || !DocCrypto.digest("SM3", signed).contentEquals(dataHash) && !DocCrypto.digest("SHA-256", signed).contentEquals(dataHash)) {
            problems.add(ct("core_ofd_ses_data_mismatch")); integrity = Check.FAIL
        }
        if (signer == null) { problems.add(ct("core_ofd_ses_no_cert")); integrity = Check.NOT_CHECKED }
        else if (!GmSignedData.verifySignature(signer, sigOid, null, toSignEl.encoded, signature)) { problems.add(ct("core_ofd_ses_value_mismatch")); integrity = Check.FAIL }

        // The seal (SESeal): made and signed by the seal maker; its picture, validity and authorised signers.
        val esealEl = toSign[1]
        val eseal = esealEl.children()
        if (sealFile != null && !sealFile.contentEquals(esealEl.encoded)) notes.add(ct("core_ofd_seal_differs"))
        val sealInfoEl = eseal[0]
        val sealInfo = sealInfoEl.children()
        val sealCertDer: ByteArray?
        val sealSigOid: String?
        val sealSig: ByteArray?
        if (eseal.size >= 4) {
            sealCertDer = eseal[1].takeIf { it.isUniversal(Der.OCTET_STRING) }?.content
            sealSigOid = runCatching { eseal[2].oid() }.getOrNull()
            sealSig = runCatching { bits(eseal[3]) }.getOrNull()
        } else {
            val signInfo = eseal[1].children()
            sealCertDer = signInfo.getOrNull(0)?.takeIf { it.isUniversal(Der.OCTET_STRING) }?.content
            sealSigOid = runCatching { signInfo[1].oid() }.getOrNull()
            sealSig = runCatching { bits(signInfo[2]) }.getOrNull()
        }
        val sealCert = sealCertDer?.let { Cert.orNull(it) }
        if (sealCert == null || sealSigOid == null || sealSig == null || !GmSignedData.verifySignature(sealCert, sealSigOid, null, sealInfoEl.encoded, sealSig)) {
            problems.add(ct("core_ofd_seal_maker_invalid")); integrity = Check.FAIL
        } else notes.add(ct("core_ofd_seal_maker", checksCn(sealCert)))
        val property = sealInfo.getOrNull(2)?.takeIf { it.isUniversal(Der.SEQUENCE) }?.children()
        val name = property?.getOrNull(1)?.takeIf { it.isString }?.string()
        if (property != null) {
            val times = property.mapNotNull { generalizedTime(it) }
            if (times.size >= 3 && time != null && (time < times[times.size - 2] || time > times[times.size - 1])) {
                problems.add(ct("core_ofd_time_outside_seal")); integrity = Check.FAIL
            }
            // Authorised signer certificates (type 1: certificates; type 2: digests).
            if (signer != null) {
                val list = property.firstOrNull { it.isUniversal(Der.SEQUENCE) || it.tagClass == Der.CONTEXT }?.let { certList(it) }
                if (list != null && list.isNotEmpty()) {
                    val ok = list.any { it.contentEquals(signer.der) || it.contentEquals(DocCrypto.digest("SM3", signer.der)) || it.contentEquals(DocCrypto.digest("SHA-256", signer.der)) }
                    if (!ok) { problems.add(ct("core_ofd_signer_not_authorized")); integrity = Check.FAIL }
                }
            }
        }
        return SesResult(signer, sealCert, integrity, time, AlgorithmNames.signature(sigOid, "1.2.156.10197.1.401"), signature, token, name)
    }

    /**
     * The version the seal header states (SES_Header: ID "ES", version, vendor ID): 1 is GM/T 0031-2014, 4 is
     * GB/T 38540-2020, 5 is GM/T 0031-2025 (same structure as 4). Read from the seal inside the signature.
     */
    private fun version(ses: List<Der>, v4: Boolean): String? = runCatching {
        val header = ses[0].children()[1].children()[0].children()[0].children()
        val n = header[1].long().toInt()
        val standard = when (n) { 1, 2, 3 -> "GM/T 0031-2014"; 4 -> "GB/T 38540-2020"; 5 -> "GM/T 0031-2025"; else -> null }
        ct("core_ofd_ses_version", n, standard ?: if (v4) "GB/T 38540" else "GM/T 0031")
    }.getOrNull()

    /** The octets of a BIT STRING (no unused bits), or of an OCTET STRING written in its place. */
    private fun bits(e: Der): ByteArray = when {
        e.isUniversal(Der.BIT_STRING) -> { require(e.unusedBits() == 0) { "BIT STRING not octet aligned" }; e.bitStringBytes() }
        e.isUniversal(Der.OCTET_STRING) -> e.content
        else -> throw IllegalArgumentException("Expected a BIT STRING")
    }

    /** The bytes a tagged time stamp field carries: an explicit BIT or OCTET STRING, or the content of an implicit one. */
    private fun tagged(t: Der): ByteArray {
        if (!t.constructed) return t.content
        val inner = t.children().single()
        return if (inner.isUniversal(Der.BIT_STRING) || inner.isUniversal(Der.OCTET_STRING)) bits(inner) else inner.encoded
    }

    private fun generalizedTime(e: Der): Long? = if (e.isUniversal(Der.GENERALIZED_TIME)) runCatching { e.time().epochSeconds }.getOrNull() else null

    private fun certList(e: Der): List<ByteArray> = runCatching {
        val seq = if (e.tagClass == Der.CONTEXT) e.children().singleOrNull()?.takeIf { it.isUniversal(Der.SEQUENCE) } ?: e else e
        seq.children().flatMap { item ->
            when {
                item.isUniversal(Der.OCTET_STRING) -> listOf(item.content)
                item.isUniversal(Der.SEQUENCE) -> item.children().filter { it.isUniversal(Der.OCTET_STRING) }.map { it.content }
                else -> emptyList()
            }
        }
    }.getOrDefault(emptyList())

    private fun checksCn(c: Cert) = Names.cn(c.subject) ?: Names.text(c.subject)

    companion object {
        private val MIME = Base64.Mime.withPadding(Base64.PaddingOption.PRESENT_OPTIONAL)

        /** OFD times: "yyyy-MM-dd HH:mm:ss" (local China time), ISO 8601, or GeneralizedTime digits. */
        fun parseOfdTime(s: String): Long? {
            val t = s.trim()
            runCatching { return Instant.parse(t).epochSeconds }
            val m = Regex("(\\d{4})-?(\\d{2})-?(\\d{2})[ T]?(\\d{2}):?(\\d{2}):?(\\d{2})").find(t) ?: return null
            val (y, mo, d, h, mi, se) = m.destructured
            return runCatching {
                LocalDateTime(y.toInt(), mo.toInt(), d.toInt(), h.toInt(), mi.toInt(), se.toInt())
                    .toInstant(UtcOffset(hours = if (t.endsWith("Z")) 0 else 8)).epochSeconds
            }.getOrNull()
        }
    }
}
