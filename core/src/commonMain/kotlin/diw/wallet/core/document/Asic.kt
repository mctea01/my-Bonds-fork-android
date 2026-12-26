package diw.wallet.core.document

import diw.wallet.core.i18n.ct
import kotlin.io.encoding.Base64
import kotlin.time.Instant

/** ASiC-E and ASiC-S containers (ETSI EN 319 162-1) with CAdES or XAdES signatures: checking, and the manifest the wallet signs. */
internal object Asic {
    const val MIME_E = "application/vnd.etsi.asic-e+zip"
    const val MIME_S = "application/vnd.etsi.asic-s+zip"
    private const val ASIC_NS = "http://uri.etsi.org/02918/v1.2.1#"

    fun isAsic(files: Map<String, ByteArray>): Boolean {
        val mime = files["mimetype"]?.decodeToString()?.trim()
        return mime == MIME_E || mime == MIME_S || files.keys.any { it.startsWith("META-INF/") && (it.contains("signature", true) || it.contains("ASiCManifest")) }
    }

    private fun decodeUri(uri: String): String = XmlDsig.urlDecode(uri) ?: uri

    suspend fun verify(files: Map<String, ByteArray>, core: CmsCore, now: Instant): List<SignatureInfo> {
        val out = ArrayList<SignatureInfo>()
        val dataFiles = files.keys.filter { !it.startsWith("META-INF/") && it != "mimetype" }
        val manifests = files.filterKeys { it.startsWith("META-INF/") && it.contains("ASiCManifest", true) }
        val usedSignatures = HashSet<String>()
        for ((_, manifest) in manifests) {
            val doc = runCatching { XmlParsing.parse(manifest) }.getOrNull() ?: continue
            val sigRef = XmlParsing.descendants(doc, null, "SigReference").firstOrNull()?.getAttribute("URI") ?: continue
            val sig = files[sigRef] ?: continue
            usedSignatures.add(sigRef)
            val problems = ArrayList<String>()
            var digestsOk = Check.PASS
            val covered = HashSet<String>()
            for (ref in XmlParsing.descendants(doc, null, "DataObjectReference")) {
                val uri = decodeUri(ref.getAttribute("URI"))
                covered.add(uri)
                val alg = XmlDsig.digestName(XmlParsing.child(ref, XmlDsig.DS, "DigestMethod")?.getAttribute("Algorithm"))
                val expected = runCatching { XmlParsing.base64(XmlParsing.text(XmlParsing.child(ref, XmlDsig.DS, "DigestValue")).orEmpty()) }.getOrNull()
                val data = files[uri]
                when {
                    data == null -> { problems.add(ct("core_asic_missing", uri)); digestsOk = Check.FAIL }
                    alg == null || expected == null -> { problems.add(ct("core_asic_digest", uri)); if (digestsOk == Check.PASS) digestsOk = Check.NOT_CHECKED }
                    !DocCrypto.digest(alg, data).contentEquals(expected) -> { problems.add(ct("core_asic_modified", uri)); digestsOk = Check.FAIL }
                }
            }
            val results = core.verify(sig, manifest, SignatureFormat.ASIC_CADES, sigRef.substringAfterLast('/'), now)
            val missing = dataFiles.filter { it !in covered }
            for (r in results) out.add(merge(r, digestsOk, problems, missing))
        }
        // XAdES signatures in the container: detached references resolve to container files.
        for ((path, xml) in files.filterKeys { it.startsWith("META-INF/") && it.contains("signatures", true) && it.endsWith(".xml") }) {
            usedSignatures.add(path)
            val results = runCatching { XmlDsig.verify(xml, path.substringAfterLast('/'), core, now) { uri -> files[uri] } }
                .getOrElse { listOf(core.failed(SignatureFormat.XADES, path, ct("core_asic_xades_bad") + (it.message ?: ""))) }
            val covered = runCatching {
                XmlParsing.descendants(XmlParsing.parse(xml), XmlDsig.DS, "Reference").map { decodeUri(it.getAttribute("URI")) }.toSet()
            }.getOrDefault(emptySet())
            val missing = dataFiles.filter { it !in covered }
            results.forEach { out.add(merge(it, it.integrity, emptyList(), missing)) }
        }
        // ASiC-S (or a container without a manifest): one CAdES signature over the single data file.
        for ((path, sig) in files.filterKeys { it.startsWith("META-INF/") && it.endsWith(".p7s") && it !in usedSignatures }) {
            val data = dataFiles.singleOrNull()?.let { files[it] }
            val results = core.verify(sig, data, SignatureFormat.ASIC_CADES, path.substringAfterLast('/'), now)
            out.addAll(results.map { it.copy(coversWholeDocument = data != null) })
        }
        return out
    }

    private fun merge(r: SignatureInfo, digests: Check, problems: List<String>, missing: List<String>): SignatureInfo {
        val integrity = when {
            r.integrity == Check.FAIL || digests == Check.FAIL -> Check.FAIL
            r.integrity == Check.PASS -> digests
            else -> r.integrity
        }
        val notes = if (missing.isEmpty()) r.notes else r.notes + (ct("core_asic_uncovered") + missing.take(5).joinToString(ct("core_sep_list")))
        return r.copy(integrity = integrity, problems = r.problems + problems, notes = notes, coversWholeDocument = missing.isEmpty())
    }

    /** ASiCManifest for [files] (SHA-256), naming [signaturePath] as the signature that covers it (EN 319 162-1 4.4.3.2). */
    fun manifest(files: List<Pair<String, ByteArray>>, signaturePath: String): ByteArray = buildString {
        append("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>")
        append("<asic:ASiCManifest xmlns:asic=\"$ASIC_NS\" xmlns:ds=\"${XmlDsig.DS}\">")
        append("<asic:SigReference MimeType=\"application/pkcs7-signature\" URI=\"$signaturePath\"/>")
        for ((name, data) in files) {
            append("<asic:DataObjectReference MimeType=\"${mimeOf(name)}\" URI=\"${xmlAttr(uriPath(name))}\">")
            append("<ds:DigestMethod Algorithm=\"${XmlDsig.SHA256}\"/><ds:DigestValue>" + Base64.Default.encode(DocCrypto.digest("SHA-256", data)) + "</ds:DigestValue>")
            append("</asic:DataObjectReference>")
        }
        append("</asic:ASiCManifest>")
    }.encodeToByteArray()

    /**
     * A container path as a URI reference: UTF-8 octets percent-encoded except letters, digits, "-", "_", ".", "*"
     * and "/" (what java.net.URLEncoder leaves, with spaces as %20 and slashes kept), so older files stay identical.
     */
    fun uriPath(name: String): String {
        val sb = StringBuilder()
        for (b in name.encodeToByteArray()) {
            val c = b.toInt() and 0xFF
            val ch = c.toChar()
            if (c < 0x80 && (ch.isLetterOrDigit() || ch == '-' || ch == '_' || ch == '.' || ch == '*' || ch == '/')) sb.append(ch)
            else sb.append('%').append(HEX[c shr 4]).append(HEX[c and 0xF])
        }
        return sb.toString()
    }

    private const val HEX = "0123456789ABCDEF"

    private fun xmlAttr(s: String) = s.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;")

    fun mimeOf(name: String): String = when (name.substringAfterLast('.', "").lowercase()) {
        "pdf" -> "application/pdf"
        "xml", "di" -> "application/xml"
        "json" -> "application/json"
        "txt" -> "text/plain"
        "png" -> "image/png"
        "jpg", "jpeg" -> "image/jpeg"
        "ofd" -> "application/ofd"
        else -> "application/octet-stream"
    }
}
