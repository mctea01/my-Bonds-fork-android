package diw.wallet.core.document

import kotlin.io.encoding.Base64

/** The ASiCManifest of an ASiC-E container with a CAdES signature (ETSI EN 319 162-1 4.4.3.2). */
internal object AsicManifest {
    const val MIME_E = "application/vnd.etsi.asic-e+zip"
    const val MIME_S = "application/vnd.etsi.asic-s+zip"
    private const val ASIC_NS = "http://uri.etsi.org/02918/v1.2.1#"

    /** ASiCManifest for [files] (SHA-256), naming [signaturePath] as the signature that covers it. */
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
