package diw.wallet.core.document

/**
 * An XML element as plain data: its local name, attributes, child elements and its own (direct) text, trimmed;
 * [rawText] is that text as written (OFD text codes place every character, spaces included).
 */
data class XmlElement(
    val name: String,
    val attributes: Map<String, String>,
    val children: List<XmlElement>,
    val text: String,
    val rawText: String = text,
) {
    fun child(name: String): XmlElement? = children.firstOrNull { it.name == name }

    fun all(name: String): List<XmlElement> = children.filter { it.name == name }

    /** The text of this element and all its descendants, in document order, trimmed. */
    fun deepText(): String = buildString {
        fun walk(e: XmlElement) {
            if (e.text.isNotEmpty()) { if (isNotEmpty()) append(' '); append(e.text) }
            e.children.forEach(::walk)
        }
        walk(this@XmlElement)
    }.trim()

    /** All descendants named [name], depth first. */
    fun descendants(name: String): List<XmlElement> = buildList {
        fun walk(e: XmlElement) { e.children.forEach { c -> if (c.name == name) add(c); walk(c) } }
        walk(this@XmlElement)
    }
}

/** A file the DOCTYPE declares as an unparsed entity: `<!ENTITY name SYSTEM "file" NDATA notation>`. It is never opened. */
data class XmlUnparsedEntity(val name: String, val file: String, val notation: String)

/**
 * A parsed XML document, the system identifier of its DOCTYPE, if any (such as "104_2_utf8.dtd"), and the files the
 * DOCTYPE declares as unparsed entities (other entities are not listed).
 */
data class XmlTreeDocument(val root: XmlElement, val systemId: String?, val unparsed: List<XmlUnparsedEntity> = emptyList())

/** XML parsing that never loads external DTDs or entities; a leading byte order mark is accepted. */
expect object XmlTree {
    /** The document, or null when [bytes] is not well formed XML. */
    fun parse(bytes: ByteArray): XmlTreeDocument?

    /** The text of [bytes] in the encoding the document declares (older official documents are Big5). */
    fun text(bytes: ByteArray): String
}
