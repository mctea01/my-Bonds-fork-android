package diw.wallet.core.document

import diw.wallet.core.document.xml.DomElement
import diw.wallet.core.document.xml.DomText
import diw.wallet.core.document.xml.XmlParser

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

/** A parsed XML document and the system identifier of its DOCTYPE, if any (such as "104_2_utf8.dtd"). */
data class XmlTreeDocument(val root: XmlElement, val systemId: String?)

/**
 * XML as plain data, through the common [XmlParser] (no external DTDs or entities; a leading byte order mark is
 * accepted): attributes in the order written, namespace declarations left out, keyed by local name.
 */
object XmlTree {
    /** The document, or null when [bytes] is not well formed XML. */
    fun parse(bytes: ByteArray): XmlTreeDocument? {
        val doc = XmlParser.parseOrNull(bytes) ?: return null
        val root = doc.documentElement ?: return null
        return XmlTreeDocument(convert(root), doc.doctypeSystemId)
    }

    private fun convert(e: DomElement): XmlElement {
        val attrs = LinkedHashMap<String, String>()
        for (a in e.attributes) if (!a.isNamespaceDeclaration) attrs[a.localName] = a.value
        val children = ArrayList<XmlElement>()
        val text = StringBuilder()
        for (c in e.children) when (c) {
            is DomElement -> children.add(convert(c))
            is DomText -> text.append(c.value)
            else -> {}
        }
        return XmlElement(e.localName, attrs, children, text.toString().trim(), text.toString())
    }
}
