package diw.wallet.core.document.xml

/**
 * A small namespace-aware XML tree for every platform, built by [XmlParser]: what XML canonicalization and XML
 * Signature need (the XPath data model's nodes) and no more. Entity references are already expanded, attribute
 * values normalized and attributes defaulted from the internal DTD subset, as a DOM parser that expands entities
 * gives them.
 */
sealed class DomNode {
    /** The element or document this node is a child of; null for the document and for attributes. */
    var parent: DomParent? = null
        internal set

    /** The text of this node and its descendants (comments and processing instructions excluded), as DOM textContent. */
    abstract val textContent: String
}

/** A node that has children: the document or an element. */
sealed class DomParent : DomNode() {
    internal val childList = ArrayList<DomNode>()

    val children: List<DomNode> get() = childList

    /** The element children, in document order. */
    val elements: List<DomElement> get() = childList.filterIsInstance<DomElement>()

    internal fun append(n: DomNode) {
        n.parent = this
        childList.add(n)
    }

    override val textContent: String
        get() = buildString { appendText(this@DomParent, this) }

    private fun appendText(n: DomNode, out: StringBuilder) {
        when (n) {
            is DomText -> out.append(n.value)
            is DomParent -> n.childList.forEach { appendText(it, out) }
            else -> {}
        }
    }
}

class DomDocument : DomParent() {
    /** The root element. */
    val documentElement: DomElement? get() = childList.firstOrNull { it is DomElement } as DomElement?

    /** The name and the system identifier of the document type declaration, if any (such as "104_2_utf8.dtd"). */
    var doctypeName: String? = null
        internal set
    var doctypeSystemId: String? = null
        internal set

    /** The files the internal subset declares as unparsed entities (NDATA), in the order declared; never opened. */
    var unparsedEntities: List<DomUnparsedEntity> = emptyList()
        internal set

    override val textContent: String get() = documentElement?.textContent.orEmpty()
}

/** An unparsed entity: `<!ENTITY name SYSTEM "file" NDATA notation>`. */
class DomUnparsedEntity(val name: String, val systemId: String, val notation: String)

/** An attribute; namespace declarations are attributes too, in the namespace [XmlNames.XMLNS]. */
class DomAttr(
    val prefix: String?,
    val localName: String,
    val namespaceURI: String?,
    val value: String,
    /** False for an attribute added from a default in the DTD. */
    val specified: Boolean = true,
) {
    val name: String get() = if (prefix == null) localName else "$prefix:$localName"

    /** True for xmlns and xmlns:p. */
    val isNamespaceDeclaration: Boolean get() = namespaceURI == XmlNames.XMLNS
}

class DomElement(val prefix: String?, val localName: String, val namespaceURI: String?) : DomParent() {
    internal val attributeList = ArrayList<DomAttr>()

    /** Attributes in the order written, then those defaulted from the DTD; namespace declarations included. */
    val attributes: List<DomAttr> get() = attributeList

    /** The qualified name as written. */
    val name: String get() = if (prefix == null) localName else "$prefix:$localName"

    /** The attribute with qualified name [name] as written, as DOM getAttributeNode. */
    fun attributeNode(name: String): DomAttr? = attributeList.firstOrNull { it.name == name }

    /** The value of the attribute with qualified name [name], or "" when there is none (DOM getAttribute). */
    fun getAttribute(name: String): String = attributeNode(name)?.value.orEmpty()

    fun hasAttribute(name: String): Boolean = attributeNode(name) != null

    /** The value of the attribute [localName] in namespace [namespaceUri] (null: no namespace), or null. */
    fun attributeNs(namespaceUri: String?, localName: String): String? =
        attributeList.firstOrNull { it.localName == localName && it.namespaceURI == namespaceUri && !it.isNamespaceDeclaration }?.value
}

class DomText(value: String, val cdata: Boolean = false) : DomNode() {
    // The parser appends adjacent text (entity expansions) here, so many references do not copy the text each time.
    private var builder: StringBuilder? = null
    private var text: String = value

    val value: String
        get() = builder?.let { b -> b.toString().also { text = it; builder = null } } ?: text

    override val textContent: String get() = value

    internal fun appendText(more: CharSequence) {
        (builder ?: StringBuilder(text).also { builder = it }).append(more)
    }
}

class DomComment(val value: String) : DomNode() {
    override val textContent: String get() = value
}

class DomProcessingInstruction(val target: String, val data: String) : DomNode() {
    override val textContent: String get() = data
}

object XmlNames {
    const val XMLNS = "http://www.w3.org/2000/xmlns/"
    const val XML = "http://www.w3.org/XML/1998/namespace"
}

/** Thrown for input that is not well-formed namespace-aware XML. */
class XmlParseException(message: String) : IllegalArgumentException(message)
