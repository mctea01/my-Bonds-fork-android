package diw.wallet.core.document

import org.w3c.dom.Attr
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Entity
import org.w3c.dom.Node

actual object XmlTree {
    actual fun parse(bytes: ByteArray): XmlTreeDocument? {
        val doc = runCatching { XmlParsing.parse(bytes) }.getOrNull() ?: return null
        val root = doc.documentElement ?: return null
        val order = runCatching { attributeOrder(bytes) }.getOrNull()
        if (order != null) {
            val cursor = Cursor(order)
            val tree = convert(root, cursor)
            if (cursor.ok && cursor.next == order.size) return XmlTreeDocument(tree, doc.doctype?.systemId, unparsed(doc))
        }
        return XmlTreeDocument(convert(root, null), doc.doctype?.systemId, unparsed(doc))
    }

    actual fun text(bytes: ByteArray): String = XmlLimits.text(bytes)

    /** Only entities with a notation (NDATA); one without would be text, and its file is not read. */
    private fun unparsed(doc: Document): List<XmlUnparsedEntity> {
        val all = doc.doctype?.entities ?: return emptyList()
        return (0 until all.length).mapNotNull { i ->
            val e = all.item(i) as? Entity ?: return@mapNotNull null
            val notation = e.notationName ?: return@mapNotNull null
            val file = e.systemId?.trim()?.ifEmpty { null } ?: return@mapNotNull null
            XmlUnparsedEntity(e.nodeName, file, notation)
        }
    }

    /** The attribute names of each start tag as written, in document order (the DOM gives them sorted by name). */
    private class Cursor(val tags: List<List<String>>) {
        var next = 0
        var ok = true
    }

    private fun convert(e: Element, cursor: Cursor?): XmlElement {
        val attrs = LinkedHashMap<String, String>()
        val list = e.attributes
        for (i in 0 until list.length) {
            val a = list.item(i) as Attr
            val name = a.localName ?: a.name
            if (a.name.startsWith("xmlns")) continue
            attrs[name] = a.value
        }
        val written = cursor?.let { c -> c.tags.getOrNull(c.next).also { c.next++ } }
        val ordered = if (cursor != null && written != null && written.size == attrs.size && written.toSet() == attrs.keys) {
            LinkedHashMap<String, String>().also { m -> written.forEach { m[it] = attrs.getValue(it) } }
        } else {
            if (cursor != null && (written == null || written.toSet() != attrs.keys)) cursor.ok = false
            attrs
        }
        val children = ArrayList<XmlElement>()
        val text = StringBuilder()
        var c = e.firstChild
        while (c != null) {
            when (c.nodeType) {
                Node.ELEMENT_NODE -> children.add(convert(c as Element, cursor))
                Node.TEXT_NODE, Node.CDATA_SECTION_NODE -> text.append(c.nodeValue)
                Node.ENTITY_REFERENCE_NODE -> text.append(c.textContent ?: "")
            }
            c = c.nextSibling
        }
        return XmlElement(e.localName ?: e.nodeName, ordered, children, text.toString().trim(), text.toString())
    }

    /** The attribute names of every start tag as written, in document order ([XmlAttributeOrder]). */
    internal fun attributeOrder(bytes: ByteArray): List<List<String>> = XmlAttributeOrder.of(bytes)
}
