package diw.wallet.core.document

import kotlinx.cinterop.BetaInteropApi
import org.multipaz.util.toNSData
import platform.Foundation.NSXMLParser
import platform.Foundation.NSXMLParserDelegateProtocol
import platform.Foundation.NSData
import platform.Foundation.NSString
import platform.Foundation.NSUTF8StringEncoding
import platform.Foundation.create
import platform.darwin.NSObject

/**
 * iOS: Foundation's event parser (libxml2) with external entities off. Attribute order and the DOCTYPE system
 * identifier, which the parser does not report, come from [XmlAttributeOrder].
 */
actual object XmlTree {
    actual fun parse(bytes: ByteArray): XmlTreeDocument? {
        val data = stripBom(bytes)
        val builder = Builder()
        val parser = NSXMLParser(data = data.toNSData())
        parser.shouldProcessNamespaces = true
        parser.shouldReportNamespacePrefixes = false
        parser.shouldResolveExternalEntities = false
        parser.delegate = builder
        if (!parser.parse() || builder.failed) return null
        val root = builder.root ?: return null
        val order = runCatching { XmlAttributeOrder.of(data) }.getOrNull()
        val tree = if (order != null) reorder(root, Cursor(order)).takeIf { it.second.ok && it.second.next == order.size }?.first ?: root else root
        return XmlTreeDocument(tree, XmlAttributeOrder.doctypeSystemId(data))
    }

    private fun stripBom(b: ByteArray): ByteArray =
        if (b.size >= 3 && b[0] == 0xEF.toByte() && b[1] == 0xBB.toByte() && b[2] == 0xBF.toByte()) b.copyOfRange(3, b.size) else b

    private class Cursor(val tags: List<List<String>>) {
        var next = 0
        var ok = true
    }

    private fun reorder(e: XmlElement, cursor: Cursor): Pair<XmlElement, Cursor> {
        val written = cursor.tags.getOrNull(cursor.next).also { cursor.next++ }
        val ordered = if (written != null && written.size == e.attributes.size && written.toSet() == e.attributes.keys) {
            LinkedHashMap<String, String>().also { m -> written.forEach { m[it] = e.attributes.getValue(it) } }
        } else {
            cursor.ok = false
            e.attributes
        }
        val children = e.children.map { reorder(it, cursor).first }
        return e.copy(attributes = ordered, children = children) to cursor
    }

    private class Node(val name: String, val attributes: Map<String, String>) {
        val children = ArrayList<XmlElement>()
        val text = StringBuilder()
    }

    @OptIn(BetaInteropApi::class)
    private class Builder : NSObject(), NSXMLParserDelegateProtocol {
        private val stack = ArrayList<Node>()
        var root: XmlElement? = null
        var failed = false

        override fun parser(parser: NSXMLParser, didStartElement: String, namespaceURI: String?, qualifiedName: String?, attributes: Map<Any?, *>) {
            val attrs = LinkedHashMap<String, String>()
            for ((k, v) in attributes) {
                val name = k?.toString() ?: continue
                if (name == "xmlns" || name.startsWith("xmlns:")) continue
                attrs[name.substringAfter(':')] = v?.toString() ?: ""
            }
            stack.add(Node(didStartElement.substringAfter(':'), attrs))
        }

        override fun parser(parser: NSXMLParser, didEndElement: String, namespaceURI: String?, qualifiedName: String?) {
            val node = stack.removeLastOrNull() ?: run { failed = true; return }
            val raw = node.text.toString()
            val element = XmlElement(node.name, node.attributes, node.children, raw.trim(), raw)
            if (stack.isEmpty()) root = element else stack.last().children.add(element)
        }

        override fun parser(parser: NSXMLParser, foundCharacters: String) {
            stack.lastOrNull()?.text?.append(foundCharacters)
        }

        override fun parser(parser: NSXMLParser, foundCDATA: NSData) {
            val text = NSString.create(data = foundCDATA, encoding = NSUTF8StringEncoding)?.toString() ?: return
            stack.lastOrNull()?.text?.append(text)
        }

        override fun parser(parser: NSXMLParser, parseErrorOccurred: platform.Foundation.NSError) {
            failed = true
        }
    }
}
