package diw.wallet.core.document

import diw.wallet.core.document.xml.DomDocument
import diw.wallet.core.document.xml.DomElement
import diw.wallet.core.document.xml.DomNode
import diw.wallet.core.document.xml.DomParent
import diw.wallet.core.document.xml.DomText
import diw.wallet.core.document.xml.XmlNames
import diw.wallet.core.document.xml.XmlParser
import kotlin.io.encoding.Base64

/** Namespace-aware XML parsing ([XmlParser]: no external DTDs or entities) and lookups on the tree. */
object XmlParsing {
    /** The document; throws [diw.wallet.core.document.xml.XmlParseException] when it is not well-formed. */
    fun parse(bytes: ByteArray): DomDocument = XmlParser.parse(bytes)

    fun children(e: DomNode): List<DomElement> = (e as? DomParent)?.elements.orEmpty()

    fun child(e: DomNode, ns: String?, local: String): DomElement? = children(e).firstOrNull { it.localName == local && (ns == null || it.namespaceURI == ns) }

    fun childrenNamed(e: DomNode, ns: String?, local: String): List<DomElement> = children(e).filter { it.localName == local && (ns == null || it.namespaceURI == ns) }

    /** Descendant elements named [local] (in [ns] unless null), in document order. */
    fun descendants(e: DomNode, ns: String?, local: String): List<DomElement> {
        val out = ArrayList<DomElement>()
        fun walk(n: DomNode) {
            if (n !is DomParent) return
            for (c in n.children) if (c is DomElement) {
                if (c.localName == local && (ns == null || c.namespaceURI == ns)) out.add(c)
                walk(c)
            }
        }
        walk(e)
        return out
    }

    fun text(e: DomElement?): String? = e?.textContent?.trim()

    /**
     * The text nodes of [doc] that are only layout: the text of an element that is nothing but whitespace with a line
     * break in it, as written between tags by a program that indents a file it saves. An element with any other text
     * of its own or a CDATA section is content and keeps every character, as does whitespace on one line and anything
     * under xml:space="preserve".
     */
    fun layoutText(doc: DomDocument): List<DomNode> {
        val out = ArrayList<DomNode>()
        fun walk(e: DomElement, preserved: Boolean) {
            val preserve = when (e.attributeNs(XmlNames.XML, "space")) {
                "preserve" -> true
                "default" -> false
                else -> preserved
            }
            val own = ArrayList<DomText>()
            var content = false
            for (c in e.children) when (c) {
                is DomText -> if (c.cdata) content = true else own.add(c)
                is DomElement -> walk(c, preserve)
                else -> {}
            }
            if (!preserve && !content && own.all { t -> t.value.all { it in " \t\r\n" } } && own.any { '\n' in it.value }) out.addAll(own)
        }
        doc.documentElement?.let { walk(it, false) }
        return out
    }

    /** The element whose ID-like attribute (Id, ID, id, xml:id, wsu:Id) equals [id]. */
    fun byId(doc: DomNode, id: String): DomElement? {
        fun walk(n: DomNode): DomElement? {
            if (n is DomElement && n.attributes.any { !it.isNamespaceDeclaration && it.localName in ID_NAMES && it.value == id }) return n
            if (n is DomParent) for (c in n.children) walk(c)?.let { return it }
            return null
        }
        return walk(doc)
    }

    private val ID_NAMES = setOf("Id", "ID", "id")

    /** Base64 as XML Signature writes it: white space and line breaks anywhere, padding optional. */
    fun base64(text: String?): ByteArray? {
        if (text == null) return null
        val clean = text.filter { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '=' }
        return runCatching { Base64.withPadding(Base64.PaddingOption.PRESENT_OPTIONAL).decode(clean) }.getOrNull()
    }
}

/**
 * XML canonicalization: Canonical XML 1.0 and 1.1 (with and without comments) and Exclusive XML Canonicalization
 * 1.0. The input is a whole document or an element (document subset of that element's subtree); [exclude] removes
 * nodes (the enveloped signature, every signature for an XPath Filter 2.0 subtract, or layout text).
 */
object XmlC14n {
    const val C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
    const val C14N_COMMENTS = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
    const val C14N11 = "http://www.w3.org/2006/12/xml-c14n11"
    const val C14N11_COMMENTS = "http://www.w3.org/2006/12/xml-c14n11#WithComments"
    const val EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"
    const val EXC_COMMENTS = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"

    val supported = setOf(C14N, C14N_COMMENTS, C14N11, C14N11_COMMENTS, EXC, EXC_COMMENTS)

    fun canonicalize(node: DomNode, algorithm: String, exclude: Collection<DomNode> = emptyList(), inclusivePrefixes: Set<String> = emptySet()): ByteArray {
        if (algorithm !in supported) throw IllegalArgumentException("Unsupported canonicalization $algorithm")
        val w = Writer(
            comments = algorithm.endsWith("#WithComments") || algorithm == EXC_COMMENTS,
            exclusive = algorithm == EXC || algorithm == EXC_COMMENTS,
            c11 = algorithm == C14N11 || algorithm == C14N11_COMMENTS,
            exclude = exclude,
            inclusivePrefixes = inclusivePrefixes,
        )
        when (node) {
            is DomDocument -> w.document(node)
            is DomElement -> w.element(node, emptyMap(), true)
            else -> throw IllegalArgumentException("Cannot canonicalize ${node::class.simpleName}")
        }
        return w.out.toString().encodeToByteArray()
    }

    private class Writer(
        val comments: Boolean,
        val exclusive: Boolean,
        val c11: Boolean,
        exclude: Collection<DomNode>,
        val inclusivePrefixes: Set<String>,
    ) {
        val out = StringBuilder()

        // DomNode keeps identity equality, so a hash set finds a node of many (layout text) at once.
        private val excludedNodes: Set<DomNode> = HashSet(exclude)

        fun excluded(n: DomNode) = n in excludedNodes

        fun document(doc: DomDocument) {
            var seenRoot = false
            for (c in doc.children) when (c) {
                is DomElement -> { if (!excluded(c)) element(c, emptyMap(), true); seenRoot = true }
                is diw.wallet.core.document.xml.DomProcessingInstruction -> { if (seenRoot) out.append('\n'); pi(c); if (!seenRoot) out.append('\n') }
                is diw.wallet.core.document.xml.DomComment -> if (comments) { if (seenRoot) out.append('\n'); out.append("<!--").append(c.value).append("-->"); if (!seenRoot) out.append('\n') }
                else -> {}
            }
        }

        /** In-scope namespace declarations of [e]: its own and its ancestors' (nearest wins). */
        fun inScope(e: DomElement): Map<String, String> {
            val chain = generateSequence<DomNode>(e) { it.parent }.filterIsInstance<DomElement>().toList().asReversed()
            val map = LinkedHashMap<String, String>()
            for (el in chain) for (a in el.attributes) if (a.isNamespaceDeclaration) map[if (a.prefix == null) "" else a.localName] = a.value
            return map
        }

        fun element(e: DomElement, rendered: Map<String, String>, isApex: Boolean) {
            val scope = inScope(e)
            val nsOut = HashMap<String, String>()
            if (exclusive) {
                val used = HashSet<String>()
                used.add(e.prefix ?: "")
                for (a in e.attributes) if (!a.isNamespaceDeclaration && a.prefix != null && a.prefix != "xml") used.add(a.prefix)
                used.addAll(inclusivePrefixes.map { if (it == "#default") "" else it }.filter { it in scope || it == "" })
                for (p in used) {
                    val v = scope[p] ?: ""
                    if (p == "") {
                        if (v.isEmpty() && (rendered[""] ?: "").isEmpty()) continue
                    } else if (scope[p] == null) continue
                    if (rendered[p] != v) nsOut[p] = v
                }
            } else {
                for ((p, v) in scope) {
                    if (p == "xml") continue
                    if (p == "" && v.isEmpty()) {
                        if ((rendered[""] ?: "").isNotEmpty()) nsOut[""] = ""
                        continue
                    }
                    if (rendered[p] != v) nsOut[p] = v
                }
                if (scope[""] == null && (rendered[""] ?: "").isNotEmpty()) nsOut[""] = ""
            }
            val nextRendered = HashMap(rendered).apply { putAll(nsOut) }

            // Ordinary attributes, plus the xml: attributes inherited by the apex of a subset (inclusive only).
            val plain = ArrayList<Triple<String, String, String>>() // (namespace, local, rendering)
            val own = HashSet<String>()
            for (a in e.attributes) {
                if (a.isNamespaceDeclaration) continue
                plain.add(Triple(a.namespaceURI ?: "", a.localName, a.name + "=\"" + attrEscape(a.value) + "\""))
                if (a.namespaceURI == XmlNames.XML) own.add(a.localName)
            }
            if (isApex && !exclusive && e.parent is DomElement) {
                val inherited = LinkedHashMap<String, String>()
                for (anc in generateSequence(e.parent as DomNode?) { it.parent }.filterIsInstance<DomElement>()) {
                    for (a in anc.attributes) {
                        if (a.namespaceURI == XmlNames.XML && a.localName !in own && a.localName !in inherited) {
                            if (c11 && a.localName in setOf("id", "base")) continue
                            inherited[a.localName] = a.value
                        }
                    }
                }
                for ((k, v) in inherited) plain.add(Triple(XmlNames.XML, k, "xml:$k=\"" + attrEscape(v) + "\""))
            }
            plain.sortWith(compareBy({ it.first }, { it.second }))

            out.append('<').append(e.name)
            for ((p, v) in nsOut.entries.sortedBy { it.key }.map { it.key to it.value }) out.append(if (p == "") " xmlns=\"" else " xmlns:$p=\"").append(attrEscape(v)).append('"')
            for (a in plain) out.append(' ').append(a.third)
            out.append('>')
            for (c in e.children) node(c, nextRendered)
            out.append("</").append(e.name).append('>')
        }

        fun node(n: DomNode, rendered: Map<String, String>) {
            if (excluded(n)) return
            when (n) {
                is DomElement -> element(n, rendered, false)
                is diw.wallet.core.document.xml.DomText -> textEscape(n.value)
                is diw.wallet.core.document.xml.DomComment -> if (comments) out.append("<!--").append(n.value).append("-->")
                is diw.wallet.core.document.xml.DomProcessingInstruction -> pi(n)
                else -> {}
            }
        }

        fun pi(n: diw.wallet.core.document.xml.DomProcessingInstruction) {
            out.append("<?").append(n.target)
            if (n.data.isNotEmpty()) out.append(' ').append(n.data)
            out.append("?>")
        }

        fun textEscape(s: String) {
            for (ch in s) when (ch) {
                '&' -> out.append("&amp;")
                '<' -> out.append("&lt;")
                '>' -> out.append("&gt;")
                '\r' -> out.append("&#xD;")
                else -> out.append(ch)
            }
        }

        fun attrEscape(s: String): String {
            val b = StringBuilder(s.length)
            for (ch in s) when (ch) {
                '&' -> b.append("&amp;")
                '<' -> b.append("&lt;")
                '"' -> b.append("&quot;")
                '\t' -> b.append("&#x9;")
                '\n' -> b.append("&#xA;")
                '\r' -> b.append("&#xD;")
                else -> b.append(ch)
            }
            return b.toString()
        }
    }
}
