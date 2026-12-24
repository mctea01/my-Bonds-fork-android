package diw.wallet.core.document.xml

/**
 * Builds the tree from the event stream of the native parser (libxml2 through native/diw-libxml2/csrc/diw_xml.c):
 * integers little endian, strings as a 32-bit byte length and UTF-8, length 0xFFFFFFFF for none.
 *
 * - 'D' name systemId: the document type declaration.
 * - 'E' prefix localName uri count, then count attributes of kind (0 namespace declaration, 1 attribute), specified
 *   (0 when defaulted from the DTD), prefix, localName, uri and value: the start of an element.
 * - 'e': the end of an element. 'T' and 'C' text: character data and a CDATA section. 'M' text: a comment.
 *   'P' target data: a processing instruction.
 *
 * Namespace declarations come before the other attributes of an element (libxml2 reports them apart); adjacent
 * character data joins one text node, as the Kotlin parser builds it.
 */
internal object XmlEvents {
    fun build(events: ByteArray): DomDocument = Reader(events).document()

    private class Reader(val b: ByteArray) {
        var pos = 0

        fun fail(): Nothing = throw XmlParseException("Malformed event stream from the native XML parser at $pos")

        fun u8(): Int {
            if (pos >= b.size) fail()
            return b[pos++].toInt() and 0xFF
        }

        fun u32(): Long {
            if (pos + 4 > b.size) fail()
            var v = 0L
            for (i in 0 until 4) v = v or ((b[pos + i].toLong() and 0xFF) shl (8 * i))
            pos += 4
            return v
        }

        fun str(): String? {
            val n = u32()
            if (n == 0xFFFFFFFFL) return null
            if (n > b.size - pos) fail()
            val s = b.decodeToString(pos, pos + n.toInt())
            pos += n.toInt()
            return s
        }

        fun text(): String = str() ?: fail()

        fun document(): DomDocument {
            val doc = DomDocument()
            val stack = ArrayList<DomParent>()
            stack.add(doc)
            while (pos < b.size) {
                val parent = stack.last()
                when (u8()) {
                    'D'.code -> {
                        doc.doctypeName = str()
                        doc.doctypeSystemId = str()
                    }
                    'E'.code -> {
                        val el = DomElement(str(), text(), str())
                        val count = u32()
                        for (i in 0 until count) {
                            val kind = u8()
                            val specified = u8() != 0
                            val prefix = str()
                            val local = text()
                            val uri = str()
                            val value = text()
                            el.attributeList.add(
                                if (kind == 0) DomAttr(prefix, local, XmlNames.XMLNS, value, specified)
                                else DomAttr(prefix, local, uri, value, specified),
                            )
                        }
                        parent.append(el)
                        stack.add(el)
                        if (stack.size - 1 > XmlParser.MAX_DEPTH) throw XmlParseException("Elements nested deeper than ${XmlParser.MAX_DEPTH}")
                    }
                    'e'.code -> {
                        if (stack.size < 2) fail()
                        stack.removeAt(stack.size - 1)
                    }
                    'T'.code -> {
                        val t = text()
                        if (parent is DomDocument) continue
                        val last = parent.childList.lastOrNull()
                        if (last is DomText && !last.cdata) last.appendText(t) else parent.append(DomText(t))
                    }
                    'C'.code -> parent.append(DomText(text(), cdata = true))
                    'M'.code -> parent.append(DomComment(text()))
                    'P'.code -> parent.append(DomProcessingInstruction(text(), text()))
                    else -> fail()
                }
            }
            if (stack.size != 1 || doc.documentElement == null) fail()
            return doc
        }
    }
}
