package diw.wallet.core.document

/**
 * What a DOM or an event parser loses from XML: the order attributes were written in (a DOM gives them sorted by
 * name, Foundation's parser in a dictionary) and the system identifier of the document type declaration.
 */
internal object XmlAttributeOrder {
    /**
     * The local attribute names (no namespace declarations) of every start tag in [bytes], in document order.
     * Markup is ASCII in UTF-8 and the GB encodings, so the bytes are scanned as Latin-1; a document this cannot
     * follow (UTF-16, entities that add elements) gives a list that does not match the DOM and is not used.
     */
    fun of(bytes: ByteArray): List<List<String>> {
        val s = CharArray(bytes.size) { (bytes[it].toInt() and 0xFF).toChar() }.concatToString()
        val out = ArrayList<List<String>>()
        var i = 0
        fun after(token: String, from: Int): Int = s.indexOf(token, from).let { if (it < 0) s.length else it + token.length }
        while (i < s.length) {
            val lt = s.indexOf('<', i)
            if (lt < 0 || lt + 1 >= s.length) break
            when {
                s.startsWith("<!--", lt) -> i = after("-->", lt + 4)
                s.startsWith("<![CDATA[", lt) -> i = after("]]>", lt + 9)
                s.startsWith("<?", lt) -> i = after("?>", lt + 2)
                s.startsWith("<!", lt) -> {
                    var j = lt + 2
                    var depth = 0
                    while (j < s.length) {
                        val ch = s[j]
                        if (ch == '[') depth++ else if (ch == ']') depth-- else if (ch == '>' && depth <= 0) break
                        j++
                    }
                    i = j + 1
                }
                s[lt + 1] == '/' -> i = after(">", lt)
                else -> {
                    var j = lt + 1
                    while (j < s.length && !s[j].isWhitespace() && s[j] != '>' && s[j] != '/') j++
                    val names = ArrayList<String>()
                    while (j < s.length) {
                        while (j < s.length && s[j].isWhitespace()) j++
                        if (j >= s.length || s[j] == '>' || s[j] == '/') break
                        val start = j
                        while (j < s.length && s[j] != '=' && !s[j].isWhitespace() && s[j] != '>') j++
                        val name = s.substring(start, j)
                        while (j < s.length && s[j].isWhitespace()) j++
                        if (j >= s.length || s[j] != '=') break
                        j++
                        while (j < s.length && s[j].isWhitespace()) j++
                        if (j >= s.length) break
                        val q = s[j]
                        if (q != '"' && q != '\'') break
                        j = s.indexOf(q, j + 1).let { if (it < 0) s.length else it + 1 }
                        if (name != "xmlns" && !name.startsWith("xmlns:")) names.add(name.substringAfter(':'))
                    }
                    out.add(names)
                    i = after(">", j)
                }
            }
        }
        return out
    }

    /** The SYSTEM identifier of the <!DOCTYPE> declaration, if the document has one. */
    fun doctypeSystemId(bytes: ByteArray): String? {
        val s = CharArray(minOf(bytes.size, 65536)) { (bytes[it].toInt() and 0xFF).toChar() }.concatToString()
        val m = Regex("<!DOCTYPE\\s+[^\\s>\\[]+\\s+(?:SYSTEM\\s+([\"'])(.*?)\\1|PUBLIC\\s+([\"']).*?\\3\\s+([\"'])(.*?)\\4)").find(s) ?: return null
        return (m.groups[2]?.value ?: m.groups[5]?.value)?.takeIf { it.isNotEmpty() }
    }
}
