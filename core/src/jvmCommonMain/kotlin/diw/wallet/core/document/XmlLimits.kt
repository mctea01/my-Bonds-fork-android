package diw.wallet.core.document

import java.nio.charset.Charset

/**
 * Bounds what the entities a document declares itself may add to its text, the same with every platform's parser.
 */
internal object XmlLimits {
    /** Characters entity references may add in all; documents and signatures the wallet reads use none or a few. */
    const val MAX_ENTITY_TEXT = 5_000_000L

    /** Entities one entity may go through to reach its text. */
    private const val MAX_NESTING = 16

    private const val DECLARATION = "<!ENTITY"
    private val space = charArrayOf(' ', '\t', '\r', '\n')
    private val reference = Regex("&([^;&\\s]+);")

    /** Fails when the entities declared in [bytes] could add more than [MAX_ENTITY_TEXT]. */
    fun check(bytes: ByteArray) {
        val s = markup(bytes)
        val values = HashMap<String, MutableList<String>>()
        var i = s.indexOf(DECLARATION)
        if (i < 0) return
        while (i >= 0) {
            var p = i + DECLARATION.length
            i = s.indexOf(DECLARATION, p)
            while (p < s.length && s[p] in space) p++
            val parameter = p < s.length && s[p] == '%'
            if (parameter) { p++; while (p < s.length && s[p] in space) p++ }
            val start = p
            while (p < s.length && s[p] !in space && s[p] != '>') p++
            val name = s.substring(start, p)
            while (p < s.length && s[p] in space) p++
            val quote = s.getOrNull(p)
            val value = if (quote == '"' || quote == '\'') s.indexOf(quote, p + 1).let { end -> if (end < 0) null else s.substring(p + 1, end) } else null
            // Documents declare text for general entities only.
            require(!(parameter && value != null)) { "XML parameter entities with text are not read" }
            // Files and unparsed entities (attachments) add nothing: external entities are never loaded.
            if (!parameter) values.getOrPut(name) { ArrayList() }.add(value.orEmpty())
        }
        if (values.isEmpty()) return
        val sizes = HashMap<String, Long>()
        fun size(name: String, open: Set<String>): Long {
            sizes[name]?.let { return it }
            require(name !in open && open.size < MAX_NESTING) { "XML entities are nested too deeply" }
            val all = requireNotNull(values[name]) { "XML entity uses an undeclared one" }
            val inside = open + name
            val n = all.maxOf { v ->
                val text = decodeReferences(v)
                reference.findAll(text).fold(text.length.toLong() + 1) { sum, m ->
                    val ref = m.groupValues[1]
                    (sum + if (ref in PREDEFINED || ref.startsWith("#")) 1 else size(ref, inside)).coerceAtMost(Long.MAX_VALUE / 4)
                }
            }
            sizes[name] = n
            return n
        }
        val largest = values.keys.maxOf { size(it, emptySet()) }
        val uses = s.count { it == '&' }.toLong()
        require(uses == 0L || largest <= MAX_ENTITY_TEXT / uses) { "XML entities add too much text" }
    }

    private val PREDEFINED = setOf("amp", "lt", "gt", "quot", "apos")

    /** An entity value with its character references read, as the parser keeps it. */
    private fun decodeReferences(v: String): String = v.replace(Regex("&#(x[0-9A-Fa-f]+|[0-9]+);")) { m ->
        val n = m.groupValues[1].let { if (it.startsWith("x")) it.drop(1).toIntOrNull(16) else it.toIntOrNull() }
        if (n == '&'.code) "&" else " "
    }

    /**
     * [bytes] with their markup readable: decoded when UTF-16, else one character per byte, which is right for every
     * encoding that writes ASCII as ASCII. A document in any other encoding is refused.
     */
    private fun markup(bytes: ByteArray): String {
        fun b(i: Int) = if (i < bytes.size) bytes[i].toInt() and 0xFF else -1
        val s = when {
            b(0) == 0xFE && b(1) == 0xFF || b(0) == 0 && b(1) == 0x3C -> String(bytes, Charsets.UTF_16BE)
            b(0) == 0xFF && b(1) == 0xFE || b(0) == 0x3C && b(1) == 0 -> String(bytes, Charsets.UTF_16LE)
            else -> String(bytes, Charsets.ISO_8859_1).removePrefix("\u00EF\u00BB\u00BF").also { requireAscii(it) }
        }.removePrefix("\uFEFF")
        require(s.trimStart(*space).startsWith("<")) { "not XML in a readable encoding" }
        return s
    }

    /** The encoding the XML declaration at the start of [s] names, or null. */
    private fun declaredEncoding(s: String): String? {
        if (!s.startsWith("<?xml")) return null
        val end = s.indexOf("?>").takeIf { it >= 0 } ?: return null
        return Regex("\\sencoding\\s*=\\s*[\"']([^\"']+)[\"']").find(s.substring(0, end))?.groupValues?.get(1)
    }

    private fun requireAscii(s: String) {
        val name = declaredEncoding(s) ?: return
        val charset = requireNotNull(runCatching { Charset.forName(name) }.getOrNull()) { "unknown XML encoding $name" }
        val ascii = "<!ENTITY &;%\"'>"
        require(String(ascii.toByteArray(Charsets.ISO_8859_1), charset) == ascii) { "XML encoding $name does not match the document" }
    }

    /** The text of [bytes] in the encoding the document declares (UTF-8 when it names none), without a byte order mark. */
    fun text(bytes: ByteArray): String {
        val s = String(bytes, 0, minOf(bytes.size, 512), Charsets.ISO_8859_1)
        val charset = when {
            s.startsWith("\u00FE\u00FF") || s.startsWith("\u0000<") -> Charsets.UTF_16BE
            s.startsWith("\u00FF\u00FE") || s.startsWith("<\u0000") -> Charsets.UTF_16LE
            s.startsWith("\u00EF\u00BB\u00BF") -> Charsets.UTF_8
            else -> declaredEncoding(s)?.let { runCatching { Charset.forName(it) }.getOrNull() } ?: Charsets.UTF_8
        }
        return String(bytes, charset).removePrefix("\uFEFF")
    }
}
