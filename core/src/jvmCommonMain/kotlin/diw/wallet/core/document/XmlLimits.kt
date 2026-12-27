package diw.wallet.core.document

import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.XMLReader
import org.xml.sax.ext.DefaultHandler2
import java.io.StringReader
import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction

/**
 * The text of an XML document in its encoding, and a bound on what its own declarations may add to it, taken from the
 * declarations the parser reports.
 */
internal object XmlLimits {
    /** Characters the declarations of a document may add in all; a longer document may have [GROWTH] times its length. */
    const val MAX_ADDED = 5_000_000L
    private const val GROWTH = 10

    /** Entities one entity may go through to reach its text. */
    private const val MAX_NESTING = 16

    /** Text entities a document with attribute declarations may declare: they are counted again with each one. */
    private const val MAX_WITH_ATTRIBUTES = 500

    private val reference = Regex("&([^;&\\s]+);")

    private class Done : SAXException()

    private class Entity(val length: Long, val tags: Int, val uses: Map<String, Int>)

    /** Reads the DOCTYPE of [text] with [reader] and fails when its declarations could add more than the bound. */
    fun check(text: String, reader: () -> XMLReader) {
        if ("<!DOCTYPE" !in text) return
        val limit = maxOf(MAX_ADDED, text.length.toLong() * GROWTH)
        val references = text.count { it == '&' }.toLong()
        val tags = text.count { it == '<' }.toLong()
        // Attribute defaults are read inside the DOCTYPE, so with them the bound must hold at every declaration.
        val attributes = "<!ATTLIST" in text
        val entities = HashMap<String, Entity>()
        val defaults = HashMap<String, Long>()

        fun added(): Long {
            val perTag = defaults.values.maxOrNull() ?: 0
            val sizes = HashMap<String, Long>()
            fun size(name: String, depth: Int): Long {
                sizes[name]?.let { return it }
                val e = entities[name] ?: return 0
                refuseUnless(depth < MAX_NESTING) { "XML entities are nested too deeply" }
                val n = e.uses.entries.fold(e.length + e.tags * perTag) { sum, (inner, times) -> capped(sum + size(inner, depth + 1) * times) }
                sizes[name] = n
                return n
            }
            val largest = entities.keys.maxOfOrNull { size(it, 0) } ?: 0
            return capped(tags * perTag) + capped(minOf(largest, CAP / (references + 1)) * references)
        }

        val handler = object : DefaultHandler2() {
            override fun internalEntityDecl(name: String, value: String) {
                refuseUnless(!name.startsWith("%")) { "XML parameter entities with text are not read" }
                val uses = reference.findAll(value).map { it.groupValues[1] }.groupingBy { it }.eachCount()
                val entity = Entity(value.length + 1L, value.count { it == '<' }, uses)
                if (name !in entities) entities[name] = entity
                if (attributes) {
                    refuseUnless(entities.size <= MAX_WITH_ATTRIBUTES) { "XML declares too many entities" }
                    bound()
                }
            }

            override fun attributeDecl(element: String, name: String, type: String?, mode: String?, value: String?) {
                if (value == null) return
                defaults[element] = (defaults[element] ?: 0) + name.length + value.length + 4
            }

            override fun endDTD() {
                bound()
                throw Done()
            }

            override fun startElement(uri: String?, localName: String?, qName: String?, attributes: Attributes?): Unit = throw Done()

            private fun bound() = refuseUnless(added() <= limit) { "XML declarations add too much text" }
        }
        val xml = reader()
        xml.contentHandler = handler
        xml.errorHandler = handler
        xml.setEntityResolver { _, _ -> InputSource(StringReader("")) }
        xml.setProperty("http://xml.org/sax/properties/lexical-handler", handler)
        xml.setProperty("http://xml.org/sax/properties/declaration-handler", handler)
        try {
            xml.parse(InputSource(StringReader(text)))
        } catch (_: Done) {
        }
    }

    private const val CAP = Long.MAX_VALUE / 1_000_000_000
    private fun capped(n: Long) = n.coerceIn(0, CAP)

    private inline fun refuseUnless(ok: Boolean, message: () -> String) {
        if (!ok) throw SAXException(message())
    }

    /**
     * The characters of [bytes]: UTF-8 or UTF-16 by the byte order mark or the first characters, else the encoding the
     * document declares, UTF-8 when it names none. Fails for bytes that are not UTF-8 or UTF-16 as they say, and for
     * encodings that are not supported.
     */
    fun decode(bytes: ByteArray): String {
        fun b(i: Int) = if (i < bytes.size) bytes[i].toInt() and 0xFF else -1
        val wide = b(2) != 0 || b(3) != 0
        return when {
            b(0) == 0xEF && b(1) == 0xBB && b(2) == 0xBF -> strict(bytes, 3, Charsets.UTF_8)
            b(0) == 0xFE && b(1) == 0xFF && wide -> strict(bytes, 2, Charsets.UTF_16BE)
            b(0) == 0xFF && b(1) == 0xFE && wide -> strict(bytes, 2, Charsets.UTF_16LE)
            b(0) == 0 && b(1) == 0x3C && wide -> strict(bytes, 0, Charsets.UTF_16BE)
            b(0) == 0x3C && b(1) == 0 && wide -> strict(bytes, 0, Charsets.UTF_16LE)
            else -> {
                val charset = declaredCharset(bytes)
                if (charset == Charsets.UTF_8) strict(bytes, 0, charset) else String(bytes, charset)
            }
        }
    }

    /** The text of [bytes] for reading, also when it is not a document the parser takes. */
    fun text(bytes: ByteArray): String = runCatching { decode(bytes) }.getOrElse { bytes.decodeToString().removePrefix("\uFEFF") }

    private fun strict(bytes: ByteArray, from: Int, charset: Charset): String =
        charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes, from, bytes.size - from)).toString()

    private fun declaredCharset(bytes: ByteArray): Charset {
        val head = String(bytes, 0, minOf(bytes.size, 512), Charsets.ISO_8859_1)
        if (!head.startsWith("<?xml")) return Charsets.UTF_8
        val name = Regex("\\sencoding\\s*=\\s*[\"']([^\"']+)[\"']").find(head.substringBefore("?>"))?.groupValues?.get(1) ?: return Charsets.UTF_8
        val charset = requireNotNull(runCatching { Charset.forName(name) }.getOrNull()) { "XML encoding $name is not supported" }
        // The declaration is ASCII here, so an encoding that writes it otherwise is not the document's.
        val ascii = "<?xml version=\"1.0\"?>"
        require(String(ascii.toByteArray(Charsets.US_ASCII), charset) == ascii) { "XML encoding $name is not supported" }
        return charset
    }
}
