package diw.wallet.core.document.xml

import diw.wallet.core.util.TextCharsets
import kotlin.concurrent.Volatile

/**
 * An XML parser outside Kotlin: libxml2 in the native library once it is loaded. [events] reads a UTF-8 document
 * (its encoding declaration ignored) and returns its content as the event stream [XmlEvents] reads; it throws
 * [XmlParseException] for a document that is not well-formed, and answers null when it cannot run (the library
 * failed to link), so the Kotlin parser takes over.
 */
fun interface XmlEngine {
    fun events(utf8: ByteArray): ByteArray?
}

/**
 * Namespace-aware XML 1.0 parsing (XML 1.0 Fifth Edition, Namespaces in XML 1.0) that gives the same tree as a DOM
 * parser that expands entity references and never reads anything outside the document: the internal DTD subset is
 * read for general and parameter entities and for attribute defaults and types, external DTDs and external entities
 * are never loaded (a reference to one is left empty).
 *
 * The bytes are always decoded here ([decode]); the text is then parsed by libxml2 in the native library when it is
 * loaded ([native], entity amplification within libxml2's limits), otherwise by the non-validating parser in pure
 * Kotlin below, which expands at most [MAX_ENTITY_EXPANSIONS] entity references adding at most [MAX_EXPANDED_CHARS]
 * characters, as the JDK parser allows. Before either parser runs, the declarations of the internal subset are read
 * in Kotlin and the document is refused when they could add more text than [MAX_ADDED] (or [GROWTH] times the
 * document's length), so both parsers take the same documents.
 */
object XmlParser {
    const val MAX_ENTITY_EXPANSIONS = 64_000

    /** The most characters entity expansions may add in all, as the JDK's total entity size limit. */
    const val MAX_EXPANDED_CHARS = 50_000_000L

    /**
     * The deepest element nesting accepted, by both parsers: libxml2's limit for building a tree. The tree is walked
     * recursively (canonicalization, text content), so a document nested deeper is refused while parsing.
     */
    const val MAX_DEPTH = 256

    /** The deepest entity nesting the Kotlin parser accepts, as libxml2. */
    const val MAX_ENTITY_DEPTH = 20

    /** Characters the declarations of a document may add in all; a longer document may have [GROWTH] times its length. */
    const val MAX_ADDED = 5_000_000L
    const val GROWTH = 10

    /** Entities one entity may go through to reach its text, in the bound on declarations. */
    private const val MAX_NESTING = 16

    /** Text entities a document with attribute declarations may declare: they are counted again with each one. */
    private const val MAX_WITH_ATTRIBUTES = 500

    private const val CAP = Long.MAX_VALUE / 1_000_000_000

    /** libxml2 in the native library, set when it loads. */
    @Volatile
    var native: XmlEngine? = null

    /**
     * The document in [bytes]; throws [XmlParseException] when it is not well-formed namespace-aware XML, is in an
     * encoding that is not supported, or declares more text than the bound.
     */
    fun parse(bytes: ByteArray): DomDocument = parseDecoded(decode(bytes))

    fun parseOrNull(bytes: ByteArray): DomDocument? = try {
        parse(bytes)
    } catch (_: XmlParseException) {
        null
    }

    /** A document already decoded to text (line ends not yet normalized). */
    fun parseText(text: String): DomDocument = parseDecoded(normalizeLineEnds(text.removePrefix("\uFEFF")))

    /** The Kotlin parser alone (also for tests that compare it with libxml2). */
    fun parseInKotlin(bytes: ByteArray): DomDocument = Parser(decode(bytes)).document()

    /** [bytes] decoded here and parsed by [engine] alone; null when the engine cannot run. */
    fun parseWith(engine: XmlEngine, bytes: ByteArray): DomDocument? = engine.events(decode(bytes).encodeToByteArray())?.let(XmlEvents::build)

    private fun parseDecoded(text: String): DomDocument {
        val dtd = if ("<!DOCTYPE" in text) Parser(text).declarations().also { checkBound(text, it) } else null
        // libxml2 refuses entity amplification beyond its own factor ("limit: ..."), also for documents within the
        // bound above; those the Kotlin parser reads, as it does when the library is not loaded.
        val events = try {
            native?.events(text.encodeToByteArray())
        } catch (e: XmlParseException) {
            if (dtd == null || e.message?.startsWith("limit: ") != true) throw e
            null
        }
        val doc = events?.let(XmlEvents::build) ?: Parser(text).document()
        if (dtd != null) doc.unparsedEntities = dtd.general.mapNotNull { (name, e) ->
            val file = e.systemId?.trim()?.ifEmpty { null }
            if (e.unparsed && e.notation != null && file != null) DomUnparsedEntity(name, file, e.notation) else null
        }
        return doc
    }

    /**
     * Fails when the declarations in [dtd] could add more text to [text] than the bound: the largest entity (with the
     * entities it uses and the attribute defaults its tags bring) at every reference, and the largest set of attribute
     * defaults at every tag.
     */
    private fun checkBound(text: String, dtd: Dtd) {
        val limit = maxOf(MAX_ADDED, text.length.toLong() * GROWTH)
        val references = text.count { it == '&' }.toLong()
        val tags = text.count { it == '<' }.toLong()
        val entities = dtd.general.filterValues { it.value != null }
        if (dtd.attributes.isNotEmpty() && entities.size > MAX_WITH_ATTRIBUTES) throw XmlParseException("XML declares too many entities")
        val perTag = dtd.attributes.values.maxOfOrNull { defs ->
            defs.entries.sumOf { (name, d) -> d.default?.let { name.length + it.length + 4L } ?: 0L }
        } ?: 0L
        val reference = Regex("&([^;&\\s#]+);")
        val sizes = HashMap<String, Long>()
        fun size(name: String, depth: Int): Long {
            sizes[name]?.let { return it }
            val value = entities[name]?.value ?: return 0
            if (depth >= MAX_NESTING) throw XmlParseException("XML entities are nested too deeply")
            val uses = reference.findAll(value).map { it.groupValues[1] }.groupingBy { it }.eachCount()
            val own = value.length + 1L + value.count { it == '<' } * perTag
            val n = uses.entries.fold(capped(own)) { sum, (inner, times) -> capped(sum + size(inner, depth + 1) * times) }
            sizes[name] = n
            return n
        }
        val largest = entities.keys.maxOfOrNull { size(it, 0) } ?: 0
        val added = capped(tags * perTag) + capped(minOf(largest, CAP / (references + 1)) * references)
        if (added > limit) throw XmlParseException("XML declarations add too much text")
    }

    private fun capped(n: Long) = n.coerceIn(0, CAP)

    /**
     * The text of [bytes], with line ends normalized to LF (XML 2.11): see [text].
     */
    fun decode(bytes: ByteArray): String = normalizeLineEnds(text(bytes))

    /**
     * The characters of [bytes] as written, without a byte order mark: UTF-8 or UTF-16 by byte order mark or by the
     * first characters, otherwise the encoding the XML declaration names (UTF-8 when it names none). Fails for bytes
     * that are not valid in it and for encodings that are not supported, or that do not write the declaration in ASCII.
     */
    fun text(bytes: ByteArray): String {
        val text = when {
            startsWith(bytes, 0xEF, 0xBB, 0xBF) -> utf8(bytes, 3)
            startsWith(bytes, 0xFE, 0xFF) -> utf16Declared(utf16(bytes, 2, bigEndian = true))
            startsWith(bytes, 0xFF, 0xFE) -> utf16Declared(utf16(bytes, 2, bigEndian = false))
            startsWith(bytes, 0x00, 0x3C, 0x00, 0x3F) -> utf16(bytes, 0, bigEndian = true)
            startsWith(bytes, 0x3C, 0x00, 0x3F, 0x00) -> utf16(bytes, 0, bigEndian = false)
            else -> {
                val enc = declaredEncoding(bytes)?.lowercase()
                when (enc) {
                    null, "utf-8", "utf8" -> utf8(bytes, 0)
                    "us-ascii", "ascii" -> if (bytes.all { it >= 0 }) utf8(bytes, 0) else throw XmlParseException("Byte outside US-ASCII")
                    "iso-8859-1", "latin1", "iso_8859-1" -> CharArray(bytes.size) { (bytes[it].toInt() and 0xFF).toChar() }.concatToString()
                    "utf-16", "utf-16be", "utf-16le" -> throw XmlParseException("UTF-16 document without a byte order mark")
                    // The declaration is ASCII, so an encoding that reads it otherwise is not the document's (EBCDIC).
                    else -> TextCharsets.decode(bytes, enc)?.takeIf { it.startsWith("<?xml") }
                        ?: throw XmlParseException("Unsupported or invalid encoding $enc")
                }
            }
        }
        return text.removePrefix("\uFEFF")
    }

    /** A UTF-16 document must not declare another encoding. */
    private fun utf16Declared(text: String): String {
        val enc = Regex("^<\\?xml[^>]*encoding\\s*=\\s*[\"']([^\"']+)[\"']").find(text)?.groupValues?.get(1)?.lowercase()
        if (enc != null && !enc.startsWith("utf-16") && !enc.startsWith("utf16") && enc != "iso-10646-ucs-2") throw XmlParseException("UTF-16 document declares $enc")
        return text
    }

    private fun startsWith(b: ByteArray, vararg v: Int): Boolean = b.size >= v.size && v.indices.all { (b[it].toInt() and 0xFF) == v[it] }

    private fun utf8(b: ByteArray, from: Int): String = try {
        b.decodeToString(from, b.size, throwOnInvalidSequence = true)
    } catch (e: CharacterCodingException) {
        throw XmlParseException("Invalid UTF-8")
    }

    private fun utf16(b: ByteArray, from: Int, bigEndian: Boolean): String {
        if ((b.size - from) % 2 != 0) throw XmlParseException("Odd number of bytes in UTF-16")
        val chars = CharArray((b.size - from) / 2) { i ->
            val hi = b[from + 2 * i].toInt() and 0xFF
            val lo = b[from + 2 * i + 1].toInt() and 0xFF
            (if (bigEndian) (hi shl 8) or lo else (lo shl 8) or hi).toChar()
        }
        return chars.concatToString()
    }

    /** The encoding named in the XML declaration, read as ASCII. */
    private fun declaredEncoding(b: ByteArray): String? {
        if (!startsWith(b, 0x3C, 0x3F, 0x78, 0x6D, 0x6C)) return null
        val end = (0 until minOf(b.size, 400)).firstOrNull { b[it] == '>'.code.toByte() } ?: return null
        val decl = CharArray(end) { (b[it].toInt() and 0xFF).toChar() }.concatToString()
        return Regex("encoding\\s*=\\s*[\"']([A-Za-z][A-Za-z0-9._-]*)[\"']").find(decl)?.groupValues?.get(1)
    }

    private fun normalizeLineEnds(s: String): String =
        if (s.indexOf('\r') < 0) s else s.replace("\r\n", "\n").replace('\r', '\n')

    private class Entity(
        val value: String?,
        val external: Boolean,
        val unparsed: Boolean,
        val systemId: String? = null,
        val notation: String? = null,
    )

    private class AttDef(val type: String, val default: String?)

    /** What the internal subset declared, shared by the parsers of the document and of its entities. */
    private class Dtd {
        val general = LinkedHashMap<String, Entity>()
        val parameter = HashMap<String, Entity>()
        val attributes = HashMap<String, LinkedHashMap<String, AttDef>>()
        var external = false
        var standalone = false
        var expansions = 0
        var expandedChars = 0L
        val open = HashSet<String>()
        var depth = 0
    }

    private class Parser(val s: String, val dtd: Dtd = Dtd(), val inEntity: Boolean = false) {
        var pos = 0

        fun fail(message: String): Nothing = throw XmlParseException("$message at offset $pos")

        fun eof() = pos >= s.length

        fun peek(t: String) = s.startsWith(t, pos)

        fun expect(t: String) {
            if (!peek(t)) fail("Expected '$t'")
            pos += t.length
        }

        fun isSpace(c: Char) = c == ' ' || c == '\t' || c == '\n' || c == '\r'

        fun skipSpace(): Boolean {
            val start = pos
            while (pos < s.length && isSpace(s[pos])) pos++
            return pos > start
        }

        fun requireSpace() {
            if (!skipSpace()) fail("Whitespace expected")
        }

        // Characters and names (XML 1.0 Fifth Edition 2.2 and 2.3).

        fun codePointAt(i: Int): Int {
            val c = s[i]
            if (c.isHighSurrogate() && i + 1 < s.length && s[i + 1].isLowSurrogate()) {
                return 0x10000 + ((c.code - 0xD800) shl 10) + (s[i + 1].code - 0xDC00)
            }
            return c.code
        }

        fun validChars(text: String, from: Int = 0) {
            var i = from
            while (i < text.length) {
                val c = text[i].code
                when {
                    c == 0x9 || c == 0xA || c == 0xD || c in 0x20..0xD7FF || c in 0xE000..0xFFFD -> i++
                    c in 0xD800..0xDBFF && i + 1 < text.length && text[i + 1].code in 0xDC00..0xDFFF -> i += 2
                    else -> throw XmlParseException("Character U+" + c.toString(16).uppercase().padStart(4, '0') + " not allowed in XML")
                }
            }
        }

        fun nameStart(cp: Int) = cp == ':'.code || cp in 'A'.code..'Z'.code || cp == '_'.code || cp in 'a'.code..'z'.code ||
            cp in 0xC0..0xD6 || cp in 0xD8..0xF6 || cp in 0xF8..0x2FF || cp in 0x370..0x37D || cp in 0x37F..0x1FFF ||
            cp in 0x200C..0x200D || cp in 0x2070..0x218F || cp in 0x2C00..0x2FEF || cp in 0x3001..0xD7FF ||
            cp in 0xF900..0xFDCF || cp in 0xFDF0..0xFFFD || cp in 0x10000..0xEFFFF

        fun nameChar(cp: Int) = nameStart(cp) || cp == '-'.code || cp == '.'.code || cp in '0'.code..'9'.code || cp == 0xB7 ||
            cp in 0x300..0x36F || cp in 0x203F..0x2040

        fun name(): String {
            val start = pos
            if (eof() || !nameStart(codePointAt(pos))) fail("Name expected")
            while (pos < s.length) {
                val cp = codePointAt(pos)
                if (!nameChar(cp)) break
                pos += if (cp >= 0x10000) 2 else 1
            }
            return s.substring(start, pos)
        }

        fun nmtoken(): String {
            val start = pos
            while (pos < s.length) {
                val cp = codePointAt(pos)
                if (!nameChar(cp)) break
                pos += if (cp >= 0x10000) 2 else 1
            }
            if (pos == start) fail("Name token expected")
            return s.substring(start, pos)
        }

        fun quoted(): String {
            if (eof() || (s[pos] != '"' && s[pos] != '\'')) fail("Quoted value expected")
            val q = s[pos]
            val end = s.indexOf(q, pos + 1)
            if (end < 0) fail("Unterminated literal")
            val v = s.substring(pos + 1, end)
            pos = end + 1
            return v
        }

        // Document (2.1, 2.8).

        fun document(): DomDocument {
            validChars(s)
            val doc = DomDocument()
            if (peek("<?xml") && s.length > 5 && isSpace(s[5])) xmlDeclaration()
            misc(doc)
            if (peek("<!DOCTYPE")) {
                doctype(doc)
                misc(doc)
            }
            if (eof() || s[pos] != '<') fail("Root element expected")
            element(doc, ROOT_SCOPE)
            misc(doc)
            if (!eof()) fail("Content after the root element")
            return doc
        }

        /** Reads the prolog up to the root element: the declarations of the internal subset, nothing of the content. */
        fun declarations(): Dtd {
            val doc = DomDocument()
            if (peek("<?xml") && s.length > 5 && isSpace(s[5])) xmlDeclaration()
            misc(doc)
            if (peek("<!DOCTYPE")) doctype(doc)
            return dtd
        }

        fun xmlDeclaration() {
            pos += 5
            val end = s.indexOf("?>", pos)
            if (end < 0) fail("Unterminated XML declaration")
            val decl = s.substring(pos, end)
            if (!Regex("^\\s+version\\s*=\\s*([\"'])1\\.[0-9]+\\1(\\s+encoding\\s*=\\s*([\"'])[A-Za-z][A-Za-z0-9._-]*\\3)?(\\s+standalone\\s*=\\s*([\"'])(yes|no)\\5)?\\s*$").matches(decl)) {
                fail("Malformed XML declaration")
            }
            if (Regex("standalone\\s*=\\s*[\"']yes").containsMatchIn(decl)) dtd.standalone = true
            pos = end + 2
        }

        fun misc(parent: DomDocument) {
            while (true) {
                skipSpace()
                when {
                    peek("<!--") -> comment(parent)
                    peek("<?") -> pi(parent)
                    else -> return
                }
            }
        }

        fun comment(parent: DomParent?) {
            pos += 4
            val end = s.indexOf("--", pos)
            if (end < 0) fail("Unterminated comment")
            if (!s.startsWith("-->", end)) fail("'--' inside a comment")
            val text = s.substring(pos, end)
            pos = end + 3
            parent?.append(DomComment(text))
        }

        fun pi(parent: DomParent?) {
            pos += 2
            val target = name()
            if (target.equals("xml", ignoreCase = true)) fail("Reserved processing instruction target")
            val data: String
            if (peek("?>")) {
                data = ""
                pos += 2
            } else {
                requireSpace()
                val end = s.indexOf("?>", pos)
                if (end < 0) fail("Unterminated processing instruction")
                data = s.substring(pos, end)
                pos = end + 2
            }
            parent?.append(DomProcessingInstruction(target, data))
        }

        // Document type declaration (2.8, 3.3, 4.2).

        fun doctype(doc: DomDocument) {
            pos += 9
            requireSpace()
            doc.doctypeName = name()
            val hadSpace = skipSpace()
            if (peek("SYSTEM") || peek("PUBLIC")) {
                if (!hadSpace) fail("Whitespace expected")
                val (_, system) = externalId()
                doc.doctypeSystemId = system
                dtd.external = true
                skipSpace()
            }
            if (peek("[")) {
                pos++
                internalSubset(terminated = true)
                skipSpace()
            }
            expect(">")
        }

        /** PUBLIC or SYSTEM identifiers: (public, system). */
        fun externalId(): Pair<String?, String> {
            return if (peek("SYSTEM")) {
                pos += 6
                requireSpace()
                null to quoted()
            } else {
                expect("PUBLIC")
                requireSpace()
                val pub = pubid(quoted())
                requireSpace()
                pub to quoted()
            }
        }

        fun internalSubset(terminated: Boolean) {
            while (true) {
                skipSpace()
                if (eof()) {
                    if (terminated) fail("Unterminated internal subset")
                    return
                }
                when {
                    peek("]") && terminated -> { pos++; return }
                    peek("%") -> {
                        pos++
                        val n = name()
                        expect(";")
                        val e = dtd.parameter[n]
                        if (e?.value == null) {
                            // An external parameter entity counts as read and empty, an undeclared one is ignored,
                            // and later declarations are processed: what the JDK parser does with external entities
                            // resolved to nothing.
                        } else {
                            // Parameter and general entities have separate names: keys of parameter entities
                            // start with % so that &e; inside %e; is not taken for recursion.
                            countExpansion("%$n", e.value.length)
                            if (dtd.open.size >= MAX_ENTITY_DEPTH) fail("Entities nested deeper than $MAX_ENTITY_DEPTH")
                            dtd.open.add("%$n")
                            Parser(e.value, dtd, inEntity = true).internalSubset(terminated = false)
                            dtd.open.remove("%$n")
                        }
                    }
                    peek("<!ENTITY") -> entityDecl()
                    peek("<!ATTLIST") -> attlistDecl()
                    peek("<!ELEMENT") -> elementDecl()
                    peek("<!NOTATION") -> notationDecl()
                    peek("<!--") -> comment(null)
                    peek("<?") -> pi(null)
                    else -> fail("Markup declaration expected")
                }
            }
        }

        /** An element type declaration (3.2): checked for syntax, not used (the parser does not validate). */
        fun elementDecl() {
            pos += 9
            requireSpace()
            name()
            requireSpace()
            when {
                peek("EMPTY") -> pos += 5
                peek("ANY") -> pos += 3
                peek("(") -> {
                    val save = pos
                    pos++
                    skipSpace()
                    if (peek("#PCDATA")) {
                        pos += 7
                        var names = 0
                        while (true) {
                            skipSpace()
                            if (peek(")")) break
                            expect("|")
                            skipSpace()
                            name()
                            names++
                        }
                        pos++
                        if (peek("*")) pos++ else if (names > 0) fail("Mixed content with names must end with ')*'")
                    } else {
                        pos = save
                        contentParticle(group = true)
                    }
                }
                else -> fail("Content specification expected")
            }
            skipSpace()
            expect(">")
        }

        /** A content particle (3.2.1): a name, or a choice or sequence group, with an optional occurrence. */
        fun contentParticle(group: Boolean = false, depth: Int = 1) {
            if (peek("(")) {
                if (depth > MAX_DEPTH) fail("Content model groups nested deeper than $MAX_DEPTH")
                pos++
                skipSpace()
                contentParticle(depth = depth + 1)
                skipSpace()
                var separator: Char? = null
                while (!peek(")")) {
                    if (eof()) fail("Unterminated content model")
                    val c = s[pos]
                    if (c != '|' && c != ',') fail("'|' or ',' expected in a content model")
                    if (separator != null && c != separator) fail("Mixed separators in a content model group")
                    separator = c
                    pos++
                    skipSpace()
                    contentParticle(depth = depth + 1)
                    skipSpace()
                }
                pos++
            } else {
                if (group) fail("Content model group expected")
                name()
            }
            if (!eof() && (s[pos] == '?' || s[pos] == '*' || s[pos] == '+')) pos++
        }

        /** A notation declaration (4.7): an external identifier or a public identifier alone. */
        fun notationDecl() {
            pos += 10
            requireSpace()
            name()
            requireSpace()
            if (peek("PUBLIC")) {
                pos += 6
                requireSpace()
                pubid(quoted())
                val hadSpace = skipSpace()
                if (!peek(">")) {
                    if (!hadSpace) fail("Whitespace expected")
                    quoted()
                    skipSpace()
                }
            } else {
                expect("SYSTEM")
                requireSpace()
                quoted()
                skipSpace()
            }
            expect(">")
        }

        fun pubid(v: String): String {
            for (c in v) if (!(c == ' ' || c == '\n' || c == '\r' || c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "-'()+,./:=?;!*#@\$_%")) fail("Character '$c' not allowed in a public identifier")
            return v
        }

        fun entityDecl() {
            pos += 8
            requireSpace()
            val parameter = peek("%")
            if (parameter) {
                pos++
                requireSpace()
            }
            val n = name()
            requireSpace()
            val entity = if (peek("SYSTEM") || peek("PUBLIC")) {
                val (_, system) = externalId()
                val hadSpace = skipSpace()
                var notation: String? = null
                if (peek("NDATA")) {
                    if (parameter || !hadSpace) fail("Misplaced NDATA")
                    pos += 5
                    requireSpace()
                    notation = name()
                }
                Entity(null, external = true, unparsed = notation != null, systemId = system, notation = notation)
            } else {
                Entity(entityValue(quoted()), external = false, unparsed = false)
            }
            skipSpace()
            expect(">")
            val table = if (parameter) dtd.parameter else dtd.general
            if (n !in table) table[n] = entity
        }

        /** An entity value literal with its character references replaced; general entity references stay. */
        fun entityValue(raw: String): String {
            if (raw.indexOf('%') >= 0) fail("Parameter entity reference inside a declaration of the internal subset")
            val out = StringBuilder()
            var i = 0
            while (i < raw.length) {
                val c = raw[i]
                if (c == '&') {
                    val semi = raw.indexOf(';', i)
                    if (semi < 0) fail("Unterminated reference in an entity value")
                    val ref = raw.substring(i + 1, semi)
                    if (ref.startsWith("#")) out.append(charRef(ref)) else {
                        checkName(ref)
                        out.append(raw, i, semi + 1)
                    }
                    i = semi + 1
                } else {
                    out.append(c)
                    i++
                }
            }
            return out.toString()
        }

        fun checkName(n: String) {
            if (n.isEmpty() || !nameStart(n[0].code) && !n[0].isHighSurrogate()) fail("Bad name '$n'")
        }

        fun attlistDecl() {
            pos += 9
            requireSpace()
            val element = name()
            val defs = LinkedHashMap<String, AttDef>()
            while (true) {
                val hadSpace = skipSpace()
                if (peek(">")) { pos++; break }
                if (!hadSpace) fail("Whitespace expected")
                val attr = name()
                requireSpace()
                val type = when {
                    peek("(") -> { enumeration(); "NMTOKEN" }
                    peek("NOTATION") -> { pos += 8; requireSpace(); enumeration(); "NOTATION" }
                    else -> name().also { if (it !in ATT_TYPES) fail("Unknown attribute type $it") }
                }
                requireSpace()
                val default: String? = when {
                    peek("#REQUIRED") -> { pos += 9; null }
                    peek("#IMPLIED") -> { pos += 8; null }
                    else -> {
                        if (peek("#FIXED")) { pos += 6; requireSpace() }
                        normalizeValue(attributeValue(quoted()), type)
                    }
                }
                if (attr !in defs) defs[attr] = AttDef(type, default)
            }
            val table = dtd.attributes.getOrPut(element) { LinkedHashMap() }
            for ((k, v) in defs) if (k !in table) table[k] = v
        }

        fun enumeration() {
            expect("(")
            while (true) {
                skipSpace()
                nmtoken()
                skipSpace()
                if (peek(")")) { pos++; return }
                expect("|")
            }
        }

        // References (4.1, 4.4).

        fun charRef(ref: String): String {
            val cp = when {
                ref.startsWith("#x") -> ref.substring(2).takeIf { it.isNotEmpty() && it.all { c -> c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F' } }?.toIntOrNull(16)
                else -> ref.substring(1).takeIf { it.isNotEmpty() && it.all { c -> c in '0'..'9' } }?.toIntOrNull()
            } ?: fail("Bad character reference &$ref;")
            val ok = cp == 0x9 || cp == 0xA || cp == 0xD || cp in 0x20..0xD7FF || cp in 0xE000..0xFFFD || cp in 0x10000..0x10FFFF
            if (!ok) fail("Character reference to an illegal character")
            return if (cp >= 0x10000) {
                val v = cp - 0x10000
                charArrayOf((0xD800 + (v shr 10)).toChar(), (0xDC00 + (v and 0x3FF)).toChar()).concatToString()
            } else cp.toChar().toString()
        }

        fun countExpansion(n: String, size: Int) {
            if (n in dtd.open) fail(if (n.startsWith("%")) "Recursive entity reference $n;" else "Recursive entity reference &$n;")
            if (++dtd.expansions > MAX_ENTITY_EXPANSIONS) fail("Too many entity expansions")
            dtd.expandedChars += size
            if (dtd.expandedChars > MAX_EXPANDED_CHARS) fail("Entity expansions too large")
        }

        /**
         * An undeclared entity is an error unless declarations were not read (an external DTD or parameter entity) in
         * a document that is not declared standalone (WFC: Entity Declared).
         */
        fun undeclared(n: String): Entity? = if (dtd.external && !dtd.standalone) null else fail("Undeclared entity &$n;")

        /** The value of an attribute literal with references replaced and white space mapped to spaces (3.3.3). */
        fun attributeValue(raw: String): String {
            val out = StringBuilder()
            appendAttributeValue(raw, out)
            return out.toString()
        }

        fun appendAttributeValue(raw: String, out: StringBuilder) {
            var i = 0
            while (i < raw.length) {
                val c = raw[i]
                when (c) {
                    '<' -> fail("'<' in an attribute value")
                    '&' -> {
                        val semi = raw.indexOf(';', i)
                        if (semi < 0) fail("Unterminated reference in an attribute value")
                        val ref = raw.substring(i + 1, semi)
                        i = semi + 1
                        if (ref.startsWith("#")) { out.append(charRef(ref)); continue }
                        PREDEFINED[ref]?.let { out.append(it); continue }
                        checkName(ref)
                        val e = dtd.general[ref] ?: undeclared(ref) ?: continue
                        if (e.unparsed) fail("Unparsed entity &$ref; in an attribute value")
                        if (e.external) fail("External entity &$ref; in an attribute value")
                        countExpansion(ref, e.value!!.length)
                        if (dtd.open.size >= MAX_ENTITY_DEPTH) fail("Entities nested deeper than $MAX_ENTITY_DEPTH")
                        dtd.open.add(ref)
                        appendAttributeValue(e.value!!, out)
                        dtd.open.remove(ref)
                    }
                    '\t', '\n', '\r' -> { out.append(' '); i++ }
                    else -> { out.append(c); i++ }
                }
            }
        }

        fun normalizeValue(v: String, type: String): String =
            if (type == "CDATA") v else v.split(' ').filter { it.isNotEmpty() }.joinToString(" ")

        // Elements and content (3, 2.4, 2.7).

        fun element(parent: DomParent, scope: Map<String, String>) {
            if (++dtd.depth > MAX_DEPTH) fail("Elements nested deeper than $MAX_DEPTH")
            try {
                elementBody(parent, scope)
            } finally {
                dtd.depth--
            }
        }

        fun elementBody(parent: DomParent, scope: Map<String, String>) {
            expect("<")
            val qname = name()
            val raw = ArrayList<Pair<String, String>>()
            while (true) {
                val hadSpace = skipSpace()
                if (eof()) fail("Unterminated start tag")
                if (peek(">") || peek("/>")) break
                if (!hadSpace) fail("Whitespace expected between attributes")
                val an = name()
                skipSpace()
                expect("=")
                skipSpace()
                val v = attributeValue(quoted())
                if (raw.any { it.first == an }) fail("Duplicate attribute $an")
                raw.add(an to v)
            }
            val declared = dtd.attributes[qname]
            val all = ArrayList<Triple<String, String, Boolean>>()
            for ((an, v) in raw) all.add(Triple(an, declared?.get(an)?.let { normalizeValue(v, it.type) } ?: v, true))
            declared?.forEach { (an, def) -> if (def.default != null && raw.none { it.first == an }) all.add(Triple(an, def.default, false)) }

            // Namespace declarations first, then the names they bind.
            var inner = scope
            for ((an, v, _) in all) {
                val p = when {
                    an == "xmlns" -> ""
                    an.startsWith("xmlns:") -> an.substring(6).ifEmpty { fail("Empty prefix in a namespace declaration") }
                    else -> continue
                }
                if (p.isNotEmpty()) {
                    checkNcName(p)
                    if (p == "xmlns") fail("The xmlns prefix cannot be declared")
                    if (p == "xml" && v != XmlNames.XML) fail("The xml prefix cannot be rebound")
                    if (v.isEmpty()) fail("Empty namespace name for prefix $p")
                }
                if (v == XmlNames.XMLNS || (v == XmlNames.XML && p != "xml")) fail("Reserved namespace name bound to '$p'")
                if (inner === scope) inner = HashMap(scope)
                (inner as HashMap)[p] = v
            }
            val (prefix, local) = split(qname)
            val ns = if (prefix != null) resolve(inner, prefix) else inner[""]?.takeIf { it.isNotEmpty() }
            val el = DomElement(prefix, local, ns)
            val seen = HashSet<String>()
            for ((an, v, specified) in all) {
                val attr = when {
                    an == "xmlns" -> DomAttr(null, "xmlns", XmlNames.XMLNS, v, specified)
                    an.startsWith("xmlns:") -> DomAttr("xmlns", an.substring(6), XmlNames.XMLNS, v, specified)
                    else -> {
                        val (ap, al) = split(an)
                        val ans = if (ap != null) resolve(inner, ap) else null
                        if (!seen.add("{" + (ans ?: "") + "}" + al)) fail("Duplicate attribute {$ans}$al")
                        DomAttr(ap, al, ans, v, specified)
                    }
                }
                el.attributeList.add(attr)
            }
            parent.append(el)
            if (peek("/>")) { pos += 2; return }
            pos++
            content(el, inner, entityTop = false)
            expect("</")
            val end = name()
            if (end != qname) fail("End tag </$end> does not match <$qname>")
            skipSpace()
            expect(">")
        }

        fun checkNcName(n: String) {
            if (n.isEmpty() || n.contains(':')) fail("Bad namespace prefix '$n'")
        }

        /** Prefix and local name; a name starting with a colon has no prefix, as the JDK parser reads it. */
        fun split(qname: String): Pair<String?, String> {
            val i = qname.indexOf(':')
            if (i <= 0) return null to qname
            if (i == qname.length - 1 || qname.indexOf(':', i + 1) >= 0) fail("Bad qualified name '$qname'")
            return qname.substring(0, i) to qname.substring(i + 1)
        }

        fun codePointAt(t: String, i: Int): Int {
            val c = t[i]
            if (c.isHighSurrogate() && i + 1 < t.length && t[i + 1].isLowSurrogate()) return 0x10000 + ((c.code - 0xD800) shl 10) + (t[i + 1].code - 0xDC00)
            return c.code
        }

        fun resolve(scope: Map<String, String>, prefix: String): String = when (prefix) {
            "xml" -> XmlNames.XML
            "xmlns" -> fail("The xmlns prefix cannot be used on names")
            else -> scope[prefix]?.takeIf { it.isNotEmpty() } ?: fail("Undeclared namespace prefix '$prefix'")
        }

        /**
         * Content up to the end tag of [parent] (left for the caller), or, at the top level of an entity's text
         * ([entityTop]), to its end.
         */
        fun content(parent: DomParent, scope: Map<String, String>, entityTop: Boolean = inEntity) {
            val text = StringBuilder()
            fun flush() {
                if (text.isNotEmpty()) {
                    val last = parent.childList.lastOrNull()
                    if (last is DomText && !last.cdata) last.appendText(text)
                    else parent.append(DomText(text.toString()))
                    text.clear()
                }
            }
            while (true) {
                if (eof()) {
                    if (entityTop) { flush(); return }
                    fail("Unclosed element")
                }
                val c = s[pos]
                if (c == '<') {
                    when {
                        peek("</") -> {
                            if (entityTop) fail("End tag inside an entity that did not start the element")
                            flush()
                            return
                        }
                        peek("<!--") -> { flush(); comment(parent) }
                        peek("<![CDATA[") -> {
                            flush()
                            val end = s.indexOf("]]>", pos + 9)
                            if (end < 0) fail("Unterminated CDATA section")
                            parent.append(DomText(s.substring(pos + 9, end), cdata = true))
                            pos = end + 3
                        }
                        peek("<?") -> { flush(); pi(parent) }
                        peek("<!") -> fail("Markup declaration inside content")
                        else -> { flush(); element(parent, scope) }
                    }
                } else if (c == '&') {
                    val semi = s.indexOf(';', pos)
                    if (semi < 0) fail("Unterminated reference")
                    val ref = s.substring(pos + 1, semi)
                    pos = semi + 1
                    if (ref.startsWith("#")) { text.append(charRef(ref)); continue }
                    PREDEFINED[ref]?.let { text.append(it); continue }
                    checkName(ref)
                    val e = dtd.general[ref] ?: undeclared(ref) ?: continue
                    if (e.unparsed) fail("Reference to the unparsed entity &$ref;")
                    if (e.external) continue
                    countExpansion(ref, e.value!!.length)
                    flush()
                    if (dtd.open.size >= MAX_ENTITY_DEPTH) fail("Entities nested deeper than $MAX_ENTITY_DEPTH")
                    dtd.open.add(ref)
                    Parser(e.value!!, dtd, inEntity = true).content(parent, scope)
                    dtd.open.remove(ref)
                } else {
                    val start = pos
                    while (pos < s.length && s[pos] != '<' && s[pos] != '&') pos++
                    val chunk = s.substring(start, pos)
                    if (chunk.contains("]]>")) fail("']]>' in character data")
                    text.append(chunk)
                }
            }
        }
    }

    private val ROOT_SCOPE: Map<String, String> = emptyMap()

    private val PREDEFINED = mapOf("lt" to "<", "gt" to ">", "amp" to "&", "apos" to "'", "quot" to "\"")

    private val ATT_TYPES = setOf("CDATA", "ID", "IDREF", "IDREFS", "ENTITY", "ENTITIES", "NMTOKEN", "NMTOKENS")
}
