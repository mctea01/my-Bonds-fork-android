package diw.wallet.core.document.c2pa

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.c2pa.C2paBytes as B
import kotlin.io.encoding.Base64

/**
 * The text containers of C2PA 2.5 Appendix A: HTML (A.7), TTML (A.3.4), structured text with a manifest block in a
 * comment or front matter (A.9) and unstructured text with a wrapper of Unicode variation selectors (A.8). Text is
 * handled as one character per byte (ISO-8859-1), so character offsets are byte offsets and every byte outside the
 * manifest is kept; the markup C2PA needs is ASCII.
 */
internal object C2paText {
    fun text(b: ByteArray): String = C2paContainers.Svg.text(b)
    fun bytes(s: String): ByteArray = C2paContainers.Svg.bytes(s)

    const val DATA_URI = "data:application/c2pa;base64,"

    /** The store of a data: URI of media type application/c2pa in base64, or null for anything else. */
    fun dataUri(ref: String): ByteArray? {
        if (!ref.startsWith("data:", ignoreCase = true)) return null
        val comma = ref.indexOf(',')
        if (comma < 0) return null
        val params = ref.substring(5, comma).split(';').map { it.trim().lowercase() }
        if (params.firstOrNull() != "application/c2pa" || "base64" !in params.drop(1)) return null
        return runCatching { Base64.Default.decode(ref.substring(comma + 1).filterNot { it.isWhitespace() }) }.getOrNull()
    }

    /** A reference that names an external manifest store (a URI with a scheme), not a data: URI. */
    fun isUri(ref: String): Boolean {
        val colon = ref.indexOf(':')
        if (colon <= 0 || ref.startsWith("data:", ignoreCase = true)) return false
        return ref[0].isLetter() && ref.substring(0, colon).all { it.isLetterOrDigit() || it == '+' || it == '-' || it == '.' }
    }

    /** True when [b] has no NUL byte and decodes as UTF-8. */
    fun isUtf8(b: ByteArray): Boolean = b.none { it == 0.toByte() } && runCatching { b.decodeToString(throwOnInvalidSequence = true) }.isSuccess

    /** True when [b] has a CR that does not start a CRLF. */
    fun bareCr(b: ByteArray): Boolean = b.indices.any { b[it] == 0x0D.toByte() && b.getOrNull(it + 1) != 0x0A.toByte() }

    /** The line ending of [t]: CRLF when its first line ends so, else LF. */
    fun eol(t: String): String = t.indexOf('\n').let { if (it > 0 && t[it - 1] == '\r') "\r\n" else "\n" }

    // ---------------------------------------------------------------- HTML (A.7)

    internal object Html {
        private const val TYPE = "application/c2pa"
        private val RAW = setOf("script", "style", "title", "textarea", "noscript", "template")

        /** ASCII whitespace as HTML tokenization defines it (tab, LF, FF, CR, space); not U+000B or other spaces. */
        private fun Char.htmlSpace(): Boolean = this == ' ' || this == '\t' || this == '\n' || this == '\u000C' || this == '\r'

        fun isHtml(b: ByteArray): Boolean {
            val t = text(b.copyOfRange(0, minOf(b.size, 4096)))
            var i = if (t.startsWith("\u00EF\u00BB\u00BF")) 3 else 0
            while (true) {
                while (i < t.length && t[i].htmlSpace()) i++
                if (!t.startsWith("<!--", i)) break
                i = t.indexOf("-->", i).takeIf { it >= 0 }?.plus(3) ?: return false
            }
            val head = t.substring(i, minOf(t.length, i + 15)).lowercase()
            return (head.startsWith("<!doctype html") && head.getOrNull(14)?.let { it.htmlSpace() || it == '>' } != false) ||
                (head.startsWith("<html") && head.getOrNull(5)?.let { it.htmlSpace() || it == '>' } != false)
        }

        /** A C2PA element of the head: the script with the store, or a link to an external store. */
        class Hit(val start: Int, val end: Int, val content: IntRange?, val href: String?)

        /** The C2PA elements of the head, and where a new script element goes (after the head, html or doctype tag). */
        class Scan(val hits: List<Hit>, val insertAt: Int)

        /** The attributes of a start tag from [from] to [to] (names in lower case; values quoted or not). */
        fun attributes(t: String, from: Int, to: Int): Map<String, String> {
            val out = HashMap<String, String>()
            var k = from
            while (k < to) {
                while (k < to && (t[k].htmlSpace() || t[k] == '/')) k++
                val ns = k
                while (k < to && !t[k].htmlSpace() && t[k] != '=' && t[k] != '>' && t[k] != '/') k++
                if (k == ns) { k++; continue }
                val name = t.substring(ns, k).lowercase()
                while (k < to && t[k].htmlSpace()) k++
                if (k >= to || t[k] != '=') { out.putIfAbsent(name, ""); continue }
                k++
                while (k < to && t[k].htmlSpace()) k++
                val value: String
                if (k < to && (t[k] == '"' || t[k] == '\'')) {
                    val q = t[k]
                    val close = t.indexOf(q, k + 1).takeIf { it in 0 until to } ?: to
                    value = t.substring(k + 1, close)
                    k = close + 1
                } else {
                    val vs = k
                    while (k < to && !t[k].htmlSpace() && t[k] != '>') k++
                    value = t.substring(vs, k)
                }
                out.putIfAbsent(name, value)
            }
            return out
        }

        private fun tagEnd(t: String, from: Int): Int? {
            var q: Char? = null
            for (k in from until t.length) {
                val c = t[k]
                if (q != null) { if (c == q) q = null; continue }
                if (c == '"' || c == '\'') q = c else if (c == '>') return k + 1
            }
            return null
        }

        /**
         * The end tag of raw text element [name] from [from]: its name must end there (whitespace, '/' or '>'), so
         * text such as "</scriptx>" does not close the element (HTML tokenization of RAWTEXT and script data).
         */
        private fun closeTag(lower: String, name: String, from: Int): Int? {
            var k = from
            while (true) {
                val c = lower.indexOf("</$name", k).takeIf { it >= 0 } ?: return null
                val after = c + 2 + name.length
                if (after >= lower.length) return null
                val ch = lower[after]
                if (ch == '>' || ch == '/' || ch.htmlSpace()) return c
                k = after
            }
        }

        /** Scans the document up to the end of its head (the head end tag, or the body start tag). */
        fun scan(t: String): Scan {
            val hits = ArrayList<Hit>()
            var insertAt = -1
            var htmlEnd = -1
            var doctypeEnd = -1
            var i = 0
            val lower = t.lowercase()
            while (true) {
                i = t.indexOf('<', i)
                if (i < 0 || i + 1 >= t.length) break
                when {
                    t.startsWith("<!--", i) -> { i = t.indexOf("-->", i + 4).takeIf { it >= 0 }?.plus(3) ?: break; continue }
                    t.startsWith("<!", i) || t.startsWith("<?", i) -> {
                        val e = t.indexOf('>', i).takeIf { it >= 0 }?.plus(1) ?: break
                        if (lower.startsWith("<!doctype", i)) doctypeEnd = e
                        i = e
                        continue
                    }
                    t[i + 1] == '/' -> {
                        if (lower.startsWith("</head", i) || lower.startsWith("</html", i)) break
                        i += 2
                        continue
                    }
                    !t[i + 1].isLetter() -> { i++; continue }
                }
                var n = i + 1
                while (n < t.length && !t[n].htmlSpace() && t[n] != '>' && t[n] != '/') n++
                val name = lower.substring(i + 1, n)
                val end = tagEnd(t, n) ?: break
                if (name == "body") break
                val attrs = attributes(t, n, end - 1)
                when (name) {
                    "head" -> if (insertAt < 0) insertAt = end
                    "html" -> if (htmlEnd < 0) htmlEnd = end
                    "link" -> if (attrs["rel"].orEmpty().lowercase().split(' ', '\t', '\n', '\r', '\u000C').contains("c2pa-manifest")) {
                        hits += Hit(i, end, null, attrs["href"].orEmpty().trim { it.htmlSpace() })
                    }
                }
                if (name in RAW) {
                    val close = closeTag(lower, name, end) ?: break
                    val closeEnd = t.indexOf('>', close).takeIf { it >= 0 }?.plus(1) ?: break
                    if (name == "script" && attrs["type"]?.trim { it.htmlSpace() }?.lowercase() == TYPE) hits += Hit(i, closeEnd, end until close, null)
                    i = closeEnd
                    continue
                }
                i = end
            }
            val at = when {
                insertAt >= 0 -> insertAt
                htmlEnd >= 0 -> htmlEnd
                doctypeEnd >= 0 -> doctypeEnd
                else -> 0
            }
            return Scan(hits, at)
        }

        private fun single(b: ByteArray): Pair<String, Hit>? {
            val t = text(b)
            return scan(t).hits.singleOrNull()?.let { t to it }
        }

        fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
            val (t, hit) = single(b) ?: return null
            val content = hit.content ?: return null
            val jumbf = Base64.Default.decode(t.substring(content.first, content.last + 1).filterNot { it.isWhitespace() })
            return jumbf to C2paRange(hit.start.toLong(), (hit.end - hit.start).toLong())
        }

        fun reference(b: ByteArray): String? = single(b)?.second?.href?.takeIf { it.isNotEmpty() }

        fun strip(b: ByteArray): ByteArray {
            var t = text(b)
            for (h in scan(t).hits.filter { it.content != null }.sortedByDescending { it.start }) t = t.removeRange(h.start, h.end)
            return bytes(t)
        }

        fun embed(base: ByteArray, store: ByteArray): C2paLayout {
            val t = text(base)
            val at = scan(t).insertAt
            val element = "<script type=\"$TYPE\">" + Base64.Default.encode(store) + "</script>"
            return C2paLayout(bytes(t.substring(0, at) + element + t.substring(at)), C2paRange(at.toLong(), element.length.toLong()))
        }
    }

    // ---------------------------------------------------------------- TTML (A.3.4)

    internal object Ttml {
        const val NS = "http://www.w3.org/ns/ttml"

        private fun local(name: String) = name.substringAfter(':')
        private fun prefix(name: String) = if (name.contains(':')) name.substringBefore(':') + ":" else ""

        fun isTtml(b: ByteArray): Boolean {
            val t = text(b.copyOfRange(0, minOf(b.size, 8192)))
            val root = C2paContainers.Svg.tags(t).firstOrNull { !it.closing } ?: return false
            if (local(root.name) != "tt") return false
            val decl = C2paContainers.Svg.declarations(t, root)
            return decl[prefix(root.name).removeSuffix(":")] == NS
        }

        /** The manifest elements at /tt/head/metadata/c2pa:manifest: (element start, end, text start, text end). */
        private fun elements(t: String): List<IntArray> {
            val tags = C2paContainers.Svg.tags(t)
            val stack = ArrayList<Pair<String, Map<String, String>>>()
            fun resolve(p: String): String? = stack.asReversed().firstNotNullOfOrNull { it.second[p] }
            val out = ArrayList<IntArray>()
            for ((i, tag) in tags.withIndex()) {
                if (tag.closing) { if (stack.isNotEmpty()) stack.removeAt(stack.lastIndex); continue }
                val path = stack.map { local(it.first) }
                stack.add(tag.name to C2paContainers.Svg.declarations(t, tag))
                val p = tag.name.substringBefore(':', "")
                val uri = resolve(p)
                val manifest = local(tag.name) == "manifest" && (uri == C2paContainers.Svg.NS || (uri == null && p == "c2pa"))
                if (tag.empty) { stack.removeAt(stack.lastIndex); continue }
                if (!manifest || path != listOf("tt", "head", "metadata")) continue
                val close = tags.subList(i + 1, tags.size).firstOrNull { it.closing && it.name == tag.name } ?: continue
                out.add(intArrayOf(tag.start, close.end, tag.end, close.start))
            }
            return out
        }

        fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
            val t = text(b)
            val el = elements(t).singleOrNull() ?: return null
            val jumbf = Base64.Default.decode(t.substring(el[2], el[3]).filterNot { it.isWhitespace() })
            return jumbf to C2paRange(el[0].toLong(), (el[1] - el[0]).toLong())
        }

        fun cannotEmbed(b: ByteArray): String? {
            val t = text(b)
            val root = C2paContainers.Svg.tags(t).firstOrNull { !it.closing }
            if (root == null || local(root.name) != "tt" || root.empty) return ct("core_c2pa_sidecar_ttml_root")
            val c2pa = C2paContainers.Svg.declarations(t, root)["c2pa"]
            return if (c2pa != null && c2pa != C2paContainers.Svg.NS) ct("core_c2pa_sidecar_ttml_prefix") else null
        }

        fun strip(b: ByteArray): ByteArray {
            var t = text(b)
            val found = elements(t)
            if (found.isEmpty()) return b
            for (el in found.sortedByDescending { it[0] }) t = t.removeRange(el[0], el[1])
            // A metadata element, and then a head element, left empty go too.
            for (name in listOf("metadata", "head")) {
                val tags = C2paContainers.Svg.tags(t)
                val k = tags.indexOfFirst { !it.closing && !it.empty && local(it.name) == name }
                if (k >= 0 && tags.getOrNull(k + 1)?.let { it.closing && it.name == tags[k].name && it.start == tags[k].end } == true) {
                    t = t.removeRange(tags[k].start, tags[k + 1].end)
                }
            }
            return bytes(t)
        }

        fun embed(base: ByteArray, store: ByteArray): C2paLayout {
            cannotEmbed(base)?.let { C2paContainers.fail(it) }
            var t = text(base)
            var root = C2paContainers.Svg.tags(t).first { !it.closing }
            if (C2paContainers.Svg.declarations(t, root)["c2pa"] == null) {
                val at = root.end - 1
                t = t.substring(0, at) + " xmlns:c2pa=\"${C2paContainers.Svg.NS}\"" + t.substring(at)
            }
            val tags = C2paContainers.Svg.tags(t)
            root = tags.first { !it.closing }
            val p = prefix(root.name)
            val element = "<c2pa:manifest>" + Base64.Default.encode(store) + "</c2pa:manifest>"
            // Direct children of the root (depth 1) and of the head (depth 2).
            var head: C2paContainers.Svg.Tag? = null
            var metadata: C2paContainers.Svg.Tag? = null
            val stack = ArrayList<C2paContainers.Svg.Tag>()
            for (tag in tags) {
                if (tag.closing) { if (stack.isNotEmpty()) stack.removeAt(stack.lastIndex); continue }
                if (stack.size == 1 && head == null && local(tag.name) == "head") head = tag
                else if (stack.size == 2 && stack[1] === head && metadata == null && local(tag.name) == "metadata") metadata = tag
                if (!tag.empty) stack.add(tag)
            }
            fun open(n: String) = "<$n>"
            fun close(n: String) = "</$n>"
            val (at, cut, insert, offset) = when {
                metadata != null && !metadata.empty -> Quad(metadata.end, 0, element, 0)
                metadata != null -> {
                    val open = open(metadata.name)
                    Quad(metadata.start, metadata.end - metadata.start, open + element + close(metadata.name), open.length)
                }
                head != null && !head.empty -> {
                    val m = prefix(head.name) + "metadata"
                    Quad(head.end, 0, open(m) + element + close(m), open(m).length)
                }
                head != null -> {
                    val m = prefix(head.name) + "metadata"
                    val h = open(head.name) + open(m)
                    Quad(head.start, head.end - head.start, h + element + close(m) + close(head.name), h.length)
                }
                else -> {
                    val h = open("${p}head") + open("${p}metadata")
                    Quad(root.end, 0, h + element + close("${p}metadata") + close("${p}head"), h.length)
                }
            }
            val out = t.substring(0, at) + insert + t.substring(at + cut)
            return C2paLayout(bytes(out), C2paRange((at + offset).toLong(), element.length.toLong()))
        }

        private data class Quad(val at: Int, val cut: Int, val insert: String, val offset: Int)
    }

    // ---------------------------------------------------------------- structured text (A.9)

    internal object Structured {
        const val BEGIN = "-----BEGIN C2PA MANIFEST-----"
        const val END = "-----END C2PA MANIFEST-----"

        /** A comment syntax for the single-line form: prefix and optional suffix. */
        class Style(val prefix: String, val suffix: String? = null)

        private val HASH = Style("#")
        private val SLASH = Style("//")
        private val BLOCK = Style("/*", "*/")
        private val XML = Style("<!--", "-->")
        private val DASH = Style("--")
        private val PERCENT = Style("%")
        private val SEMI = Style(";")
        private val NOTE = Style("NOTE")

        /** Media types whose text has no comment syntax or front matter, which take a sidecar instead. */
        val NO_SYNTAX = setOf("text/csv", "text/tab-separated-values", "application/json", "text/json")

        /** The comment syntax of a media type, or null when it has none known. */
        fun style(mediaType: String?): Style? {
            val m = mediaType?.substringBefore(';')?.trim()?.lowercase() ?: return null
            return when (m) {
                "text/x-python", "text/x-script.python", "application/x-sh", "text/x-shellscript", "application/yaml", "application/x-yaml",
                "text/yaml", "text/x-yaml", "application/toml", "text/x-toml", "text/x-ruby", "text/x-perl", "text/x-r",
                "text/x-dockerfile", "text/x-makefile", "text/x-properties", "text/x-powershell", "text/x-nim", "text/x-julia",
                "text/x-elixir", "text/x-cmake", "text/x-tcl", "text/x-coffeescript" -> HASH
                "text/javascript", "application/javascript", "application/x-javascript", "application/typescript", "text/x-typescript",
                "text/x-java", "text/x-java-source", "text/x-kotlin", "text/x-c", "text/x-csrc", "text/x-chdr", "text/x-c++",
                "text/x-c++src", "text/x-c++hdr", "text/x-csharp", "text/x-go", "text/x-rust", "text/rust", "text/x-swift",
                "text/x-scala", "text/x-dart", "text/x-groovy", "text/x-objectivec", "text/x-php", "application/x-httpd-php",
                "text/x-protobuf", "text/x-asciidoc", "text/x-zig", "text/x-solidity" -> SLASH
                "text/css", "text/x-scss", "text/x-less" -> BLOCK
                "text/markdown", "text/x-markdown", "application/xml", "text/xml", "application/rss+xml", "application/atom+xml",
                "application/xhtml+xml", "application/mathml+xml", "application/xslt+xml", "text/x-vue", "text/x-svelte" -> XML
                "application/sql", "text/x-sql", "text/x-lua", "text/x-haskell", "text/x-ada", "text/x-elm" -> DASH
                "application/x-tex", "text/x-tex", "application/x-latex", "text/x-matlab", "application/postscript", "text/x-erlang" -> PERCENT
                "text/x-ini", "text/x-lisp", "text/x-clojure", "text/x-scheme", "text/x-asm" -> SEMI
                "text/vtt" -> NOTE
                else -> if (m.endsWith("+xml") && m != "image/svg+xml" && m != "application/ttml+xml") XML else null
            }
        }

        /**
         * The manifest block: its reference, the start and end (after its line ending) of its lines, and where the
         * delimiters start and end. [wellFormed] is false when the rest of those lines is not just a comment introducer
         * and its terminator: then only the delimiters are the block, and the data hash exclusion of the whole lines no
         * longer matches it, since excluding them would leave content outside the comment unhashed.
         */
        class Block(val reference: String, val lineStart: Int, val lineEnd: Int, val begin: Int, val afterEnd: Int, val wellFormed: Boolean)

        /** Comment introducers of A.9.4.1 and the terminator each needs (empty: none, or the front matter form). */
        private val DELIMITERS = mapOf("" to "", "#" to "", "//" to "", "--" to "", "%" to "", ";" to "", "NOTE" to "", "/*" to "*/", "/*!" to "*/", "<!--" to "-->")

        /**
         * The manifest block of [t]. With [strict], the line counts as a comment only when its introducer is one the
         * format allows ([introducers]: by [mediaType], else by content); otherwise any introducer of A.9.4.1 does
         * (finding and removing a block).
         */
        fun block(t: String, mediaType: String? = null, strict: Boolean = false): Block? {
            val begin = t.indexOf(BEGIN).takeIf { it >= 0 } ?: return null
            val afterBegin = begin + BEGIN.length
            val end = t.indexOf(END, afterBegin).takeIf { it >= 0 } ?: return null
            val afterEnd = end + END.length
            if (t.indexOf(BEGIN, afterEnd) >= 0) return null
            val reference = t.substring(afterBegin, end).trim(' ', '\t', '\n', '\r')
            if (reference.isEmpty()) return null
            // A UTF-8 byte order mark stays first in the file, before the block's line.
            val lineStart = t.lastIndexOf('\n', begin - 1).let { if (begin == 0) 0 else it + 1 }.let { if (it == 0 && begin >= 3 && t.startsWith(BOM)) 3 else it }
            val lineEnd = t.indexOf('\n', afterEnd).let { if (it < 0) t.length else it + 1 }
            val before = t.substring(lineStart, begin).trim(' ', '\t')
            val after = t.substring(afterEnd, lineEnd).trim(' ', '\t', '\r', '\n')
            val allowed = if (strict) introducers(t, mediaType, begin) else DELIMITERS.keys
            val wellFormed = before in allowed && DELIMITERS[before] == after && reference.none { it.isWhitespace() }
            return Block(reference, lineStart, lineEnd, begin, afterEnd, wellFormed)
        }

        /** The exclusion of a block (A.9.5.1): at the start, at the end (with the line ending before it), or in between. */
        fun region(t: String, blk: Block): C2paRange {
            val len = t.length
            return when {
                !blk.wellFormed -> C2paRange(blk.begin.toLong(), (blk.afterEnd - blk.begin).toLong())
                blk.lineStart == 0 -> C2paRange(0, blk.lineEnd.toLong())
                blk.lineStart == 3 && t.startsWith(BOM) -> C2paRange(3, (blk.lineEnd - 3).toLong())
                blk.lineEnd == len -> {
                    var s = blk.lineStart - 1
                    if (s > 0 && t[s - 1] == '\r') s--
                    C2paRange(s.toLong(), (len - s).toLong())
                }
                else -> C2paRange(blk.lineStart.toLong(), (blk.lineEnd - blk.lineStart).toLong())
            }
        }

        fun has(b: ByteArray): Boolean = B.indexOf(b, BEGIN.encodeToByteArray()) >= 0 && B.indexOf(b, END.encodeToByteArray()) >= 0

        /**
         * The comment introducers the format of [t] allows for a block at [begin] (A.9.4.1): those of the media type's
         * comment syntax, else of the content (XML declaration, WebVTT header); the bare form only inside YAML or TOML
         * front matter. Empty when the format is unknown: a line in another language's comment syntax may be code.
         */
        private fun introducers(t: String, mediaType: String?, begin: Int): Set<String> {
            val out = HashSet<String>()
            frontMatterBody(t)?.let { if (begin in it) out += "" }
            out += when (style(mediaType) ?: contentStyle(t)) {
                HASH -> setOf("#")
                SLASH -> setOf("//", "/*", "/*!")
                BLOCK -> setOf("/*", "/*!")
                XML -> setOf("<!--")
                DASH -> setOf("--")
                PERCENT -> setOf("%")
                SEMI -> setOf(";")
                NOTE -> setOf("NOTE")
                else -> emptySet()
            }
            if (isPhp(mediaType)) out += "#"
            return out
        }

        /** The manifest store and its exclusion; [mediaType] (from the file name) decides the comment syntax. */
        fun locate(b: ByteArray, mediaType: String? = null): Pair<ByteArray, C2paRange>? {
            val t = text(b)
            val blk = block(t, mediaType, strict = true) ?: return null
            val jumbf = dataUri(blk.reference) ?: return null
            return jumbf to region(t, blk)
        }

        fun reference(b: ByteArray): String? = block(text(b))?.reference?.takeIf { isUri(it) }

        fun cannotEmbed(b: ByteArray, mediaType: String?): String? = when {
            bareCr(b) -> ct("core_c2pa_sidecar_text_cr")
            b.any { it == 0.toByte() } -> ct("core_c2pa_sidecar_text_encoding")
            isPhp(mediaType) && frontMatter(text(b)) == null && phpOpen(text(b)) == null -> ct("core_c2pa_sidecar_text_php")
            styleFor(b, mediaType) == null && frontMatter(text(b)) == null -> ct("core_c2pa_sidecar_text_syntax", mediaType ?: "text")
            else -> null
        }

        /** The comment syntax for [b]: by its media type, or XML comments for a file that starts with an XML declaration. */
        private fun styleFor(b: ByteArray, mediaType: String?): Style? = style(mediaType) ?: contentStyle(text(b))

        /** XML comments after an XML declaration, NOTE blocks after a WebVTT header (a byte order mark may come first). */
        private fun contentStyle(t: String): Style? = when {
            t.startsWith("<?xml") || t.startsWith("$BOM<?xml") -> XML
            isVtt(t) -> NOTE
            else -> null
        }

        private fun isVtt(t: String) = t.startsWith("WEBVTT") || t.startsWith("${BOM}WEBVTT")

        private fun isPhp(mediaType: String?) =
            mediaType?.substringBefore(';')?.trim()?.lowercase() in setOf("text/x-php", "application/x-httpd-php", "application/x-php")

        /**
         * The end of a first line that is only the PHP opening tag, or null. Text before the opening tag is output, not
         * a comment, so a PHP file takes the block on the line after it (a required header line, A.9.4.1).
         */
        private fun phpOpen(t: String): Int? =
            Regex("^(?:\u00EF\u00BB\u00BF)?<\\?php[ \t]*\r?\n").find(t)?.range?.let { it.last + 1 }

        /** Where the content of a YAML or TOML front matter lies: after the opening fence line, before the closing one. */
        private fun frontMatterBody(t: String): IntRange? {
            val open = frontMatter(t) ?: return null
            val close = Regex("(?m)^" + Regex.escape(t.substring(0, 3)) + "\r?$").find(t, open) ?: return null
            return open until close.range.first
        }

        /** The end of the opening fence line of a YAML (---) or TOML (+++) front matter, or null. */
        private fun frontMatter(t: String): Int? {
            for (fence in listOf("---", "+++")) {
                if (!t.startsWith(fence)) continue
                val nl = t.indexOf('\n')
                if (nl < 0 || t.substring(fence.length, nl).trimEnd('\r').isNotEmpty()) continue
                // The closing fence must exist for this to be front matter.
                if (Regex("(?m)^" + Regex.escape(fence) + "\r?$").find(t, nl + 1) != null) return nl + 1
            }
            return null
        }

        fun strip(b: ByteArray): ByteArray {
            val t = text(b)
            val blk = block(t) ?: return b
            val r = region(t, blk)
            var out = t.removeRange(r.start.toInt(), r.end.toInt())
            // WebVTT: the blank line that separated the NOTE block goes with it.
            if (isVtt(t) && r.start > 0 && r.end < t.length) {
                val s = r.start.toInt()
                if (out.startsWith("\r\n", s)) out = out.removeRange(s, s + 2) else if (out.startsWith("\n", s)) out = out.removeRange(s, s + 1)
            }
            return bytes(out)
        }

        fun embed(base: ByteArray, store: ByteArray, mediaType: String?): C2paLayout {
            cannotEmbed(base, mediaType)?.let { C2paContainers.fail(it) }
            val t = text(base)
            val e = eol(t)
            val ref = DATA_URI + Base64.Default.encode(store)
            frontMatter(t)?.let { at ->
                val block = BEGIN + e + ref + e + END + e
                return C2paLayout(bytes(t.substring(0, at) + block + t.substring(at)), C2paRange(at.toLong(), block.length.toLong()))
            }
            val style = styleFor(base, mediaType) ?: C2paContainers.fail(ct("core_c2pa_sidecar_text_syntax", mediaType ?: "text"))
            val line = listOfNotNull(style.prefix, BEGIN, ref, END, style.suffix).joinToString(" ")
            if (t.isEmpty()) return C2paLayout(bytes(line), C2paRange(0, line.length.toLong()))
            fun atEnd(): C2paLayout {
                val sep = if (t.endsWith("\n")) "" else e
                val out = t + sep + line
                val start = if (sep.isEmpty()) t.length - (if (t.endsWith("\r\n")) 2 else 1) else t.length
                return C2paLayout(bytes(out), C2paRange(start.toLong(), (out.length - start).toLong()))
            }
            fun after(at: Int, extra: String): C2paLayout {
                val ins = line + e + extra
                return C2paLayout(bytes(t.substring(0, at) + ins + t.substring(at)), C2paRange(at.toLong(), (line.length + e.length).toLong()))
            }
            if (isPhp(mediaType)) return after(phpOpen(t) ?: C2paContainers.fail(ct("core_c2pa_sidecar_text_php")), "")
            return when {
                t.startsWith("#!") || codingDeclared(t) -> atEnd()
                t.startsWith("<?xml") || t.startsWith("\u00EF\u00BB\u00BF<?xml") -> {
                    val close = t.indexOf("?>")
                    val nl = t.indexOf('\n')
                    if (close >= 0 && nl > close && t.substring(close + 2, nl).trimEnd('\r').isEmpty()) after(nl + 1, "") else atEnd()
                }
                isVtt(t) -> {
                    // After the header block and the blank line that ends it, as a NOTE block of its own.
                    val m = Regex("\r?\n\r?\n").find(t) ?: return atEnd()
                    if (m.range.last + 1 >= t.length) atEnd() else after(m.range.last + 1, e)
                }
                // After a UTF-8 byte order mark, which must stay first.
                else -> after(if (t.startsWith(BOM)) 3 else 0, "")
            }
        }

        /** The UTF-8 byte order mark as the text of [text] (ISO 8859-1) shows it. */
        private const val BOM = "\u00EF\u00BB\u00BF"

        private val CODING = Regex("^[ \\t\\u000C]*#.*?coding[=:]")

        /**
         * An encoding declaration in the first or second line (Python PEP 263, Ruby magic comments), which a line
         * inserted before it would move out of the place the interpreter reads.
         */
        private fun codingDeclared(t: String): Boolean = t.split('\n', limit = 3).take(2).any { CODING.containsMatchIn(it) }
    }

    // ---------------------------------------------------------------- unstructured text (A.8)

    internal object Unstructured {
        private val MAGIC = byteArrayOf(0x43, 0x32, 0x50, 0x41, 0x54, 0x58, 0x54, 0x00)
        private const val HEADER = 13

        /** U+FEFF followed by the variation selector of 'C', the first byte of the magic. */
        private val MARK = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte(), 0xF3.toByte(), 0xA0.toByte(), 0x84.toByte(), 0xB3.toByte())

        fun has(b: ByteArray): Boolean = B.indexOf(b, MARK) >= 0

        /** The byte a variation selector at [i] encodes and its UTF-8 length, or null. */
        private fun selector(b: ByteArray, i: Int): Pair<Int, Int>? {
            if (i + 3 <= b.size && B.u8(b, i) == 0xEF && B.u8(b, i + 1) == 0xB8 && B.u8(b, i + 2) in 0x80..0x8F) return (B.u8(b, i + 2) - 0x80) to 3
            if (i + 4 <= b.size && B.u8(b, i) == 0xF3 && B.u8(b, i + 1) == 0xA0 && B.u8(b, i + 2) in 0x84..0x87 && B.u8(b, i + 3) in 0x80..0xBF) {
                val cp = 0xE0000 or ((B.u8(b, i + 2) and 0x3F) shl 6) or (B.u8(b, i + 3) and 0x3F)
                if (cp in 0xE0100..0xE01EF) return (cp - 0xE0100 + 16) to 4
            }
            return null
        }

        /** The valid wrappers of [b]: (start of U+FEFF, end of the selectors, store). */
        fun wrappers(b: ByteArray): List<Triple<Int, Int, ByteArray>> {
            val out = ArrayList<Triple<Int, Int, ByteArray>>()
            var i = 0
            while (true) {
                i = B.indexOf(b, MARK, i)
                if (i < 0) break
                var k = i + 3
                val decoded = ArrayList<Byte>()
                while (true) {
                    val s = selector(b, k) ?: break
                    decoded.add(s.first.toByte())
                    k += s.second
                }
                val d = decoded.toByteArray()
                if (d.size >= HEADER && d.copyOfRange(0, 8).contentEquals(MAGIC) && B.u8(d, 8) == 1) {
                    val len = B.u32(d, 9)
                    if (d.size - HEADER >= len) out.add(Triple(i, k, d.copyOfRange(HEADER, HEADER + len.toInt())))
                }
                i = maxOf(k, i + 3)
            }
            return out
        }

        fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
            val w = wrappers(b).singleOrNull() ?: return null
            return w.third to C2paRange(w.first.toLong(), (w.second - w.first).toLong())
        }

        fun cannotEmbed(b: ByteArray): String? = if (!isUtf8(b)) ct("core_c2pa_sidecar_text_encoding") else null

        fun strip(b: ByteArray): ByteArray {
            var out = b
            for (w in wrappers(b).sortedByDescending { it.first }) out = B.splice(out, w.first, w.second - w.first, ByteArray(0))
            return out
        }

        private fun encode(bytes: ByteArray): ByteArray {
            val out = ArrayList<ByteArray>(bytes.size)
            for (x in bytes) {
                val v = x.toInt() and 0xFF
                out += if (v < 16) byteArrayOf(0xEF.toByte(), 0xB8.toByte(), (0x80 + v).toByte())
                else {
                    val cp = 0xE0100 + v - 16
                    byteArrayOf(0xF3.toByte(), 0xA0.toByte(), (0x80 or ((cp shr 6) and 0x3F)).toByte(), (0x80 or (cp and 0x3F)).toByte())
                }
            }
            return C2paCbor.concat(out)
        }

        /** The wrapper of [store] at its deterministic length E = 3 + (13 + M) * 4 + 6 (A.8.5). */
        fun wrapper(store: ByteArray): ByteArray {
            val target = 3 + (HEADER + store.size) * 4 + 6
            val raw = MAGIC + byteArrayOf(1) + B.be32(store.size.toLong()) + store
            val actual = 3 + raw.sumOf { if ((it.toInt() and 0xFF) < 16) 3 else 4 }
            val gap = target - actual
            val fours = gap % 3
            val threes = (gap - 4 * fours) / 3
            if (gap < 0 || threes < 0) C2paContainers.fail("text wrapper padding")
            val out = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) + encode(raw + ByteArray(threes) + ByteArray(fours) { 0x10 })
            check(out.size == target)
            return out
        }

        fun embed(base: ByteArray, store: ByteArray): C2paLayout {
            cannotEmbed(base)?.let { C2paContainers.fail(it) }
            val w = wrapper(store)
            return C2paLayout(base + w, C2paRange(base.size.toLong(), w.size.toLong()))
        }

        /** The bytes a text data hash covers: [b] without [ranges], in NFC, as UTF-8 (C2PA 14.12.1.3.1). */
        fun hashInput(b: ByteArray, ranges: List<C2paRange>): ByteArray =
            C2paPlatform.nfc(C2paBindings.without(b, ranges).decodeToString()).encodeToByteArray()
    }
}
