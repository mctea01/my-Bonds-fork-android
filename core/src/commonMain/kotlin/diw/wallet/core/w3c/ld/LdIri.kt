package diw.wallet.core.w3c.ld

/** IRI helpers for the JSON-LD processor: RFC 3986 reference resolution, relativization and well-formedness checks. */
internal object LdIri {
    private val PARTS = Regex("^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\\?([^#]*))?(?:#(.*))?$", RegexOption.DOT_MATCHES_ALL)

    class Parts(val scheme: String?, val authority: String?, val path: String, val query: String?, val fragment: String?)

    fun parse(iri: String): Parts {
        val m = PARTS.find(iri) ?: return Parts(null, null, iri, null, null)
        fun g(i: Int): String? = m.groups[i]?.value
        return Parts(g(1), g(2), g(3) ?: "", g(4), g(5))
    }

    /** True when [value] starts with a scheme (a letter, then letters, digits, "+", "-" or ".", then ":"). */
    fun hasScheme(value: String): Boolean {
        if (value.length < 2 || !value[0].isAsciiLetter()) return false
        for (i in 1 until value.length) {
            val c = value[i]
            if (c == ':') return true
            if (!(c.isAsciiLetter() || c in '0'..'9' || c == '+' || c == '-' || c == '.')) return false
        }
        return false
    }

    /** An absolute IRI that an RDF serializer accepts: a scheme and no character that IRIs forbid. */
    fun isWellFormed(value: String): Boolean {
        if (value.length < 3 || !hasScheme(value)) return false
        var fragment = false
        var i = 0
        while (i < value.length) {
            val c = value[i]
            when {
                c.code <= 0x20 || c == '<' || c == '>' || c == '"' || c == '{' || c == '}' || c == '|' || c == '\\' || c == '^' || c == '`' -> return false
                c == '%' -> {
                    if (i + 2 >= value.length || !value[i + 1].isHex() || !value[i + 2].isHex()) return false
                    i += 2
                }
                c == '#' -> if (fragment) return false else fragment = true
            }
            i++
        }
        return true
    }

    fun isBlankNode(value: String): Boolean = value.startsWith("_:")

    /** RFC 3986 section 5.2 reference resolution; [base] null leaves [reference] as it is. */
    fun resolve(base: String?, reference: String): String {
        if (base == null) return reference
        val r = parse(reference)
        val b = parse(base)
        val scheme: String?
        val authority: String?
        val path: String
        val query: String?
        if (r.scheme != null) {
            scheme = r.scheme
            authority = r.authority
            path = removeDots(r.path)
            query = r.query
        } else {
            scheme = b.scheme
            if (r.authority != null) {
                authority = r.authority
                path = removeDots(r.path)
                query = r.query
            } else {
                authority = b.authority
                if (r.path.isEmpty()) {
                    path = b.path
                    query = r.query ?: b.query
                } else {
                    path = if (r.path.startsWith("/")) removeDots(r.path) else removeDots(merge(b, r.path))
                    query = r.query
                }
            }
        }
        return buildString {
            if (scheme != null) append(scheme).append(':')
            if (authority != null) append("//").append(authority)
            append(path)
            if (query != null) append('?').append(query)
            if (r.fragment != null) append('#').append(r.fragment)
        }
    }

    private fun merge(base: Parts, path: String): String =
        if (base.authority != null && base.path.isEmpty()) "/$path"
        else base.path.substringBeforeLast('/', "").let { if ('/' in base.path) "$it/$path" else path }

    fun removeDots(path: String): String {
        if (path.isEmpty()) return path
        var input = path
        val out = StringBuilder()
        while (input.isNotEmpty()) {
            when {
                input.startsWith("../") -> input = input.substring(3)
                input.startsWith("./") -> input = input.substring(2)
                input.startsWith("/./") -> input = input.substring(2)
                input == "/." -> input = "/"
                input.startsWith("/../") -> { input = input.substring(3); dropLastSegment(out) }
                input == "/.." -> { input = "/"; dropLastSegment(out) }
                input == "." || input == ".." -> input = ""
                else -> {
                    val start = if (input.startsWith("/")) 1 else 0
                    val next = input.indexOf('/', start).let { if (it < 0) input.length else it }
                    out.append(input, 0, next)
                    input = input.substring(next)
                }
            }
        }
        return out.toString()
    }

    private fun dropLastSegment(out: StringBuilder) {
        val i = out.lastIndexOf("/")
        out.setLength(if (i < 0) 0 else i)
    }

    /** [iri] relative to [base] where it can be (the jsonld.js removeBase algorithm), else [iri] unchanged. */
    fun relativize(base: String, iri: String): String {
        val b = parse(base)
        val root = buildString {
            if (base.isNotEmpty()) {
                if (b.scheme != null) append(b.scheme).append(':')
                append("//").append(b.authority ?: "")
            } else if (!iri.startsWith("//")) {
                append("//")
            }
        }
        if (!iri.startsWith(root)) return iri
        // The prefix must end the authority: "https://example.org.evil/b" or "https://example.org:8443/b" is not under
        // "https://example.org/" (jsonld.js compares the strings only and would give "../.evil/b").
        if (base.isNotEmpty() && iri.length > root.length && iri[root.length] !in "/?#") return iri
        val rel = parse(iri.substring(root.length))
        val baseSegments = ArrayDeque(removeDots(b.path).split('/'))
        val iriSegments = ArrayDeque(removeDots(rel.path).split('/'))
        val last = if (rel.fragment != null || rel.query != null) 0 else 1
        while (baseSegments.isNotEmpty() && iriSegments.size > last) {
            if (baseSegments.first() != iriSegments.first()) break
            baseSegments.removeFirst()
            iriSegments.removeFirst()
        }
        val out = StringBuilder()
        if (baseSegments.isNotEmpty()) {
            baseSegments.removeLast()
            repeat(baseSegments.size) { out.append("../") }
        }
        out.append(iriSegments.joinToString("/"))
        if (rel.query != null) out.append('?').append(rel.query)
        if (rel.fragment != null) out.append('#').append(rel.fragment)
        // jsonld.js and Titanium can give a reference that resolves elsewhere: a first segment with a colon reads as a
        // scheme ("a:b"), and "#f" or "" inherits the base's query. A colon is guarded with "./"; any other reference
        // that does not resolve back to the IRI is left absolute.
        val firstSegment = out.takeWhile { it != '/' && it != '?' && it != '#' }
        if (':' in firstSegment) out.insert(0, "./")
        val relative = if (out.isEmpty()) "./" else out.toString()
        return if (resolve(base, relative) == resolve(base, iri)) relative else iri
    }

    private fun Char.isAsciiLetter(): Boolean = this in 'a'..'z' || this in 'A'..'Z'

    private fun Char.isHex(): Boolean = this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}

/** BCP 47 well-formedness (RFC 5646 syntax, not registry checks), as RDF literals need. */
internal object LanguageTags {
    private const val LANGTAG = "(?:[a-z]{2,3}(?:-[a-z]{3}){0,3}|[a-z]{4}|[a-z]{5,8})" +
        "(?:-[a-z]{4})?" +
        "(?:-(?:[a-z]{2}|[0-9]{3}))?" +
        "(?:-(?:[a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*" +
        "(?:-[0-9a-wy-z](?:-[a-z0-9]{2,8})+)*" +
        "(?:-x(?:-[a-z0-9]{1,8})+)?"
    private const val PRIVATE = "x(?:-[a-z0-9]{1,8})+"
    private const val GRANDFATHERED = "en-gb-oed|i-ami|i-bnn|i-default|i-enochian|i-hak|i-klingon|i-lux|i-mingo|i-navajo|i-pwn|i-tao|" +
        "i-tay|i-tsu|sgn-be-fr|sgn-be-nl|sgn-ch-de|art-lojban|cel-gaulish|no-bok|no-nyn|zh-guoyu|zh-hakka|zh-min|zh-min-nan|zh-xiang"
    private val TAG = Regex("^(?:$LANGTAG|$PRIVATE|$GRANDFATHERED)$", RegexOption.IGNORE_CASE)

    fun isWellFormed(tag: String): Boolean = TAG.matches(tag)
}
