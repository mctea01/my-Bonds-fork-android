package diw.wallet.core.w3c.ld

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

/** A JSON-LD processing error; [code] is the error code the JSON-LD 1.1 API names (for example "invalid IRI mapping"). */
internal class JsonLdError(val code: String, detail: String? = null) : Exception(if (detail == null) code else "$code: $detail")

internal object Kw {
    const val BASE = "@base"
    const val CONTAINER = "@container"
    const val CONTEXT = "@context"
    const val DEFAULT = "@default"
    const val DIRECTION = "@direction"
    const val GRAPH = "@graph"
    const val ID = "@id"
    const val IMPORT = "@import"
    const val INCLUDED = "@included"
    const val INDEX = "@index"
    const val JSON = "@json"
    const val LANGUAGE = "@language"
    const val LIST = "@list"
    const val NEST = "@nest"
    const val NONE = "@none"
    const val PREFIX = "@prefix"
    const val PRESERVE = "@preserve"
    const val PROPAGATE = "@propagate"
    const val PROTECTED = "@protected"
    const val REVERSE = "@reverse"
    const val SET = "@set"
    const val TYPE = "@type"
    const val VALUE = "@value"
    const val VERSION = "@version"
    const val VOCAB = "@vocab"
    const val ANY = "@any"
    const val NULL = "@null"

    val ALL = setOf(
        BASE, CONTAINER, CONTEXT, DEFAULT, DIRECTION, "@embed", "@explicit", GRAPH, ID, IMPORT, INCLUDED, INDEX, JSON,
        LANGUAGE, LIST, NEST, NONE, "@omitDefault", PREFIX, PRESERVE, PROPAGATE, PROTECTED, "@requireAll", REVERSE, SET,
        TYPE, VALUE, VERSION, VOCAB,
    )
    private val FORM = Regex("^@[a-zA-Z]+$")

    fun isKeyword(s: String?): Boolean = s != null && s in ALL

    /** Has the form of a keyword ("@" and letters) without being one: such terms and IRIs are ignored. */
    fun hasKeywordForm(s: String): Boolean = FORM.matches(s)
}

/** Processing settings; [loader] returns a context document for a URL or null when it is not available. */
internal class LdOptions(
    val loader: (String) -> String?,
    val base: String? = null,
    val json10: Boolean = false,
    val failOnUndefinedTerms: Boolean = true,
    val compactArrays: Boolean = true,
    val compactToRelative: Boolean = true,
    val ordered: Boolean = false,
    val produceGeneralizedRdf: Boolean = false,
    val rdfDirection: String? = null,
)

internal class TermDef {
    var iri: String? = null
    var prefix = false
    var protected = false
    var reverse = false
    var baseUrl: String? = null
    var hasContext = false
    var context: JsonElement = JsonNull
    var container: Set<String> = emptySet()
    var hasLanguage = false
    var language: String? = null
    var hasDirection = false
    var direction: String? = null
    var index: String? = null
    var nest: String? = null
    var type: String? = null

    fun has(container: String): Boolean = container in this.container

    fun sameAs(o: TermDef): Boolean = iri == o.iri && prefix == o.prefix && reverse == o.reverse &&
        hasContext == o.hasContext && context == o.context && container == o.container &&
        hasLanguage == o.hasLanguage && language == o.language && hasDirection == o.hasDirection && direction == o.direction &&
        index == o.index && nest == o.nest && type == o.type
}

internal class ActiveContext(
    val processor: LdProcessor,
    var base: String?,
    val originalBase: String?,
) {
    val terms = LinkedHashMap<String, TermDef>()
    var vocab: String? = null
    var language: String? = null
    var direction: String? = null
    var previous: ActiveContext? = null
    private var inverseCache: Map<String, Map<String, Map<String, MutableMap<String, String>>>>? = null

    fun copy(): ActiveContext = ActiveContext(processor, base, originalBase).also {
        it.terms.putAll(terms)
        it.vocab = vocab
        it.language = language
        it.direction = direction
        it.previous = previous
    }

    fun term(name: String?): TermDef? = name?.let { terms[it] }

    /** Inverse context: IRI to container to "@language"/"@type"/"@any" to value to term. */
    val inverse: Map<String, Map<String, Map<String, MutableMap<String, String>>>>
        get() = inverseCache ?: buildInverse().also { inverseCache = it }

    private fun buildInverse(): Map<String, Map<String, Map<String, MutableMap<String, String>>>> {
        val result = LinkedHashMap<String, LinkedHashMap<String, Map<String, MutableMap<String, String>>>>()
        val defaultLanguage = language?.lowercase() ?: Kw.NONE
        val names = terms.keys.sortedWith(compareBy<String> { it.length }.thenBy { it })
        for (name in names) {
            val def = terms.getValue(name)
            val iri = def.iri ?: continue
            val container = if (def.container.isEmpty()) Kw.NONE else def.container.sorted().joinToString("")
            val containerMap = result.getOrPut(iri) { LinkedHashMap() }
            val tl = containerMap.getOrPut(container) {
                mapOf(Kw.LANGUAGE to LinkedHashMap(), Kw.TYPE to LinkedHashMap(), Kw.ANY to linkedMapOf(Kw.NONE to name))
            }
            val languageMap = tl.getValue(Kw.LANGUAGE)
            val typeMap = tl.getValue(Kw.TYPE)
            when {
                def.reverse -> typeMap.getOrPut(Kw.REVERSE) { name }
                def.type == Kw.NONE -> {
                    languageMap.getOrPut(Kw.ANY) { name }
                    typeMap.getOrPut(Kw.ANY) { name }
                }
                def.type != null -> typeMap.getOrPut(def.type!!) { name }
                def.hasLanguage && def.hasDirection -> {
                    val l = def.language
                    val d = def.direction
                    val key = when {
                        l != null && d != null -> "${l}_$d".lowercase()
                        l != null -> l.lowercase()
                        d != null -> "_$d"
                        else -> Kw.NULL
                    }
                    languageMap.getOrPut(key) { name }
                }
                def.hasLanguage -> languageMap.getOrPut(def.language?.lowercase() ?: Kw.NULL) { name }
                def.hasDirection -> languageMap.getOrPut(def.direction?.let { "_$it" } ?: Kw.NONE) { name }
                direction != null -> {
                    val key = "${language ?: ""}_$direction".lowercase()
                    languageMap.getOrPut(key) { name }
                    languageMap.getOrPut(Kw.NONE) { name }
                    typeMap.getOrPut(Kw.NONE) { name }
                }
                else -> {
                    languageMap.getOrPut(defaultLanguage) { name }
                    languageMap.getOrPut(Kw.NONE) { name }
                    typeMap.getOrPut(Kw.NONE) { name }
                }
            }
        }
        return result
    }
}

/** JSON-LD 1.1 context processing (API section 4.1 and 4.2) and IRI expansion (section 5.2). */
internal class LdProcessor(val options: LdOptions) {
    private val remoteCache = HashMap<String, JsonElement>()

    fun newContext(): ActiveContext = ActiveContext(this, options.base, options.base)

    private fun loadContext(url: String): JsonElement = remoteCache.getOrPut(url) {
        val text = options.loader(url) ?: throw MissingContextException(url)
        val doc = try {
            Json.parseToJsonElement(text)
        } catch (e: Exception) {
            throw JsonLdError("loading remote context failed", url)
        }
        (doc as? JsonObject)?.get(Kw.CONTEXT) ?: throw JsonLdError("invalid remote context", url)
    }

    fun process(
        active: ActiveContext,
        local: JsonElement,
        baseUrl: String?,
        remote: MutableList<String> = mutableListOf(),
        overrideProtected: Boolean = false,
        propagateIn: Boolean = true,
        validateScoped: Boolean = true,
    ): ActiveContext {
        var result = active.copy()
        var propagate = propagateIn
        if (local is JsonObject && Kw.PROPAGATE in local) {
            propagate = (local[Kw.PROPAGATE] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
                ?: throw JsonLdError("invalid @propagate value")
        }
        if (!propagate && result.previous == null) result.previous = active
        for (context in local.asList()) {
            when (context) {
                is JsonNull -> {
                    if (!overrideProtected && result.terms.values.any { it.protected }) throw JsonLdError("invalid context nullification")
                    val prev = result
                    result = ActiveContext(this, active.originalBase, active.originalBase)
                    if (!propagate) result.previous = prev
                    continue
                }
                is JsonPrimitive -> {
                    if (!context.isString) throw JsonLdError("invalid local context")
                    val url = LdIri.resolve(baseUrl, context.content)
                    if (!LdIri.hasScheme(url)) throw JsonLdError("loading document failed", url)
                    if (!validateScoped && url in remote) continue
                    if (remote.size > MAX_REMOTE) throw JsonLdError("context overflow")
                    remote.add(url)
                    val loaded = loadContext(url)
                    // A property-scoped context may redefine protected terms whether it is inline or remote (as jsonld.js).
                    result = process(result, loaded, url, remote.toMutableList(), overrideProtected = overrideProtected, validateScoped = validateScoped)
                    continue
                }
                is JsonArray -> throw JsonLdError("invalid local context")
                is JsonObject -> Unit
            }
            var ctx = context as JsonObject
            ctx[Kw.VERSION]?.let { v ->
                if (v !is JsonPrimitive || v.isString || v.content.toDoubleOrNull() != 1.1) throw JsonLdError("invalid @version value")
                if (options.json10) throw JsonLdError("processing mode conflict")
            }
            ctx[Kw.IMPORT]?.let { imp ->
                if (options.json10) throw JsonLdError("invalid context entry")
                if (imp !is JsonPrimitive || !imp.isString) throw JsonLdError("invalid @import value")
                val url = LdIri.resolve(baseUrl, imp.content)
                val imported = try {
                    loadContext(url)
                } catch (e: JsonLdError) {
                    throw JsonLdError("loading remote context failed", url)
                }
                if (imported !is JsonObject) throw JsonLdError("invalid remote context")
                if (Kw.IMPORT in imported) throw JsonLdError("invalid context entry")
                ctx = JsonObject(LinkedHashMap(imported).apply { putAll(ctx) })
            }
            if (Kw.BASE in ctx && remote.isEmpty()) {
                val v = ctx.getValue(Kw.BASE)
                result.base = when {
                    v is JsonNull -> null
                    v is JsonPrimitive && v.isString && LdIri.hasScheme(v.content) -> v.content
                    v is JsonPrimitive && v.isString && result.base != null -> LdIri.resolve(result.base, v.content)
                    v is JsonPrimitive && v.isString && v.content.isEmpty() -> result.base
                    else -> throw JsonLdError("invalid base IRI")
                }
            }
            if (Kw.VOCAB in ctx) {
                val v = ctx.getValue(Kw.VOCAB)
                result.vocab = when {
                    v is JsonNull -> null
                    v is JsonPrimitive && v.isString -> {
                        if (Kw.hasKeywordForm(v.content) || v.content.any { it == ' ' }) throw JsonLdError("invalid vocab mapping")
                        expandIri(result, v.content, documentRelative = true, vocab = true)
                            ?.takeIf { !Kw.isKeyword(it) }
                            ?: throw JsonLdError("invalid vocab mapping")
                    }
                    else -> throw JsonLdError("invalid vocab mapping")
                }
            }
            if (Kw.LANGUAGE in ctx) {
                val v = ctx.getValue(Kw.LANGUAGE)
                // Lowercased like jsonld.js and Titanium, so signed RDF agrees with what issuers canonicalized.
                result.language = when {
                    v is JsonNull -> null
                    v is JsonPrimitive && v.isString -> v.content.lowercase()
                    else -> throw JsonLdError("invalid default language")
                }
            }
            if (Kw.DIRECTION in ctx) {
                if (options.json10) throw JsonLdError("invalid context entry")
                val v = ctx.getValue(Kw.DIRECTION)
                result.direction = when {
                    v is JsonNull -> null
                    v is JsonPrimitive && v.isString && (v.content == "ltr" || v.content == "rtl") -> v.content
                    else -> throw JsonLdError("invalid base direction")
                }
            }
            if (Kw.PROPAGATE in ctx) {
                if (options.json10) throw JsonLdError("invalid context entry")
                val v = ctx.getValue(Kw.PROPAGATE)
                if (v !is JsonPrimitive || v.isString || v.booleanOrNull == null) throw JsonLdError("invalid @propagate value")
            }
            val defined = HashMap<String, Boolean>()
            val protectedDefault = ctx[Kw.PROTECTED]?.let { p ->
                (p as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull ?: throw JsonLdError("invalid @protected value")
            } ?: false
            for (key in ctx.keys) {
                if (key in CONTEXT_ENTRIES) continue
                createTerm(result, ctx, key, defined, baseUrl, protectedDefault, overrideProtected, remote.toMutableList(), validateScoped)
            }
        }
        return result
    }

    fun createTerm(
        active: ActiveContext,
        local: JsonObject,
        term: String,
        defined: MutableMap<String, Boolean>,
        baseUrl: String? = null,
        protectedDefault: Boolean = false,
        overrideProtected: Boolean = false,
        remote: MutableList<String> = mutableListOf(),
        validateScoped: Boolean = true,
    ) {
        defined[term]?.let { if (it) return else throw JsonLdError("cyclic IRI mapping", term) }
        if (term.isEmpty()) throw JsonLdError("invalid term definition")
        // Terms defined on the way (forward references) keep this context's base URL and flags, so member order does
        // not change how a relative scoped context resolves.
        val scope = TermScope(baseUrl, protectedDefault, overrideProtected, remote, validateScoped)
        defined[term] = false
        val value = local.getValue(term)
        if (term == Kw.TYPE) {
            if (options.json10) throw JsonLdError("keyword redefinition", term)
            if (value !is JsonObject || value.isEmpty() || value.keys.any { it != Kw.CONTAINER && it != Kw.PROTECTED }) {
                throw JsonLdError("keyword redefinition", term)
            }
            value[Kw.CONTAINER]?.let { if (it != JsonPrimitive(Kw.SET)) throw JsonLdError("keyword redefinition", term) }
        } else if (Kw.isKeyword(term)) {
            throw JsonLdError("keyword redefinition", term)
        } else if (Kw.hasKeywordForm(term)) {
            defined[term] = true
            return
        }
        val previous = active.terms.remove(term)
        var simple = false
        val v: JsonObject = when {
            value is JsonNull -> JsonObject(mapOf(Kw.ID to JsonNull))
            value is JsonPrimitive && value.isString -> { simple = true; JsonObject(mapOf(Kw.ID to value)) }
            value is JsonObject -> value
            else -> throw JsonLdError("invalid term definition", term)
        }
        val def = TermDef()
        def.protected = protectedDefault
        v[Kw.PROTECTED]?.let {
            if (options.json10) throw JsonLdError("invalid term definition", term)
            def.protected = (it as? JsonPrimitive)?.takeIf { p -> !p.isString }?.booleanOrNull ?: throw JsonLdError("invalid @protected value")
        }
        v[Kw.TYPE]?.let { t ->
            if (t !is JsonPrimitive || !t.isString) throw JsonLdError("invalid type mapping", term)
            val type = expandIri(active, t.content, vocab = true, local = local, defined = defined, scope = scope)
                ?: throw JsonLdError("invalid type mapping", term)
            if ((type == Kw.JSON || type == Kw.NONE) && options.json10) throw JsonLdError("invalid type mapping", term)
            if (type != Kw.ID && type != Kw.JSON && type != Kw.NONE && type != Kw.VOCAB && !LdIri.hasScheme(type)) {
                throw JsonLdError("invalid type mapping", term)
            }
            def.type = type
        }
        if (Kw.REVERSE in v) {
            if (Kw.ID in v || Kw.NEST in v) throw JsonLdError("invalid reverse property", term)
            val r = v.getValue(Kw.REVERSE)
            if (r !is JsonPrimitive || !r.isString) throw JsonLdError("invalid IRI mapping", term)
            if (Kw.hasKeywordForm(r.content)) {
                defined[term] = true
                return
            }
            val iri = expandIri(active, r.content, vocab = true, local = local, defined = defined, scope = scope)
            if (iri == null || ':' !in iri) throw JsonLdError("invalid IRI mapping", term)
            def.iri = iri
            v[Kw.CONTAINER]?.let { c ->
                if (c !is JsonNull && c != JsonPrimitive(Kw.SET) && c != JsonPrimitive(Kw.INDEX)) throw JsonLdError("invalid reverse property", term)
                if (c is JsonPrimitive && c.isString) def.container = setOf(c.content)
            }
            def.reverse = true
            v[Kw.INDEX]?.let { i -> def.index = indexMapping(active, i, def, term, local, defined, scope) }
            checkUnknownEntries(v, term)
            finish(active, term, def, previous, overrideProtected, defined)
            return
        }
        val id = v[Kw.ID]
        if (id != null && !(id is JsonPrimitive && id.isString && id.content == term)) {
            if (id is JsonNull) {
                def.iri = null
            } else {
                if (id !is JsonPrimitive || !id.isString) throw JsonLdError("invalid IRI mapping", term)
                if (!Kw.isKeyword(id.content) && Kw.hasKeywordForm(id.content)) {
                    defined[term] = true
                    return
                }
                val iri = expandIri(active, id.content, vocab = true, local = local, defined = defined, scope = scope)
                if (iri == null || !(Kw.isKeyword(iri) || ':' in iri)) throw JsonLdError("invalid IRI mapping", term)
                if (iri == Kw.CONTEXT) throw JsonLdError("invalid keyword alias", term)
                def.iri = iri
                val colon = term.indexOf(':', 1)
                if ((colon > 0 && colon < term.length - 1) || '/' in term) {
                    defined[term] = true
                    if (expandIri(active, term, vocab = true, local = local, defined = defined, scope = scope) != iri) throw JsonLdError("invalid IRI mapping", term)
                }
                if (':' !in term && '/' !in term && simple && (iri.last() in GEN_DELIMS || LdIri.isBlankNode(iri))) def.prefix = true
            }
        } else if (term.indexOf(':', 1) > 0) {
            val prefix = term.substringBefore(':')
            val suffix = term.substringAfter(':')
            if (prefix in local) createTerm(active, local, prefix, defined, baseUrl, protectedDefault, overrideProtected, remote, validateScoped)
            val pd = active.terms[prefix]
            def.iri = if (pd?.iri != null && !suffix.startsWith("//")) pd.iri + suffix else term
        } else if ('/' in term) {
            val iri = expandIri(active, term, vocab = true)
            if (iri == null || !LdIri.hasScheme(iri)) throw JsonLdError("invalid IRI mapping", term)
            def.iri = iri
        } else if (term == Kw.TYPE) {
            def.iri = Kw.TYPE
        } else if (active.vocab != null) {
            def.iri = active.vocab + term
        } else {
            throw JsonLdError("invalid IRI mapping", term)
        }
        v[Kw.CONTAINER]?.let { c ->
            val list = when {
                c is JsonPrimitive && c.isString -> listOf(c.content)
                c is JsonArray && !options.json10 && c.all { it is JsonPrimitive && it.isString } -> c.map { (it as JsonPrimitive).content }
                else -> throw JsonLdError("invalid container mapping", term)
            }
            val set = list.toSet()
            if (!validContainer(set)) throw JsonLdError("invalid container mapping", term)
            if (options.json10 && (set.any { it == Kw.GRAPH || it == Kw.ID || it == Kw.TYPE })) throw JsonLdError("invalid container mapping", term)
            def.container = set
            if (Kw.TYPE in set) {
                if (def.type == null) def.type = Kw.ID
                else if (def.type != Kw.ID && def.type != Kw.VOCAB) throw JsonLdError("invalid type mapping", term)
            }
        }
        v[Kw.INDEX]?.let { i -> def.index = indexMapping(active, i, def, term, local, defined, scope) }
        if (Kw.CONTEXT in v) {
            if (options.json10) throw JsonLdError("invalid term definition", term)
            val ctx = v.getValue(Kw.CONTEXT)
            try {
                process(active, ctx, baseUrl, remote.toMutableList(), overrideProtected = true, validateScoped = false)
            } catch (e: MissingContextException) {
                throw e
            } catch (e: JsonLdError) {
                throw JsonLdError("invalid scoped context", e.message)
            }
            def.hasContext = true
            def.context = ctx
            def.baseUrl = baseUrl
        }
        if (Kw.LANGUAGE in v && Kw.TYPE !in v) {
            val l = v.getValue(Kw.LANGUAGE)
            def.language = when {
                l is JsonNull -> null
                l is JsonPrimitive && l.isString -> l.content.lowercase()
                else -> throw JsonLdError("invalid language mapping", term)
            }
            def.hasLanguage = true
        }
        if (Kw.DIRECTION in v && Kw.TYPE !in v) {
            val d = v.getValue(Kw.DIRECTION)
            def.direction = when {
                d is JsonNull -> null
                d is JsonPrimitive && d.isString && (d.content == "ltr" || d.content == "rtl") -> d.content
                else -> throw JsonLdError("invalid base direction", term)
            }
            def.hasDirection = true
        }
        v[Kw.NEST]?.let { n ->
            if (options.json10) throw JsonLdError("invalid term definition", term)
            if (n !is JsonPrimitive || !n.isString || (Kw.isKeyword(n.content) && n.content != Kw.NEST)) throw JsonLdError("invalid @nest value", term)
            def.nest = n.content
        }
        v[Kw.PREFIX]?.let { p ->
            if (options.json10 || ':' in term || '/' in term) throw JsonLdError("invalid term definition", term)
            def.prefix = (p as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull ?: throw JsonLdError("invalid @prefix value", term)
            if (def.prefix && Kw.isKeyword(def.iri)) throw JsonLdError("invalid term definition", term)
        }
        checkUnknownEntries(v, term)
        finish(active, term, def, previous, overrideProtected, defined)
    }

    /** The custom @index property of [term]; a term defined later in the same context ([local]) is defined first. */
    private fun indexMapping(
        active: ActiveContext, i: JsonElement, def: TermDef, term: String,
        local: JsonObject, defined: MutableMap<String, Boolean>, scope: TermScope,
    ): String {
        if (options.json10 || Kw.INDEX !in def.container) throw JsonLdError("invalid term definition", term)
        if (i !is JsonPrimitive || !i.isString) throw JsonLdError("invalid term definition", term)
        val expanded = expandIri(active, i.content, vocab = true, local = local, defined = defined, scope = scope)
        if (expanded == null || Kw.isKeyword(expanded) || !LdIri.hasScheme(expanded)) throw JsonLdError("invalid term definition", term)
        return i.content
    }

    private fun checkUnknownEntries(v: JsonObject, term: String) {
        if (v.keys.any { it !in TERM_ENTRIES }) throw JsonLdError("invalid term definition", term)
    }

    private fun finish(active: ActiveContext, term: String, def: TermDef, previous: TermDef?, overrideProtected: Boolean, defined: MutableMap<String, Boolean>) {
        var result = def
        if (!overrideProtected && previous != null && previous.protected) {
            if (!def.sameAs(previous)) throw JsonLdError("protected term redefinition", term)
            result = previous
        }
        active.terms[term] = result
        defined[term] = true
    }

    private fun validContainer(set: Set<String>): Boolean {
        if (set.isEmpty() || set.any { it !in CONTAINERS }) return false
        if (set.size == 1) return true
        if (Kw.LIST in set) return false
        if (Kw.GRAPH in set) {
            val rest = set - Kw.GRAPH
            return rest.all { it == Kw.ID || it == Kw.INDEX || it == Kw.SET } && !(Kw.ID in rest && Kw.INDEX in rest)
        }
        return Kw.SET in set && set.size == 2
    }

    /** The context processing arguments a term definition was started with, for the terms it defines on the way. */
    class TermScope(
        val baseUrl: String?,
        val protectedDefault: Boolean,
        val overrideProtected: Boolean,
        val remote: MutableList<String>,
        val validateScoped: Boolean,
    )

    private fun defineFrom(active: ActiveContext, local: JsonObject, term: String, defined: MutableMap<String, Boolean>, scope: TermScope?) {
        if (scope == null) createTerm(active, local, term, defined)
        else createTerm(active, local, term, defined, scope.baseUrl, scope.protectedDefault, scope.overrideProtected, scope.remote, scope.validateScoped)
    }

    /** IRI expansion (API section 5.2); [local] and [defined] are given while a local context is processed. */
    fun expandIri(
        active: ActiveContext,
        value: String?,
        documentRelative: Boolean = false,
        vocab: Boolean = false,
        local: JsonObject? = null,
        defined: MutableMap<String, Boolean>? = null,
        scope: TermScope? = null,
    ): String? {
        if (value == null || Kw.isKeyword(value)) return value
        if (Kw.hasKeywordForm(value)) return null
        if (local != null && defined != null && value in local && defined[value] != true) defineFrom(active, local, value, defined, scope)
        val def = active.terms[value]
        if (def != null && Kw.isKeyword(def.iri)) return def.iri
        if (vocab && value in active.terms) return def?.iri
        val colon = value.indexOf(':', 1)
        if (colon > 0) {
            val prefix = value.substring(0, colon)
            val suffix = value.substring(colon + 1)
            if (prefix == "_" || suffix.startsWith("//")) return value
            if (local != null && defined != null && prefix in local && defined[prefix] != true) defineFrom(active, local, prefix, defined, scope)
            val pd = active.terms[prefix]
            if (pd?.iri != null && pd.prefix) return pd.iri + suffix
            if (LdIri.hasScheme(value)) return value
        }
        if (vocab && active.vocab != null) return active.vocab + value
        if (documentRelative) return LdIri.resolve(active.base, value)
        return value
    }

    companion object {
        private const val MAX_REMOTE = 32
        private val GEN_DELIMS = setOf(':', '/', '?', '#', '[', ']', '@')
        private val CONTEXT_ENTRIES = setOf(Kw.BASE, Kw.DIRECTION, Kw.IMPORT, Kw.LANGUAGE, Kw.PROPAGATE, Kw.PROTECTED, Kw.VERSION, Kw.VOCAB)
        private val CONTAINERS = setOf(Kw.GRAPH, Kw.ID, Kw.INDEX, Kw.LANGUAGE, Kw.LIST, Kw.SET, Kw.TYPE)
        private val TERM_ENTRIES = setOf(
            Kw.ID, Kw.REVERSE, Kw.CONTAINER, Kw.CONTEXT, Kw.DIRECTION, Kw.INDEX, Kw.LANGUAGE, Kw.NEST, Kw.PREFIX, Kw.PROTECTED, Kw.TYPE,
        )
    }
}

internal fun JsonElement.asList(): List<JsonElement> = if (this is JsonArray) this else listOf(this)
