package diw.wallet.core.w3c.ld

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** The JSON-LD 1.1 expansion algorithm (API section 5.1) and value expansion (section 5.3). */
internal class LdExpansion(private val p: LdProcessor) {
    private val ordered get() = p.options.ordered

    /** The expanded form of [document] as the API returns it: always an array. */
    fun expandDocument(document: JsonElement, context: ActiveContext = p.newContext()): JsonArray {
        var expanded = expand(context, null, document, p.options.base)
        if (expanded is JsonObject && expanded.size == 1 && Kw.GRAPH in expanded) expanded = expanded.getValue(Kw.GRAPH)
        return when (expanded) {
            null, JsonNull -> JsonArray(emptyList())
            is JsonArray -> expanded
            else -> JsonArray(listOf(expanded))
        }
    }

    fun expand(
        activeIn: ActiveContext,
        activeProperty: String?,
        element: JsonElement,
        baseUrl: String?,
        fromMap: Boolean = false,
    ): JsonElement? {
        var active = activeIn
        if (element is JsonNull) return null
        val propertyDef = active.term(activeProperty)
        if (element is JsonPrimitive) {
            if (activeProperty == null || activeProperty == Kw.GRAPH) return null
            // A property-scoped context may redefine protected terms for a scalar value too (as jsonld.js), so a node
            // compacted to a string expands again.
            if (propertyDef?.hasContext == true) active = p.process(active, propertyDef.context, propertyDef.baseUrl, overrideProtected = true)
            return expandValue(active, activeProperty, element)
        }
        if (element is JsonArray) {
            val result = ArrayList<JsonElement>()
            for (item in element) {
                var expanded = expand(active, activeProperty, item, baseUrl, fromMap) ?: continue
                if (propertyDef?.has(Kw.LIST) == true && expanded is JsonArray) expanded = JsonObject(mapOf(Kw.LIST to expanded))
                if (expanded is JsonArray) result.addAll(expanded) else result.add(expanded)
            }
            return JsonArray(result)
        }
        element as JsonObject
        if (active.previous != null && !fromMap) {
            var revert = true
            for (key in element.keys) {
                val expanded = p.expandIri(active, key, vocab = true)
                if (expanded == Kw.VALUE || (expanded == Kw.ID && element.size == 1)) {
                    revert = false
                    break
                }
            }
            if (revert) active = active.previous!!
        }
        if (propertyDef?.hasContext == true) active = p.process(active, propertyDef.context, propertyDef.baseUrl, overrideProtected = true)
        element[Kw.CONTEXT]?.let { active = p.process(active, it, baseUrl) }
        val typeScoped = active
        var typeEntry: List<String>? = null
        for (key in element.keys.sorted()) {
            if (p.expandIri(active, key, vocab = true) != Kw.TYPE) continue
            val terms = element.getValue(key).asList().mapNotNull { (it as? JsonPrimitive)?.takeIf { v -> v.isString }?.content }
            if (typeEntry == null) typeEntry = terms
            for (term in terms.sorted()) {
                val def = typeScoped.terms[term]
                if (def?.hasContext == true) active = p.process(active, def.context, def.baseUrl, propagateIn = false)
            }
        }
        val inputType = typeEntry?.lastOrNull()?.let { p.expandIri(active, it, vocab = true) }
        val result = LinkedHashMap<String, JsonElement>()
        expandObject(active, typeScoped, activeProperty, element, baseUrl, inputType, result)

        if (Kw.VALUE in result) {
            if (result.keys.any { it !in VALUE_KEYS } || (Kw.TYPE in result && (Kw.LANGUAGE in result || Kw.DIRECTION in result))) {
                throw JsonLdError("invalid value object")
            }
            val value = result.getValue(Kw.VALUE)
            val type = result[Kw.TYPE]
            if (type == JsonPrimitive(Kw.JSON)) {
                // Any JSON value.
            } else if (value is JsonNull || (value is JsonArray && value.isEmpty())) {
                return null
            } else if (Kw.LANGUAGE in result && !(value is JsonPrimitive && value.isString)) {
                throw JsonLdError("invalid language-tagged value")
            } else if (type != null && !(type is JsonPrimitive && type.isString && LdIri.isWellFormed(type.content))) {
                throw JsonLdError("invalid typed value")
            } else if (value !is JsonPrimitive) {
                throw JsonLdError("invalid value object value")
            }
        } else if (Kw.TYPE in result && result.getValue(Kw.TYPE) !is JsonArray) {
            result[Kw.TYPE] = JsonArray(listOf(result.getValue(Kw.TYPE)))
        } else if (Kw.SET in result || Kw.LIST in result) {
            if (result.size > 2 || (result.size == 2 && Kw.INDEX !in result)) throw JsonLdError("invalid set or list object")
            if (Kw.SET in result) {
                val set = result.getValue(Kw.SET)
                if (set !is JsonObject) return set
                result.clear()
                result.putAll(set)
            }
        }
        if (result.size == 1 && Kw.LANGUAGE in result) return null
        if (activeProperty == null || activeProperty == Kw.GRAPH) {
            if (result.isEmpty() || Kw.VALUE in result || Kw.LIST in result) return null
            if (result.size == 1 && Kw.ID in result) return null
        }
        return JsonObject(result)
    }

    private fun keys(o: JsonObject): Collection<String> = if (ordered) o.keys.sorted() else o.keys

    private fun expandObject(
        active: ActiveContext,
        typeScoped: ActiveContext,
        activeProperty: String?,
        element: JsonObject,
        baseUrl: String?,
        inputType: String?,
        result: MutableMap<String, JsonElement>,
    ) {
        val nests = ArrayList<String>()
        for (key in keys(element)) {
            if (key == Kw.CONTEXT) continue
            val property = p.expandIri(active, key, vocab = true)
            if (property == null || (':' !in property && !Kw.isKeyword(property))) {
                if (p.options.failOnUndefinedTerms) throw JsonLdError("undefined term", key)
                continue
            }
            val value = element.getValue(key)
            if (Kw.isKeyword(property)) {
                if (activeProperty == Kw.REVERSE) throw JsonLdError("invalid reverse property map")
                if (property in result && property != Kw.INCLUDED && property != Kw.TYPE) throw JsonLdError("colliding keywords", property)
                var expanded: JsonElement? = null
                when (property) {
                    Kw.ID -> {
                        if (value !is JsonPrimitive || !value.isString) throw JsonLdError("invalid @id value")
                        expanded = p.expandIri(active, value.content, documentRelative = true)?.let(::JsonPrimitive) ?: JsonNull
                    }
                    Kw.TYPE -> {
                        val items = when {
                            value is JsonPrimitive && value.isString -> null
                            value is JsonArray && value.all { it is JsonPrimitive && it.isString } -> value
                            else -> throw JsonLdError("invalid type value")
                        }
                        fun ex(s: JsonElement): JsonElement =
                            p.expandIri(typeScoped, (s as JsonPrimitive).content, documentRelative = true, vocab = true)?.let(::JsonPrimitive) ?: JsonNull
                        expanded = if (items == null) ex(value) else JsonArray(items.map(::ex))
                        result[Kw.TYPE]?.let { existing -> expanded = JsonArray(existing.asList() + expanded!!.asList()) }
                    }
                    Kw.GRAPH -> expanded = JsonArray((expand(active, Kw.GRAPH, value, baseUrl) ?: JsonArray(emptyList())).asList())
                    Kw.INCLUDED -> {
                        if (p.options.json10) continue
                        val items = (expand(active, Kw.INCLUDED, value, baseUrl) ?: JsonArray(emptyList())).asList()
                        if (items.any { it !is JsonObject || Kw.VALUE in it || Kw.LIST in it || Kw.SET in it }) throw JsonLdError("invalid @included value")
                        expanded = JsonArray((result[Kw.INCLUDED]?.asList() ?: emptyList()) + items)
                    }
                    Kw.VALUE -> {
                        if (inputType == Kw.JSON) {
                            if (p.options.json10) throw JsonLdError("invalid value object value")
                            expanded = value
                        } else {
                            if (value !is JsonPrimitive && value !is JsonNull) throw JsonLdError("invalid value object value")
                            expanded = value
                        }
                        if (expanded is JsonNull) {
                            result[Kw.VALUE] = JsonNull
                            continue
                        }
                    }
                    Kw.LANGUAGE -> {
                        if (value !is JsonPrimitive || !value.isString) throw JsonLdError("invalid language-tagged string")
                        expanded = JsonPrimitive(value.content.lowercase())
                    }
                    Kw.DIRECTION -> {
                        if (p.options.json10) continue
                        if (value !is JsonPrimitive || !value.isString || (value.content != "ltr" && value.content != "rtl")) throw JsonLdError("invalid base direction")
                        expanded = value
                    }
                    Kw.INDEX -> {
                        if (value !is JsonPrimitive || !value.isString) throw JsonLdError("invalid @index value")
                        expanded = value
                    }
                    Kw.LIST -> {
                        if (activeProperty == null || activeProperty == Kw.GRAPH) continue
                        expanded = JsonArray((expand(active, activeProperty, value, baseUrl) ?: JsonArray(emptyList())).asList())
                    }
                    Kw.SET -> expanded = expand(active, activeProperty, value, baseUrl)
                    Kw.REVERSE -> {
                        if (value !is JsonObject) throw JsonLdError("invalid @reverse value")
                        val ev = expand(active, Kw.REVERSE, value, baseUrl) as? JsonObject ?: JsonObject(emptyMap())
                        (ev[Kw.REVERSE] as? JsonObject)?.forEach { (prop, item) -> addValue(result, prop, item, asArray = true) }
                        if (ev.keys.any { it != Kw.REVERSE }) {
                            val reverseMap = LinkedHashMap((result[Kw.REVERSE] as? JsonObject) ?: emptyMap())
                            for ((prop, items) in ev) {
                                if (prop == Kw.REVERSE) continue
                                for (item in items.asList()) {
                                    if (item is JsonObject && (Kw.VALUE in item || Kw.LIST in item)) throw JsonLdError("invalid reverse property value")
                                    addValue(reverseMap, prop, item, asArray = true)
                                }
                            }
                            result[Kw.REVERSE] = JsonObject(reverseMap)
                        }
                        continue
                    }
                    Kw.NEST -> {
                        nests.add(key)
                        continue
                    }
                    else -> continue
                }
                if (expanded != null) result[property] = expanded!!
                continue
            }
            val def = active.terms[key]
            val container = def?.container ?: emptySet()
            var expanded: JsonElement? = when {
                def?.type == Kw.JSON -> JsonObject(mapOf(Kw.VALUE to value, Kw.TYPE to JsonPrimitive(Kw.JSON)))
                Kw.LANGUAGE in container && value is JsonObject -> {
                    val out = ArrayList<JsonElement>()
                    val direction = if (def!!.hasDirection) def.direction else active.direction
                    for (language in keys(value)) {
                        for (item in value.getValue(language).asList()) {
                            if (item is JsonNull) continue
                            if (item !is JsonPrimitive || !item.isString) throw JsonLdError("invalid language map value")
                            val v = LinkedHashMap<String, JsonElement>()
                            v[Kw.VALUE] = item
                            if (language != Kw.NONE && p.expandIri(active, language, vocab = true) != Kw.NONE) v[Kw.LANGUAGE] = JsonPrimitive(language.lowercase())
                            if (direction != null) v[Kw.DIRECTION] = JsonPrimitive(direction)
                            out.add(JsonObject(v))
                        }
                    }
                    JsonArray(out)
                }
                (Kw.INDEX in container || Kw.TYPE in container || Kw.ID in container) && value is JsonObject ->
                    expandMap(active, key, def!!, container, value, baseUrl)
                else -> expand(active, key, value, baseUrl)
            }
            if (expanded == null) continue
            if (Kw.LIST in container && !(expanded is JsonObject && Kw.LIST in expanded)) {
                expanded = JsonObject(mapOf(Kw.LIST to JsonArray(expanded.asList())))
            }
            if (Kw.GRAPH in container && Kw.ID !in container && Kw.INDEX !in container) {
                expanded = JsonArray(expanded.asList().map { JsonObject(mapOf(Kw.GRAPH to JsonArray(it.asList()))) })
            }
            if (def?.reverse == true) {
                val reverseMap = LinkedHashMap((result[Kw.REVERSE] as? JsonObject) ?: emptyMap())
                for (item in expanded.asList()) {
                    if (item is JsonObject && (Kw.VALUE in item || Kw.LIST in item)) throw JsonLdError("invalid reverse property value")
                    addValue(reverseMap, property, item, asArray = true)
                }
                result[Kw.REVERSE] = JsonObject(reverseMap)
            } else {
                addValue(result, property, expanded, asArray = true)
            }
        }
        for (nestKey in if (ordered) nests.sorted() else nests) {
            val nestDef = active.terms[nestKey]
            val nestActive = if (nestDef?.hasContext == true) p.process(active, nestDef.context, nestDef.baseUrl, overrideProtected = true) else active
            for (nested in element.getValue(nestKey).asList()) {
                if (nested !is JsonObject || nested.keys.any { p.expandIri(nestActive, it, vocab = true) == Kw.VALUE }) throw JsonLdError("invalid @nest value")
                expandObject(nestActive, typeScoped, activeProperty, nested, baseUrl, inputType, result)
            }
        }
    }

    private fun expandMap(
        active: ActiveContext,
        key: String,
        def: TermDef,
        container: Set<String>,
        value: JsonObject,
        baseUrl: String?,
    ): JsonElement {
        val out = ArrayList<JsonElement>()
        val indexKey = def.index ?: Kw.INDEX
        for (index in keys(value)) {
            var mapContext = active
            if (Kw.ID in container || Kw.TYPE in container) {
                mapContext = active.previous ?: active
                val indexDef = mapContext.terms[index]
                if (Kw.TYPE in container && indexDef?.hasContext == true) mapContext = p.process(mapContext, indexDef.context, indexDef.baseUrl)
            }
            val expandedIndex = p.expandIri(active, index, vocab = true)
            val indexValue = expand(mapContext, key, JsonArray(value.getValue(index).asList()), baseUrl, fromMap = true)?.asList() ?: emptyList()
            for (raw in indexValue) {
                var item = raw
                if (Kw.GRAPH in container && !(item is JsonObject && isGraphObject(item))) item = JsonObject(mapOf(Kw.GRAPH to JsonArray(item.asList())))
                if (item !is JsonObject) {
                    out.add(item)
                    continue
                }
                val m = LinkedHashMap(item)
                if (Kw.INDEX in container && indexKey != Kw.INDEX && expandedIndex != Kw.NONE) {
                    val reExpanded = expandValue(active, indexKey, JsonPrimitive(index))
                    val expandedIndexKey = p.expandIri(active, indexKey, vocab = true)
                        ?: throw JsonLdError("invalid term definition", indexKey)
                    m[expandedIndexKey] = JsonArray(listOf(reExpanded) + (m[expandedIndexKey]?.asList() ?: emptyList()))
                    if (Kw.VALUE in m) throw JsonLdError("invalid value object")
                } else if (Kw.INDEX in container && Kw.INDEX !in m && expandedIndex != Kw.NONE) {
                    m[Kw.INDEX] = JsonPrimitive(index)
                } else if (Kw.ID in container && Kw.ID !in m && expandedIndex != Kw.NONE) {
                    m[Kw.ID] = p.expandIri(active, index, documentRelative = true)?.let(::JsonPrimitive) ?: JsonNull
                } else if (Kw.TYPE in container && expandedIndex != Kw.NONE) {
                    m[Kw.TYPE] = JsonArray(listOf(JsonPrimitive(expandedIndex!!)) + (m[Kw.TYPE]?.asList() ?: emptyList()))
                }
                out.add(JsonObject(m))
            }
        }
        return JsonArray(out)
    }

    /** Value expansion (API section 5.3). */
    fun expandValue(active: ActiveContext, activeProperty: String?, value: JsonPrimitive): JsonObject {
        val def = active.term(activeProperty)
        if (def?.type == Kw.ID && value.isString) {
            return JsonObject(mapOf(Kw.ID to (p.expandIri(active, value.content, documentRelative = true)?.let(::JsonPrimitive) ?: JsonNull)))
        }
        if (def?.type == Kw.VOCAB && value.isString) {
            return JsonObject(mapOf(Kw.ID to (p.expandIri(active, value.content, documentRelative = true, vocab = true)?.let(::JsonPrimitive) ?: JsonNull)))
        }
        val result = LinkedHashMap<String, JsonElement>()
        result[Kw.VALUE] = value
        val type = def?.type
        if (type != null && type != Kw.ID && type != Kw.VOCAB && type != Kw.NONE) {
            result[Kw.TYPE] = JsonPrimitive(type)
        } else if (value.isString) {
            val language = if (def?.hasLanguage == true) def.language else active.language
            val direction = if (def?.hasDirection == true) def.direction else active.direction
            if (language != null) result[Kw.LANGUAGE] = JsonPrimitive(language)
            if (direction != null) result[Kw.DIRECTION] = JsonPrimitive(direction)
        }
        return JsonObject(result)
    }

    companion object {
        private val VALUE_KEYS = setOf(Kw.DIRECTION, Kw.INDEX, Kw.LANGUAGE, Kw.TYPE, Kw.VALUE)

        fun isGraphObject(o: JsonObject): Boolean = Kw.GRAPH in o && o.keys.all { it == Kw.GRAPH || it == Kw.ID || it == Kw.INDEX || it == Kw.CONTEXT }

        /** "add value" of the API: appends [value] (its items when it is an array) to the entry [key]. */
        fun addValue(map: MutableMap<String, JsonElement>, key: String, value: JsonElement, asArray: Boolean) {
            if (asArray) {
                val existing = map[key]
                if (existing !is JsonArray) map[key] = JsonArray(listOfNotNull(existing))
            }
            if (value is JsonArray) {
                // All items at once: adding them one by one would copy the growing array for each item.
                val out = ArrayList<JsonElement>()
                val existing = map[key]
                when (existing) {
                    null -> {}
                    is JsonArray -> out.addAll(existing)
                    else -> out.add(existing)
                }
                flatten(value, out)
                if (out.isEmpty()) return
                map[key] = if (existing == null && out.size == 1) out[0] else JsonArray(out)
                return
            }
            val existing = map[key]
            map[key] = when (existing) {
                null -> value
                is JsonArray -> JsonArray(existing + value)
                else -> JsonArray(listOf(existing, value))
            }
        }

        private fun flatten(value: JsonArray, out: MutableList<JsonElement>) {
            for (v in value) if (v is JsonArray) flatten(v, out) else out.add(v)
        }
    }
}
