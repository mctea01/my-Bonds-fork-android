package diw.wallet.core.w3c.ld

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The JSON-LD 1.1 compaction algorithm (API section 6) with IRI compaction, term selection and value compaction.
 * Term selection and the container handling follow Titanium JSON-LD (Copyright 2020 the original author or authors,
 * Apache License 2.0), adapted to Kotlin; see NOTICE.
 */
internal class LdCompaction(private val p: LdProcessor) {
    private val expansion by lazy { LdExpansion(p) }

    /**
     * The key of a custom @index map for an item whose index property compacted to [compacted] with the term's own
     * context. Expansion reads the key with the outer context [active], so the key must expand there to the item's
     * first index value [expanded]: an IRI value is compacted again with the outer context when the index term is
     * @id or @vocab typed there, and null (the value stays in the item under @none) when no key round-trips.
     */
    private fun indexMapKey(active: ActiveContext, indexKey: String, compacted: String, expanded: JsonElement?): String? {
        if (expanded == null) return compacted
        fun roundTrips(key: String) = expansion.expandValue(active, indexKey, JsonPrimitive(key)) == expanded
        if (roundTrips(compacted)) return compacted
        val id = (expanded as? JsonObject)?.takeIf { it.size == 1 }?.get(Kw.ID) as? JsonPrimitive ?: return null
        val type = active.term(indexKey)?.type
        if (type != Kw.ID && type != Kw.VOCAB) return null
        return compactIri(active, id.content, vocab = type == Kw.VOCAB).takeIf(::roundTrips)
    }

    private val compactArrays get() = p.options.compactArrays
    private val ordered get() = p.options.ordered

    /** compact() of the API: [expanded] against the context in [context] (the value of an "@context" entry). */
    fun compactDocument(expanded: JsonArray, context: JsonElement): JsonObject {
        val active = p.process(p.newContext(), context, p.options.base)
        if (active.base == null && p.options.base != null) active.base = p.options.base
        var output: JsonElement? = compact(active, null, expanded)
        if (output is JsonArray) {
            output = if (output.isEmpty()) JsonObject(emptyMap()) else JsonObject(mapOf(compactIri(active, Kw.GRAPH, vocab = true) to output))
        }
        if (output !is JsonObject || output.isEmpty()) return JsonObject(emptyMap())
        val hasContext = !(context is JsonNull || (context is JsonArray && context.isEmpty()) || (context is JsonObject && context.isEmpty()))
        return if (hasContext) JsonObject(LinkedHashMap<String, JsonElement>().apply { put(Kw.CONTEXT, context); putAll(output) }) else output
    }

    fun compact(activeIn: ActiveContext, activeProperty: String?, element: JsonElement): JsonElement? {
        var active = activeIn
        if (element is JsonPrimitive || element is JsonNull) return element
        val propertyDef = active.term(activeProperty)
        if (element is JsonArray) {
            val result = element.mapNotNull { compact(active, activeProperty, it)?.takeIf { c -> c !is JsonNull } }
            if (result.isEmpty() || result.size > 1 || !compactArrays || activeProperty == Kw.GRAPH || activeProperty == Kw.SET ||
                propertyDef?.has(Kw.LIST) == true || propertyDef?.has(Kw.SET) == true
            ) return JsonArray(result)
            return result[0]
        }
        element as JsonObject
        if (active.previous != null && Kw.VALUE !in element && !(Kw.ID in element && element.size == 1)) active = active.previous!!
        if (propertyDef?.hasContext == true) active = p.process(active, propertyDef.context, propertyDef.baseUrl, overrideProtected = true)
        // Types are compacted with the property-scoped context applied, as expansion reads them (and jsonld.js), not
        // with the context before it, which can map a prefix elsewhere.
        val typeContext = active
        if (Kw.VALUE in element || Kw.ID in element) {
            val result = compactValue(active, activeProperty, element)
            if (result !is JsonObject || propertyDef?.type == Kw.JSON) return result
        }
        if (Kw.LIST in element && propertyDef?.has(Kw.LIST) == true) return compact(active, activeProperty, element.getValue(Kw.LIST))
        val insideReverse = activeProperty == Kw.REVERSE
        val result = LinkedHashMap<String, JsonElement>()
        if (Kw.TYPE in element) {
            val types = element.getValue(Kw.TYPE).asList().map { compactIri(active, (it as JsonPrimitive).content, vocab = true) }.sorted()
            for (t in types) {
                val def = typeContext.terms[t]
                if (def?.hasContext == true) active = p.process(active, def.context, def.baseUrl, propagateIn = false)
            }
        }
        for (expandedProperty in if (ordered) element.keys.sorted() else element.keys) {
            val expandedValue = element.getValue(expandedProperty)
            when (expandedProperty) {
                Kw.ID -> {
                    val v = (expandedValue as? JsonPrimitive)?.takeIf { it.isString }?.let { JsonPrimitive(compactIri(active, it.content)) } ?: JsonNull
                    result[compactIri(active, Kw.ID, vocab = true)] = v
                    continue
                }
                Kw.TYPE -> {
                    val compacted: JsonElement = when {
                        expandedValue is JsonPrimitive && expandedValue.isString -> JsonPrimitive(compactIri(typeContext, expandedValue.content, vocab = true))
                        expandedValue is JsonArray -> JsonArray(expandedValue.map { JsonPrimitive(compactIri(typeContext, (it as JsonPrimitive).content, vocab = true)) })
                        else -> throw JsonLdError("invalid type value")
                    }
                    val alias = compactIri(active, Kw.TYPE, vocab = true)
                    val asArray = !compactArrays || (!p.options.json10 && active.terms[alias]?.has(Kw.SET) == true)
                    LdExpansion.addValue(result, alias, compacted, asArray)
                    continue
                }
                Kw.REVERSE -> {
                    val compactedMap = compact(active, Kw.REVERSE, expandedValue) as? JsonObject ?: JsonObject(emptyMap())
                    val remaining = LinkedHashMap<String, JsonElement>()
                    for ((k, v) in compactedMap) {
                        val def = active.terms[k]
                        if (def?.reverse == true) {
                            LdExpansion.addValue(result, k, v, !compactArrays || def.has(Kw.SET))
                        } else {
                            remaining[k] = v
                        }
                    }
                    if (remaining.isNotEmpty()) result[compactIri(active, Kw.REVERSE, vocab = true)] = JsonObject(remaining)
                    continue
                }
                Kw.PRESERVE -> {
                    val c = compact(active, activeProperty, expandedValue)
                    if (!(c is JsonArray && c.isEmpty()) && c != null) result[Kw.PRESERVE] = c
                    continue
                }
            }
            if (expandedProperty == Kw.INDEX && carriesIndex(propertyDef)) continue
            if (expandedProperty == Kw.DIRECTION || expandedProperty == Kw.INDEX || expandedProperty == Kw.LANGUAGE || expandedProperty == Kw.VALUE) {
                result[compactIri(active, expandedProperty, vocab = true)] = expandedValue
                continue
            }
            if (expandedValue is JsonArray && expandedValue.isEmpty()) {
                val itemProperty = nestedOrFull(active, compactIri(active, expandedProperty, expandedValue, vocab = true, reverse = insideReverse), expandedProperty)
                val nest = active.terms[itemProperty]?.nest
                if (nest != null) {
                    checkNest(active, nest)
                    val nestMap = nestMap(result, nest)
                    LdExpansion.addValue(nestMap, itemProperty, JsonArray(emptyList()), asArray = true)
                    result[nest] = JsonObject(nestMap)
                } else {
                    LdExpansion.addValue(result, itemProperty, JsonArray(emptyList()), asArray = true)
                }
            }
            for (expandedItem in expandedValue.asList()) {
                val itemProperty = nestedOrFull(active, compactIri(active, expandedProperty, expandedItem, vocab = true, reverse = insideReverse), expandedProperty)
                val itemDef = active.terms[itemProperty]
                val nest = itemDef?.nest
                val nestResult: MutableMap<String, JsonElement> = if (nest != null) {
                    checkNest(active, nest)
                    nestMap(result, nest)
                } else {
                    result
                }
                val container = itemDef?.container ?: emptySet()
                val asArray = Kw.SET in container || itemProperty == Kw.GRAPH || itemProperty == Kw.LIST || !compactArrays
                val itemObject = expandedItem as? JsonObject
                val isList = itemObject != null && Kw.LIST in itemObject
                val isGraph = itemObject != null && LdExpansion.isGraphObject(itemObject)
                val inner = when {
                    isList -> itemObject!!.getValue(Kw.LIST)
                    isGraph -> itemObject!!.getValue(Kw.GRAPH)
                    else -> expandedItem
                }
                if (isList && itemDef?.type == Kw.JSON) {
                    // Under a @json term the whole value is one JSON literal (an explicit {"@list": ...} too), so only a
                    // list holding one literal under a @list container can be written as that literal; any other list
                    // keeps the full IRI and its value objects.
                    val items = inner.asList()
                    val only = items.singleOrNull() as? JsonObject
                    if (Kw.LIST in container && only != null && only.keys == setOf(Kw.VALUE, Kw.TYPE) &&
                        (only[Kw.TYPE] as? JsonPrimitive)?.content == Kw.JSON && Kw.INDEX !in itemObject!!
                    ) {
                        if (itemProperty in nestResult) throw JsonLdError("compaction to list of lists", itemProperty)
                        nestResult[itemProperty] = only.getValue(Kw.VALUE)
                        if (nest != null) result[nest] = JsonObject(nestResult)
                    } else {
                        val m = LinkedHashMap<String, JsonElement>()
                        m[compactIri(active, Kw.LIST, vocab = true)] = JsonArray(items.map { compact(active, expandedProperty, it) ?: JsonNull })
                        itemObject!![Kw.INDEX]?.let { m[compactIri(active, Kw.INDEX, vocab = true)] = it }
                        LdExpansion.addValue(result, expandedProperty, JsonObject(m), asArray)
                    }
                    continue
                }
                var compactedItem: JsonElement = compact(active, itemProperty, inner) ?: JsonNull
                // Expansion reads a @json term's whole value as the literal before looking at its container, so a
                // literal under such a term is written as itself whatever the container.
                val jsonLiteral = !isList && !isGraph && itemObject?.get(Kw.TYPE) == JsonPrimitive(Kw.JSON) && itemDef?.type == Kw.JSON
                if (isList) {
                    compactedItem = JsonArray(compactedItem.asList())
                    if (Kw.LIST !in container) {
                        val m = LinkedHashMap<String, JsonElement>()
                        val wrap = valueContext(active, itemDef, node = true)
                        m[compactIri(wrap, Kw.LIST, vocab = true)] = compactedItem
                        itemObject!![Kw.INDEX]?.let { m[compactIri(wrap, Kw.INDEX, vocab = true)] = it }
                        LdExpansion.addValue(nestResult, itemProperty, JsonObject(m), asArray)
                    } else {
                        // A term with a @list container holds one list: a second list chosen for the same term would
                        // replace the first (JSON-LD 1.0 called this "compaction to list of lists").
                        if (itemProperty in nestResult) throw JsonLdError("compaction to list of lists", itemProperty)
                        nestResult[itemProperty] = compactedItem
                    }
                } else if (isGraph) {
                    var followup = false
                    val simpleGraph = Kw.ID !in itemObject!!
                    if (Kw.GRAPH in container && Kw.ID in container) {
                        val mapKey = itemObject[Kw.ID]?.let { compactIri(active, (it as JsonPrimitive).content) } ?: compactIri(active, Kw.NONE, vocab = true)
                        addToMap(nestResult, itemProperty, mapKey, compactedItem, asArray)
                    } else if (Kw.GRAPH in container && Kw.INDEX in container && simpleGraph) {
                        val mapKey = (itemObject[Kw.INDEX] as? JsonPrimitive)?.content ?: Kw.NONE
                        addToMap(nestResult, itemProperty, mapKey, compactedItem, asArray)
                    } else if (Kw.GRAPH in container && simpleGraph) {
                        if (compactedItem is JsonArray && compactedItem.size > 1) {
                            compactedItem = JsonObject(mapOf(compactIri(valueContext(active, itemDef, node = true), Kw.INCLUDED, vocab = true) to compactedItem))
                        }
                        LdExpansion.addValue(nestResult, itemProperty, compactedItem, asArray)
                    } else {
                        followup = true
                    }
                    if (Kw.GRAPH !in container || followup) {
                        val m = LinkedHashMap<String, JsonElement>()
                        val wrap = valueContext(active, itemDef, node = true)
                        m[compactIri(wrap, Kw.GRAPH, vocab = true)] = compactedItem
                        itemObject[Kw.ID]?.let { m[compactIri(wrap, Kw.ID, vocab = true)] = JsonPrimitive(compactIri(wrap, (it as JsonPrimitive).content)) }
                        itemObject[Kw.INDEX]?.let { m[compactIri(wrap, Kw.INDEX, vocab = true)] = it }
                        LdExpansion.addValue(nestResult, itemProperty, JsonObject(m), asArray)
                    }
                } else if (!jsonLiteral && (Kw.LANGUAGE in container || Kw.INDEX in container || Kw.ID in container || Kw.TYPE in container) && Kw.GRAPH !in container) {
                    val keyToCompact = when {
                        Kw.LANGUAGE in container -> Kw.LANGUAGE
                        Kw.INDEX in container -> Kw.INDEX
                        Kw.ID in container -> Kw.ID
                        else -> Kw.TYPE
                    }
                    // The compacted item names its keywords with the context it was compacted with (the term's own one).
                    val itemContext = itemContext(active, itemDef, itemObject)
                    var containerKey = compactIri(itemContext, keyToCompact, vocab = true)
                    val indexKey = itemDef?.index ?: Kw.INDEX
                    var mapKey: String? = null
                    if (Kw.LANGUAGE in container && itemObject != null && Kw.VALUE in itemObject) {
                        if (compactedItem is JsonObject) compactedItem = compactedItem.getValue(compactIri(itemContext, Kw.VALUE, vocab = true))
                        mapKey = (itemObject[Kw.LANGUAGE] as? JsonPrimitive)?.content
                    } else if (Kw.INDEX in container && indexKey == Kw.INDEX) {
                        mapKey = (itemObject?.get(Kw.INDEX) as? JsonPrimitive)?.content
                    } else if (Kw.INDEX in container) {
                        val expandedIndexKey = p.expandIri(active, indexKey, vocab = true) ?: indexKey
                        containerKey = compactIri(itemContext, expandedIndexKey, vocab = true)
                        val ci = compactedItem
                        // A typed index term (such as @type @vocab) is not chosen for the bare IRI, but the item names
                        // the property with it: use the item's key that expands to the index property.
                        if (ci is JsonObject && containerKey !in ci) {
                            ci.keys.firstOrNull { p.expandIri(itemContext, it, vocab = true) == expandedIndexKey }?.let { containerKey = it }
                        }
                        if (ci is JsonObject && containerKey in ci) {
                            val cv = ci.getValue(containerKey)
                            val m = LinkedHashMap(ci)
                            val firstExpanded = (itemObject?.get(expandedIndexKey) as? JsonArray)?.firstOrNull()
                            if (cv is JsonPrimitive && cv.isString) {
                                mapKey = indexMapKey(active, indexKey, cv.content, firstExpanded)
                                if (mapKey != null) m.remove(containerKey)
                            } else if (cv is JsonArray && cv.isNotEmpty() && (cv[0] as? JsonPrimitive)?.isString == true) {
                                // Only a string becomes the key (as jsonld.js); otherwise every value stays and @none is used.
                                mapKey = indexMapKey(active, indexKey, (cv[0] as JsonPrimitive).content, firstExpanded)
                                if (mapKey != null) {
                                    m.remove(containerKey)
                                    if (cv.size == 2) m[containerKey] = cv[1] else if (cv.size > 2) m[containerKey] = JsonArray(cv.drop(1))
                                }
                            }
                            compactedItem = JsonObject(m)
                        }
                    } else if (Kw.ID in container) {
                        val ci = compactedItem
                        if (ci is JsonObject && containerKey in ci) {
                            // Expansion reads the key with the outer context, so the item's @id is compacted again with
                            // it rather than taken from the term's scoped context.
                            val id = (itemObject?.get(Kw.ID) as? JsonPrimitive)?.content
                            mapKey = id?.let { compactIri(active, it) } ?: (ci.getValue(containerKey) as? JsonPrimitive)?.content
                            compactedItem = JsonObject(LinkedHashMap(ci).apply { remove(containerKey) })
                        }
                    } else {
                        val ci = compactedItem
                        if (ci is JsonObject && containerKey in ci) {
                            val kv = ci.getValue(containerKey)
                            val m = LinkedHashMap(ci)
                            m.remove(containerKey)
                            if (kv !is JsonNull) {
                                val arr = kv.asList()
                                // Expansion reads the key with the outer context, not the term's scoped one the item was
                                // compacted with, so the key is the first type compacted again with the outer context.
                                val firstType = (itemObject?.get(Kw.TYPE)?.asList()?.firstOrNull() as? JsonPrimitive)?.content
                                mapKey = firstType?.let { compactIri(active, it, vocab = true) } ?: (arr[0] as? JsonPrimitive)?.content
                                if (arr.size == 2) m[containerKey] = arr[1] else if (arr.size > 2) m[containerKey] = JsonArray(arr.drop(1))
                            }
                            compactedItem = JsonObject(m)
                        }
                        val ci2 = compactedItem
                        if (ci2 is JsonObject && ci2.size == 1 && p.expandIri(itemContext, ci2.keys.first(), vocab = true) == Kw.ID) {
                            compactedItem = compact(active, itemProperty, JsonObject(mapOf(Kw.ID to itemObject!!.getValue(Kw.ID)))) ?: JsonNull
                        }
                    }
                    addToMap(nestResult, itemProperty, mapKey ?: compactIri(active, Kw.NONE, vocab = true), compactedItem, asArray)
                } else if (jsonLiteral) {
                    // A JSON literal compacted to its raw value is one value even when it is an array: expanding the
                    // term reads the whole value back as the literal, so it is neither flattened nor wrapped.
                    // The term holds exactly one literal; a second one moves them all to the full IRI as value objects.
                    val literal = { v: JsonElement -> JsonObject(mapOf(compactIri(active, Kw.VALUE, vocab = true) to v, compactIri(active, Kw.TYPE, vocab = true) to JsonPrimitive(Kw.JSON))) }
                    val first = nestResult.remove(itemProperty)
                    if (first == null && expandedProperty !in result) {
                        nestResult[itemProperty] = compactedItem
                    } else {
                        if (first != null) LdExpansion.addValue(result, expandedProperty, literal(first), asArray = true)
                        LdExpansion.addValue(result, expandedProperty, literal(compactedItem), asArray = true)
                    }
                } else {
                    LdExpansion.addValue(nestResult, itemProperty, compactedItem, asArray)
                }
                if (nest != null) result[nest] = JsonObject(nestResult)
            }
        }
        return JsonObject(result)
    }

    /**
     * The context a property's value is expanded with: an object that is not a value object or a node reference
     * (a node, list or graph) drops type-scoped contexts, and every value takes the term's own scoped context, so
     * keyword aliases written there must come from it.
     */
    private fun valueContext(active: ActiveContext, def: TermDef?, node: Boolean): ActiveContext {
        var c = active
        if (node) c.previous?.let { c = it }
        if (def?.hasContext == true) c = p.process(c, def.context, def.baseUrl, overrideProtected = true)
        return c
    }

    /**
     * The context [compact] gives the keys of a map item: [valueContext], and for a node also the type-scoped contexts
     * of its types (looked up with the context before them, as [compact] does).
     */
    private fun itemContext(active: ActiveContext, def: TermDef?, item: JsonObject?): ActiveContext {
        val node = item != null && Kw.VALUE !in item && !(Kw.ID in item && item.size == 1)
        var c = valueContext(active, def, node)
        if (!node || item == null || Kw.TYPE !in item) return c
        val typeContext = c
        val types = item.getValue(Kw.TYPE).asList().map { compactIri(typeContext, (it as JsonPrimitive).content, vocab = true) }.sorted()
        for (t in types) {
            val d = typeContext.terms[t]
            if (d?.hasContext == true) c = p.process(c, d.context, d.baseUrl, propagateIn = false)
        }
        return c
    }

    /**
     * [term], unless it nests under an @nest alias that has its own scoped context: expansion reads the nested object
     * with that context, where the term, its values and the keys inside them can mean something else, so the value is
     * written under the full IRI [iri] outside the nest instead.
     */
    private fun nestedOrFull(active: ActiveContext, term: String, iri: String): String {
        val nest = active.terms[term]?.nest ?: return term
        checkNest(active, nest)
        return if (active.terms[nest]?.hasContext == true) iri else term
    }

    private fun checkNest(active: ActiveContext, nest: String) {
        if (nest != Kw.NEST && p.expandIri(active, nest, vocab = true) != Kw.NEST) throw JsonLdError("invalid @nest value")
    }

    private fun nestMap(result: Map<String, JsonElement>, nest: String): MutableMap<String, JsonElement> =
        LinkedHashMap((result[nest] as? JsonObject) ?: emptyMap())

    private fun addToMap(target: MutableMap<String, JsonElement>, property: String, mapKey: String, value: JsonElement, asArray: Boolean) {
        val map = LinkedHashMap((target[property] as? JsonObject) ?: emptyMap())
        LdExpansion.addValue(map, mapKey, value, asArray)
        target[property] = JsonObject(map)
    }

    /** IRI compaction (API section 4.4). */
    fun compactIri(active: ActiveContext, iri: String, value: JsonElement? = null, vocab: Boolean = false, reverse: Boolean = false): String {
        if (vocab && iri in active.inverse) {
            selectTerm(active, iri, value, reverse)?.let { return it }
        }
        val activeVocab = active.vocab
        if (vocab && activeVocab != null && iri.startsWith(activeVocab) && iri.length > activeVocab.length) {
            val suffix = iri.substring(activeVocab.length)
            // A suffix with a colon reads as an IRI or a compact IRI and one like "@id" as a keyword, so a suffix is
            // used only if it expands back.
            if (suffix !in active.terms && p.expandIri(active, suffix, vocab = true) == iri) return suffix
        }
        var compactIri: String? = null
        for ((term, def) in active.terms) {
            val mapping = def.iri ?: continue
            if (mapping == iri || !iri.startsWith(mapping) || !def.prefix) continue
            // "x://..." would read as an IRI with an authority and not expand the prefix.
            if (iri.startsWith("//", mapping.length)) continue
            val candidate = term + ":" + iri.substring(mapping.length)
            val shorter = compactIri == null || candidate.length < compactIri.length ||
                (candidate.length == compactIri.length && candidate < compactIri)
            if ((shorter && candidate !in active.terms) || (active.terms[candidate]?.iri == iri && value == null)) compactIri = candidate
        }
        if (compactIri != null) return compactIri
        if (LdIri.hasScheme(iri)) {
            val parts = LdIri.parse(iri)
            if (parts.authority == null && active.terms[parts.scheme]?.prefix == true) throw JsonLdError("IRI confused with prefix", iri)
        }
        val base = active.base
        if (!vocab && base != null && p.options.compactToRelative && !LdIri.isBlankNode(iri)) {
            val relative = LdIri.relativize(base, iri)
            return if (Kw.hasKeywordForm(relative)) "./$relative" else relative
        }
        return iri
    }

    private fun selectTerm(active: ActiveContext, iri: String, valueIn: JsonElement?, reverse: Boolean): String? {
        var value = valueIn
        val defaultLanguage = when {
            active.language != null -> active.language!!.lowercase() + (active.direction?.let { "_$it" } ?: "")
            active.direction != null -> "_${active.direction}"
            else -> Kw.NONE
        }
        (value as? JsonObject)?.get(Kw.PRESERVE)?.let { if (it !is JsonNull) value = it.asList().first() }
        val obj = value as? JsonObject
        val containers = ArrayList<String>()
        var typeLanguage = Kw.LANGUAGE
        var typeLanguageValue: String? = Kw.NULL
        if (obj != null && Kw.INDEX in obj && !LdExpansion.isGraphObject(obj)) {
            containers.add(Kw.INDEX)
            containers.add(Kw.INDEX + Kw.SET)
        }
        val isList = obj != null && Kw.LIST in obj
        val indexedJson = obj != null && Kw.VALUE in obj && Kw.INDEX in obj && obj[Kw.TYPE] == JsonPrimitive(Kw.JSON)
        if (reverse) {
            typeLanguage = Kw.TYPE
            typeLanguageValue = Kw.REVERSE
            containers.add(Kw.SET)
        } else if (isList) {
            if (Kw.INDEX !in obj!!) containers.add(Kw.LIST)
            val list = obj.getValue(Kw.LIST).asList()
            var commonType: String? = null
            var commonLanguage: String? = if (list.isEmpty()) defaultLanguage else null
            for (item in list) {
                var itemLanguage = Kw.NONE
                var itemType = Kw.NONE
                val io = item as? JsonObject
                if (io != null && Kw.VALUE in io) {
                    when {
                        Kw.DIRECTION in io -> itemLanguage = ((io[Kw.LANGUAGE] as? JsonPrimitive)?.content?.lowercase() ?: "") + "_" + (io.getValue(Kw.DIRECTION) as JsonPrimitive).content
                        Kw.LANGUAGE in io -> itemLanguage = (io.getValue(Kw.LANGUAGE) as JsonPrimitive).content.lowercase()
                        Kw.TYPE in io -> itemType = (io.getValue(Kw.TYPE) as JsonPrimitive).content
                        else -> itemLanguage = Kw.NULL
                    }
                } else {
                    itemType = Kw.ID
                }
                if (commonLanguage == null) commonLanguage = itemLanguage
                else if (itemLanguage != commonLanguage && io != null && Kw.VALUE in io) commonLanguage = Kw.NONE
                if (commonType == null) commonType = itemType
                else if (itemType != commonType) commonType = Kw.NONE
                if (commonLanguage == Kw.NONE && commonType == Kw.NONE) break
            }
            if (commonLanguage == null) commonLanguage = Kw.NONE
            if (commonType == null) commonType = Kw.NONE
            if (commonType != Kw.NONE) {
                typeLanguage = Kw.TYPE
                typeLanguageValue = commonType
            } else {
                typeLanguageValue = commonLanguage
            }
        } else if (obj != null && LdExpansion.isGraphObject(obj)) {
            if (Kw.INDEX in obj) {
                containers.add(Kw.GRAPH + Kw.INDEX)
                containers.add(Kw.GRAPH + Kw.INDEX + Kw.SET)
            }
            if (Kw.ID in obj) {
                containers.add(Kw.GRAPH + Kw.ID)
                containers.add(Kw.GRAPH + Kw.ID + Kw.SET)
            }
            containers.add(Kw.GRAPH)
            containers.add(Kw.GRAPH + Kw.SET)
            containers.add(Kw.SET)
            if (Kw.INDEX !in obj) {
                containers.add(Kw.GRAPH + Kw.INDEX)
                containers.add(Kw.GRAPH + Kw.INDEX + Kw.SET)
            }
            if (Kw.ID !in obj) {
                containers.add(Kw.GRAPH + Kw.ID)
                containers.add(Kw.GRAPH + Kw.ID + Kw.SET)
            }
            containers.add(Kw.INDEX)
            containers.add(Kw.INDEX + Kw.SET)
            typeLanguage = Kw.TYPE
            typeLanguageValue = Kw.ID
        } else {
            if (obj != null && Kw.VALUE in obj) {
                if (Kw.DIRECTION in obj && Kw.INDEX !in obj) {
                    typeLanguageValue = ((obj[Kw.LANGUAGE] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase() ?: "") +
                        ((obj[Kw.DIRECTION] as? JsonPrimitive)?.takeIf { it.isString }?.let { "_" + it.content.lowercase() } ?: "")
                    containers.add(Kw.LANGUAGE)
                    containers.add(Kw.LANGUAGE + Kw.SET)
                } else if (Kw.LANGUAGE in obj && Kw.INDEX !in obj) {
                    (obj.getValue(Kw.LANGUAGE) as? JsonPrimitive)?.takeIf { it.isString }?.let { typeLanguageValue = it.content.lowercase() }
                    containers.add(Kw.LANGUAGE)
                    containers.add(Kw.LANGUAGE + Kw.SET)
                } else if (Kw.TYPE in obj) {
                    typeLanguage = Kw.TYPE
                    typeLanguageValue = (obj.getValue(Kw.TYPE) as JsonPrimitive).content
                }
            } else {
                typeLanguage = Kw.TYPE
                typeLanguageValue = Kw.ID
                containers.add(Kw.ID)
                containers.add(Kw.ID + Kw.SET)
                containers.add(Kw.TYPE)
                containers.add(Kw.SET + Kw.TYPE)
            }
            if (!indexedJson) containers.add(Kw.SET)
        }
        // A term of type @json reads its whole value as the literal, so an indexed JSON value object needs an @index
        // container (and no @json type, see below); otherwise it is written under the full IRI.
        if (!indexedJson) containers.add(Kw.NONE)
        if (!p.options.json10 && (obj == null || Kw.INDEX !in obj)) {
            containers.add(Kw.INDEX)
            containers.add(Kw.INDEX + Kw.SET)
        }
        if (!p.options.json10 && obj != null && Kw.VALUE in obj && obj.size == 1) {
            containers.add(Kw.LANGUAGE)
            containers.add(Kw.LANGUAGE + Kw.SET)
        }
        val tlv = typeLanguageValue ?: Kw.NULL
        val preferred = ArrayList<String>()
        if (tlv == Kw.REVERSE) preferred.add(Kw.REVERSE)
        if ((tlv == Kw.REVERSE || tlv == Kw.ID) && obj != null && Kw.ID in obj) {
            val id = obj.getValue(Kw.ID)
            if (id !is JsonPrimitive || !id.isString) throw JsonLdError("invalid @id value")
            val compacted = compactIri(active, id.content, vocab = true)
            if (active.terms[compacted]?.iri == id.content) {
                preferred.add(Kw.VOCAB)
                preferred.add(Kw.ID)
            } else {
                preferred.add(Kw.ID)
                preferred.add(Kw.VOCAB)
            }
            preferred.add(Kw.NONE)
        } else {
            preferred.add(tlv)
            preferred.add(Kw.NONE)
            if (isList && obj!!.getValue(Kw.LIST).asList().isEmpty()) typeLanguage = Kw.ANY
        }
        preferred.add(Kw.ANY)
        for (v in ArrayList(preferred)) {
            val i = v.indexOf('_')
            if (i >= 0) preferred.add(v.substring(i))
        }
        // Expansion reads a @json term's whole value as the literal before any container, so no @json term (an @index
        // container included) can carry the index: only an untyped @index term or the full IRI keeps it.
        if (indexedJson) preferred.remove(Kw.JSON)
        val containerMap = active.inverse.getValue(iri)
        for (container in containers) {
            val tl = containerMap[container] ?: continue
            val valueMap = tl.getValue(typeLanguage)
            for (pv in preferred) valueMap[pv]?.let { return it }
        }
        return null
    }

    /**
     * Whether [def]'s container keys its map by the @index keyword. An @index container with its own index key
     * (property-based index) keys it by that property, so an @index keyword of the value has to stay in the value.
     */
    private fun carriesIndex(def: TermDef?): Boolean = def?.has(Kw.INDEX) == true && (def.index == null || def.index == Kw.INDEX)

    /** Value compaction (API section 6.3). */
    private fun compactValue(active: ActiveContext, activeProperty: String?, value: JsonObject): JsonElement {
        var result: JsonElement = value
        val def = active.term(activeProperty)
        val language: String? = if (def?.hasLanguage == true) def.language else active.language
        val direction: String? = if (def?.hasDirection == true) def.direction else active.direction
        val type = def?.type
        // An @index the term's container does not carry must stay in the value object (as jsonld.js keeps it); a
        // container whose @index names a property carries that property, not the keyword.
        val carried = carriesIndex(def)
        val preserveIndex = Kw.INDEX in value && !carried
        if (Kw.ID in value && (value.size == 1 || (value.size == 2 && Kw.INDEX in value))) {
            // A node reference whose @index no container carries stays a node object, so the index survives.
            val id = (value.getValue(Kw.ID) as JsonPrimitive).content
            if (preserveIndex) return value
            if (type == Kw.ID) result = JsonPrimitive(compactIri(active, id))
            else if (type == Kw.VOCAB) result = JsonPrimitive(compactIri(active, id, vocab = true))
        } else if (Kw.VALUE !in value) {
            return value
        } else if (Kw.TYPE in value && type != null && value.getValue(Kw.TYPE) == JsonPrimitive(type) && !preserveIndex) {
            result = value.getValue(Kw.VALUE)
        } else if (type == Kw.NONE || (Kw.TYPE in value && (preserveIndex || value.getValue(Kw.TYPE) != type?.let(::JsonPrimitive)))) {
            value[Kw.TYPE]?.let { t ->
                val types = t.asList().map { JsonPrimitive(compactIri(active, (it as JsonPrimitive).content, vocab = true)) }
                result = JsonObject(LinkedHashMap(value).apply { put(Kw.TYPE, if (t is JsonArray) JsonArray(types) else types.single()) })
            }
        } else if (!(value[Kw.VALUE] is JsonPrimitive && (value.getValue(Kw.VALUE) as JsonPrimitive).isString)) {
            if (Kw.INDEX !in value || carried) result = value.getValue(Kw.VALUE)
        } else {
            val vl = (value[Kw.LANGUAGE] as? JsonPrimitive)?.content
            val vd = (value[Kw.DIRECTION] as? JsonPrimitive)?.content
            val languageMatches = (vl != null && language != null && vl.equals(language, ignoreCase = true)) || (language == null && vl == null)
            val directionMatches = (direction != null && vd == direction) || (direction == null && vd == null)
            if (languageMatches && directionMatches && (Kw.INDEX !in value || carried)) result = value.getValue(Kw.VALUE)
        }
        val r = result
        // Only a value object kept as an object has keywords to compact; a value taken out of @value (a JSON literal
        // among them) is returned as it is.
        if (r is JsonObject && r !== value[Kw.VALUE]) {
            result = JsonObject(LinkedHashMap<String, JsonElement>().apply { for ((k, v) in r) put(compactIri(active, k, vocab = true), v) })
        }
        return result
    }
}
