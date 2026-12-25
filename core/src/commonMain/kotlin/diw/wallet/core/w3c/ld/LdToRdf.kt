package diw.wallet.core.w3c.ld

import diw.wallet.core.util.Jcs
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Node map generation (API section 7.2) and deserialization of JSON-LD to RDF (section 8.1). */
internal class LdToRdf(private val p: LdProcessor) {
    private val issued = HashMap<String, String>()
    private var counter = 0

    private fun issue(id: String?): String {
        if (id != null) issued[id]?.let { return it }
        val fresh = "_:b${counter++}"
        if (id != null) issued[id] = fresh
        return fresh
    }

    /** graph name to subject to property to values; "@id", "@type" and "@index" entries are kept as in the API. */
    private val nodeMap = LinkedHashMap<String, LinkedHashMap<String, LinkedHashMap<String, Any>>>()

    private class ListHolder(val items: MutableList<JsonElement> = ArrayList())

    private fun graph(name: String) = nodeMap.getOrPut(name) { LinkedHashMap() }

    /** A property's values in order, with a set beside them so that adding a value only once stays linear. */
    private class Values : ArrayList<JsonElement>() {
        val seen = HashSet<JsonElement>()
    }

    private fun values(node: LinkedHashMap<String, Any>, property: String): MutableList<JsonElement> =
        node.getOrPut(property) { Values() } as Values

    private fun addUnique(list: MutableList<JsonElement>, value: JsonElement) {
        if (list is Values) {
            if (list.seen.add(value)) list.add(value)
        } else if (value !in list) {
            list.add(value)
        }
    }

    private fun generate(element: JsonElement, activeGraph: String, activeSubject: Any?, activeProperty: String?, list: ListHolder?) {
        if (element is JsonArray) {
            for (item in element) generate(item, activeGraph, activeSubject, activeProperty, list)
            return
        }
        val el = LinkedHashMap((element as? JsonObject) ?: return)
        val graph = graph(activeGraph)
        val subjectNode = (activeSubject as? String)?.let { graph[it] }
        el[Kw.TYPE]?.let { t ->
            fun relabel(v: JsonElement): JsonElement =
                (v as? JsonPrimitive)?.takeIf { it.isString && LdIri.isBlankNode(it.content) }?.let { JsonPrimitive(issue(it.content)) } ?: v
            el[Kw.TYPE] = if (t is JsonArray) JsonArray(t.map(::relabel)) else relabel(t)
        }
        if (Kw.VALUE in el) {
            val v = JsonObject(el)
            if (list == null) addUnique(values(subjectNode!!, activeProperty!!), v) else list.items.add(v)
        } else if (Kw.LIST in el) {
            val result = ListHolder()
            generate(el.getValue(Kw.LIST), activeGraph, activeSubject, activeProperty, result)
            val listObject = JsonObject(mapOf(Kw.LIST to JsonArray(result.items)))
            if (list == null) values(subjectNode!!, activeProperty!!).add(listObject) else list.items.add(listObject)
        } else {
            // An @id that expanded to nothing (a keyword-like IRI): the node and the reference to it are left out.
            if (el[Kw.ID] is JsonNull) return
            val id = el.remove(Kw.ID)?.let { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }?.let { if (LdIri.isBlankNode(it)) issue(it) else it } ?: issue(null)
            val node = graph.getOrPut(id) { linkedMapOf<String, Any>(Kw.ID to id) }
            val reference = JsonObject(mapOf(Kw.ID to JsonPrimitive(id)))
            if (activeSubject is JsonObject) {
                addUnique(values(node, activeProperty!!), activeSubject)
            } else if (activeProperty != null) {
                if (list == null) addUnique(values(subjectNode!!, activeProperty), reference) else list.items.add(reference)
            }
            el.remove(Kw.TYPE)?.let { t -> val types = values(node, Kw.TYPE); t.asList().forEach { addUnique(types, it) } }
            el.remove(Kw.INDEX)?.let { idx ->
                val existing = node[Kw.INDEX]
                if (existing != null && existing != idx) throw JsonLdError("conflicting indexes")
                node[Kw.INDEX] = idx
            }
            el.remove(Kw.REVERSE)?.let { r ->
                val referenced = JsonObject(mapOf(Kw.ID to JsonPrimitive(id)))
                for ((property, vs) in r as JsonObject) {
                    for (v in vs.asList()) generate(v, activeGraph, referenced, property, null)
                }
            }
            el.remove(Kw.GRAPH)?.let { generate(it, id, null, null, null) }
            el.remove(Kw.INCLUDED)?.let { generate(it, activeGraph, null, null, null) }
            for (key in el.keys.sorted()) {
                val property = if (LdIri.isBlankNode(key)) issue(key) else key
                values(node, property)
                generate(el.getValue(key), activeGraph, id, property, null)
            }
        }
    }

    fun toRdf(expanded: JsonArray): List<Quad> {
        generate(expanded, Kw.DEFAULT, null, null, null)
        val quads = ArrayList<Quad>()
        for (graphName in nodeMap.keys.sorted()) {
            val graphTerm: RdfTerm? = when {
                graphName == Kw.DEFAULT -> null
                LdIri.isBlankNode(graphName) -> BlankNode(graphName.removePrefix("_:"))
                LdIri.isWellFormed(graphName) -> Iri(graphName)
                else -> continue
            }
            val graph = nodeMap.getValue(graphName)
            for (subject in graph.keys.sorted()) {
                val s = resource(subject) ?: continue
                val node = graph.getValue(subject)
                for (property in node.keys.sorted()) {
                    if (property == Kw.TYPE) {
                        for (t in values(node, property)) {
                            val type = (t as? JsonPrimitive)?.takeIf { it.isString }?.content ?: continue
                            val o = resource(type) ?: continue
                            quads.add(Quad(s, Iri(RDF_TYPE), o, graphTerm))
                        }
                    } else if (!Kw.isKeyword(property)) {
                        if (LdIri.isBlankNode(property) && !p.options.produceGeneralizedRdf) continue
                        if (!LdIri.isBlankNode(property) && !LdIri.isWellFormed(property)) continue
                        for (item in values(node, property)) {
                            val triples = ArrayList<Triple<RdfTerm, String, RdfTerm>>()
                            val o = objectToRdf(item as JsonObject, triples) ?: continue
                            quads.add(Quad(s, Iri(property), o, graphTerm))
                            triples.forEach { (ts, tp, to) -> quads.add(Quad(ts, Iri(tp), to, graphTerm)) }
                        }
                    }
                }
            }
        }
        return quads.distinct()
    }

    private fun resource(id: String): RdfTerm? = when {
        LdIri.isBlankNode(id) -> BlankNode(id.removePrefix("_:"))
        LdIri.isWellFormed(id) -> Iri(id)
        else -> null
    }

    /** Object to RDF (API section 8.2); list triples are added to [triples]. */
    private fun objectToRdf(item: JsonObject, triples: MutableList<Triple<RdfTerm, String, RdfTerm>>): RdfTerm? {
        if (Kw.VALUE !in item && Kw.LIST !in item) {
            val id = (item[Kw.ID] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
            return resource(id)
        }
        if (Kw.LIST in item) return listToRdf(item.getValue(Kw.LIST).asList(), triples)
        val value = item.getValue(Kw.VALUE)
        var datatype = (item[Kw.TYPE] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (datatype != null && datatype != Kw.JSON && !LdIri.isWellFormed(datatype)) return null
        val language = item[Kw.LANGUAGE]?.let { l ->
            val tag = (l as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
            if (!LanguageTags.isWellFormed(tag)) return null
            tag
        }
        var text: String? = null
        if (datatype == Kw.JSON) {
            text = Jcs.canonicalize(value)
            datatype = RDF_JSON
        } else if (value is JsonPrimitive && !value.isString && (value.content == "true" || value.content == "false")) {
            text = value.content
            if (datatype == null) datatype = XSD_BOOLEAN
        } else if (value is JsonPrimitive && value !is JsonNull && !value.isString) {
            val number = value.content
            if (!isIntegral(number) || datatype == XSD_DOUBLE || datatype == XSD_FLOAT) {
                text = xsdDouble(number)
                if (datatype == null) datatype = XSD_DOUBLE
            } else {
                text = integerText(number)
                if (datatype == null) datatype = XSD_INTEGER
            }
        } else if (datatype == null) {
            datatype = if (language != null) RDF_LANG_STRING else XSD_STRING
        }
        if (text == null) {
            if (value !is JsonPrimitive || !value.isString) return null
            text = value.content
        }
        val direction = (item[Kw.DIRECTION] as? JsonPrimitive)?.content
        if (direction != null && p.options.rdfDirection == "i18n-datatype") {
            return Literal(text, "https://www.w3.org/ns/i18n#${language?.lowercase() ?: ""}_$direction")
        }
        if (direction != null && p.options.rdfDirection == "compound-literal") {
            val node = BlankNode(issue(null).removePrefix("_:"))
            triples.add(Triple(node, RDF_VALUE, Literal(text)))
            if (language != null) triples.add(Triple(node, RDF_LANGUAGE, Literal(language.lowercase())))
            triples.add(Triple(node, RDF_DIRECTION, Literal(direction)))
            return node
        }
        return if (language != null) Literal(text, RDF_LANG_STRING, language) else Literal(text, datatype!!)
    }

    private fun listToRdf(list: List<JsonElement>, triples: MutableList<Triple<RdfTerm, String, RdfTerm>>): RdfTerm {
        if (list.isEmpty()) return Iri(RDF_NIL)
        val nodes = list.map { BlankNode(issue(null).removePrefix("_:")) }
        for ((i, item) in list.withIndex()) {
            val o = objectToRdf(item as JsonObject, triples)
            if (o != null) triples.add(Triple(nodes[i], RDF_FIRST, o))
            triples.add(Triple(nodes[i], RDF_REST, if (i + 1 < nodes.size) nodes[i + 1] else Iri(RDF_NIL)))
        }
        return nodes[0]
    }

    companion object {
        private const val RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
        const val RDF_TYPE = RDF + "type"
        private const val RDF_FIRST = RDF + "first"
        private const val RDF_REST = RDF + "rest"
        private const val RDF_NIL = RDF + "nil"
        private const val RDF_VALUE = RDF + "value"
        private const val RDF_LANGUAGE = RDF + "language"
        private const val RDF_DIRECTION = RDF + "direction"
        private const val RDF_JSON = RDF + "JSON"
        private const val XSD = "http://www.w3.org/2001/XMLSchema#"
        private const val XSD_BOOLEAN = XSD + "boolean"
        private const val XSD_INTEGER = XSD + "integer"
        private const val XSD_DOUBLE = XSD + "double"
        private const val XSD_FLOAT = XSD + "float"

        /** A JSON number as digits and a power of ten: value = digits x 10^exponent, digits without leading zeros. */
        private class Decimal(val negative: Boolean, val digits: String, val exponent: Int)

        private fun decimal(number: String): Decimal {
            var s = number.trim()
            val negative = s.startsWith("-")
            s = s.removePrefix("-").removePrefix("+")
            var exp = 0
            val e = s.indexOfFirst { it == 'e' || it == 'E' }
            if (e >= 0) {
                exp = s.substring(e + 1).toInt()
                s = s.substring(0, e)
            }
            val dot = s.indexOf('.')
            if (dot >= 0) {
                exp -= s.length - dot - 1
                s = s.removeRange(dot, dot + 1)
            }
            s = s.trimStart('0')
            if (s.isEmpty()) return Decimal(false, "0", 0)
            val trimmed = s.trimEnd('0')
            exp += s.length - trimmed.length
            return Decimal(negative, trimmed, exp)
        }

        /** An integer value below 10^21, which RDF writes as xsd:integer. */
        fun isIntegral(number: String): Boolean {
            val d = decimal(number)
            return d.exponent >= 0 && d.digits.length + d.exponent <= 21
        }

        private fun integerText(number: String): String {
            val d = decimal(number)
            if (d.digits == "0") return "0"
            return (if (d.negative) "-" else "") + d.digits + "0".repeat(d.exponent)
        }

        /** The canonical xsd:double form ("1.1E0"), as Titanium formats it (16 significant digits, half-even rounding). */
        fun xsdDouble(number: String): String {
            val d = decimal(number)
            if (d.digits == "0") return "0.0E0"
            var digits = d.digits
            var exponent = d.exponent + digits.length - 1
            if (digits.length > 16) {
                val keep = digits.substring(0, 16)
                val rest = digits.substring(16)
                val roundUp = rest[0] > '5' || (rest[0] == '5' && (rest.drop(1).any { it != '0' } || (keep.last() - '0') % 2 == 1))
                digits = if (roundUp) increment(keep) else keep
                if (digits.length > 16) {
                    digits = digits.substring(0, 16)
                    exponent++
                }
                digits = digits.trimEnd('0').ifEmpty { "0" }
            }
            val mantissa = digits.substring(0, 1) + "." + digits.substring(1).ifEmpty { "0" }
            return (if (d.negative) "-" else "") + mantissa + "E" + exponent
        }

        private fun increment(digits: String): String {
            val chars = digits.toCharArray()
            var i = chars.size - 1
            while (i >= 0) {
                if (chars[i] == '9') {
                    chars[i] = '0'
                    i--
                } else {
                    chars[i] = chars[i] + 1
                    return chars.concatToString()
                }
            }
            return "1" + chars.concatToString()
        }
    }
}
