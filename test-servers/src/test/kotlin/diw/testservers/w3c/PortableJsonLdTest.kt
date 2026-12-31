package diw.testservers.w3c

import com.apicatalog.jsonld.JsonLdError
import com.apicatalog.jsonld.JsonLdErrorCode
import com.apicatalog.jsonld.JsonLdOptions
import com.apicatalog.jsonld.api.CompactionApi
import com.apicatalog.jsonld.api.ExpansionApi
import com.apicatalog.jsonld.api.ToRdfApi
import com.apicatalog.jsonld.document.JsonDocument
import com.apicatalog.jsonld.loader.DocumentLoader
import diw.wallet.core.w3c.ld.BlankNode
import diw.wallet.core.w3c.ld.Iri
import diw.wallet.core.w3c.ld.JsonLd
import diw.wallet.core.w3c.ld.LdContextLoader
import diw.wallet.core.w3c.ld.Literal
import diw.wallet.core.w3c.ld.Quad
import diw.wallet.core.w3c.ld.RDF_LANG_STRING
import diw.wallet.core.w3c.ld.Rdfc10
import diw.wallet.core.w3c.ld.XSD_STRING
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import java.io.File
import java.io.StringReader
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The common JSON-LD processor against Titanium JSON-LD (the JVM library the wallet used before), with the same
 * bundled contexts and the same safe mode (undefined terms fail): expansion, compaction with the document's own
 * context and RDFC-1.0 canonical N-Quads must agree, and a document one refuses the other must refuse too.
 * JsonLdSuiteTest runs the W3C test suite when it is available.
 */
class PortableJsonLdTest {
    private val jsonLd = JsonLd(LdContextLoader.Offline)

    private fun documents(): Map<String, JsonObject> {
        val out = LinkedHashMap<String, JsonObject>()
        val root = File("src/test/resources")
        root.walkTopDown().filter { it.isFile && it.extension in setOf("json", "jsonld") }.sortedBy { it.path }.forEach { f ->
            val doc = runCatching { Json.parseToJsonElement(f.readText()) }.getOrNull() as? JsonObject ?: return@forEach
            if ("@context" in doc) out[f.relativeTo(root).path] = doc
        }
        INLINE.forEachIndexed { i, text -> out["inline-$i"] = Json.parseToJsonElement(text) as JsonObject }
        return out
    }

    @Test
    fun agreesWithTitanium() = runBlocking {
        val docs = documents()
        assertTrue(docs.size >= 20, "only ${docs.size} JSON-LD documents found")
        var agreedFailures = 0
        for ((name, doc) in docs) {
            val ours = runCatching { jsonLd.expand(doc) }
            val theirs = runCatching { Titanium.expand(doc) }
            if (ours.isFailure || theirs.isFailure) {
                if (ours.isFailure != theirs.isFailure) {
                    fail("$name: ours ${ours.exceptionOrNull()?.message ?: "ok"}, Titanium ${theirs.exceptionOrNull()?.message ?: "ok"}")
                }
                agreedFailures++
                continue
            }
            assertTrue(JsonLdCompare.same(theirs.getOrThrow(), ours.getOrThrow()), "$name: expansion differs\n${theirs.getOrThrow()}\n${ours.getOrThrow()}")
            assertEquals(canonical(Titanium.toRdf(doc)), canonical(jsonLd.toRdf(doc)), "$name: canonical N-Quads differ")
            val context = doc.getValue("@context")
            assertTrue(
                JsonLdCompare.same(Titanium.compact(doc, context), jsonLd.compact(doc, context)),
                "$name: compaction differs\n${Titanium.compact(doc, context)}\n${jsonLd.compact(doc, context)}",
            )
        }
        println("JSON-LD: ${docs.size} documents, $agreedFailures refused by both")
    }

    @Test
    fun compactedIrisResolveBack() = runBlocking {
        // Titanium gets these wrong (references that resolve elsewhere) or fails (an aliased @value in a language map),
        // so they are checked by expanding the compacted document again.
        for (text in ROUND_TRIP) {
            val doc = Json.parseToJsonElement(text) as JsonObject
            val compacted = jsonLd.compact(doc, doc.getValue("@context"))
            assertTrue(JsonLdCompare.same(jsonLd.expand(doc), jsonLd.expand(compacted)), "round trip changed IRIs\n$compacted")
        }
    }

    @Test
    fun jsonLiteralArraysKeepTheirShape() = runBlocking {
        val doc = Json.parseToJsonElement(ROUND_TRIP.last()) as JsonObject
        val compacted = jsonLd.compact(doc, doc.getValue("@context"))
        for (key in listOf("a", "b", "c", "d")) assertEquals(doc.getValue(key), compacted[key], "$key in $compacted")
        val objectDoc = Json.parseToJsonElement(ROUND_TRIP.first { "\"literal\"" in it }) as JsonObject
        assertEquals(objectDoc.getValue("p"), jsonLd.compact(objectDoc, objectDoc.getValue("@context"))["p"])
    }

    @Test
    fun remoteScopedContextsActLikeInlineOnes() = runBlocking {
        val scoped = """{"@context":{"a":"https://ex.org/other"}}"""
        // A property-scoped context redefines a protected term whether it is inline or loaded.
        val outer = """{"@protected":true,"a":"https://ex.org/a","p":{"@id":"https://ex.org/p","@context":%s}}"""
        val loader = LdContextLoader(extra = mapOf(
            "https://ex.org/scoped" to scoped,
            "https://ex.org/inner" to """{"@context":{"c":"https://ex.org/c"}}""",
            "https://ex.org/ab" to """{"@context":{"a":"b","b":{"@id":"https://ex.org/b","@context":"inner"}}}""",
            "https://ex.org/ba" to """{"@context":{"b":{"@id":"https://ex.org/b","@context":"inner"},"a":"b"}}""",
        ))
        val ld = JsonLd(loader)
        fun doc(ctx: String, body: String) = Json.parseToJsonElement("""{"@context":$ctx,$body}""") as JsonObject
        val inline = ld.expand(doc(outer.format("""{"a":"https://ex.org/other"}"""), """"p":{"a":"x"}"""))
        val remote = ld.expand(doc(outer.format("\"https://ex.org/scoped\""), """"p":{"a":"x"}"""))
        assertTrue(JsonLdCompare.same(inline, remote), "remote scoped context differs\n$inline\n$remote")
        assertTrue("https://ex.org/other" in remote.toString(), remote.toString())
        // The same holds for a scalar value read as a vocabulary term.
        val vocabOuter = """{"@protected":true,"a":"https://ex.org/a","p":{"@id":"https://ex.org/p","@type":"@vocab","@context":{"a":"https://ex.org/other"}}}"""
        val scalar = ld.expand(doc(vocabOuter, """"p":"a""""))
        val node = ld.expand(doc(vocabOuter, """"p":{"@id":"https://ex.org/other"}"""))
        assertTrue(JsonLdCompare.same(node, scalar), "scalar value differs\n$node\n$scalar")
        // A term referring to a later term with a relative scoped context resolves it against the remote context's URL
        // in either member order.
        val ab = ld.expand(doc("\"https://ex.org/ab\"", """"b":{"c":"v"}"""))
        val ba = ld.expand(doc("\"https://ex.org/ba\"", """"b":{"c":"v"}"""))
        assertTrue(JsonLdCompare.same(ab, ba), "member order changed the result\n$ab\n$ba")
        assertTrue("https://ex.org/c" in ab.toString(), ab.toString())
    }

    @Test
    fun largeArraysStayLinear() = runBlocking<Unit> {
        // 32,000 values of one property: each step must not copy the growing array once per value.
        val values = (1..32_000).joinToString(",")
        val doc = Json.parseToJsonElement("""{"@context":{"p":"https://ex.org/p"},"@id":"https://ex.org/s","p":[$values]}""") as JsonObject
        val started = System.nanoTime()
        val expanded = jsonLd.expand(doc)
        val t1 = System.nanoTime()
        val compacted = jsonLd.compact(doc, doc.getValue("@context"))
        val t2 = System.nanoTime()
        val quads = jsonLd.toRdf(doc)
        val seconds = (System.nanoTime() - started) / 1e9
        println("JSON-LD 32,000 values: %.2f s (expand %.2f, compact %.2f)".format(seconds, (t1 - started) / 1e9, (t2 - t1) / 1e9))
        assertEquals(32_000, (expanded[0] as JsonObject).getValue("https://ex.org/p").let { it as kotlinx.serialization.json.JsonArray }.size)
        assertEquals(32_000, (compacted.getValue("p") as kotlinx.serialization.json.JsonArray).size)
        assertEquals(32_000, quads.size)
        assertTrue(seconds < 20, "took $seconds s")
    }

    @Test
    fun hugeExponentsStayDoubles() = runBlocking {
        // digits + exponent overflowed Int, so 1e2147483647 looked like an integer and was padded with 2^31 zeros.
        for ((number, expected) in listOf("1e2147483647" to "1.0E2147483647", "12e2147483647" to "1.2E2147483648", "1e21" to "1.0E21")) {
            val doc = Json.parseToJsonElement("""{"https://ex.org/p":$number}""") as JsonObject
            val literal = jsonLd.toRdf(doc).single().obj as Literal
            assertEquals(Literal(expected, "http://www.w3.org/2001/XMLSchema#double"), literal, number)
        }
        val small = Json.parseToJsonElement("""{"https://ex.org/p":1e20}""") as JsonObject
        assertEquals(canonical(Titanium.toRdf(small)), canonical(jsonLd.toRdf(small)))
    }

    @Test
    fun twoListsForOneListTermAreRefused() = runBlocking {
        // Both lists would compact to the one term with a @list container; the second must not replace the first.
        val doc = Json.parseToJsonElement(
            """{"@context":{"p":{"@id":"https://ex.org/p","@container":"@list"}},"https://ex.org/p":[{"@list":["first"]},{"@list":["second"]}]}""",
        ) as JsonObject
        val context = doc.getValue("@context")
        val theirs = runCatching { Titanium.compact(doc, context) }
        println("Titanium: ${theirs.getOrNull() ?: theirs.exceptionOrNull()?.message}")
        val ours = runCatching { jsonLd.compact(doc, context) }
        assertTrue(ours.isFailure, "compaction lost a list: ${ours.getOrNull()}")
        if (theirs.isSuccess) assertTrue(!JsonLdCompare.same(jsonLd.expand(doc), jsonLd.expand(theirs.getOrThrow())), "Titanium kept both lists")
        // One list still compacts to the term.
        val one = Json.parseToJsonElement("""{"@context":{"p":{"@id":"https://ex.org/p","@container":"@list"}},"https://ex.org/p":{"@list":["a","b"]}}""") as JsonObject
        val compacted = jsonLd.compact(one, one.getValue("@context"))
        assertEquals("[\"a\",\"b\"]", compacted.getValue("p").toString())
    }

    private fun canonical(quads: List<Quad>): String = Rdfc10.canonicalize(quads).text()

    /** Titanium with an explicit loader over the bundled contexts (no HTTP or file loader). */
    private object Titanium {
        private fun options(): JsonLdOptions {
            val loader = DocumentLoader { url, _ ->
                val text = LdContextLoader.Offline.cached(url.toString()) ?: throw JsonLdError(JsonLdErrorCode.LOADING_DOCUMENT_FAILED, "not bundled")
                JsonDocument.of(StringReader(text)).also { it.documentUrl = URI.create(url.toString()) }
            }
            return JsonLdOptions(loader).apply {
                isOrdered = false
                isProduceGeneralizedRdf = false
                undefinedTermsPolicy = JsonLdOptions.ProcessingPolicy.Fail
            }
        }

        private fun parse(e: JsonElement) = JsonDocument.of(StringReader(e.toString()))

        fun expand(doc: JsonElement): JsonArray = Json.parseToJsonElement(ExpansionApi(parse(doc)).options(options()).get().toString()) as JsonArray

        fun compact(doc: JsonElement, context: JsonElement): JsonObject {
            val ctx = parse(buildJsonObject { put("@context", context) })
            return Json.parseToJsonElement(CompactionApi(parse(doc), ctx).options(options()).get().toString()) as JsonObject
        }

        fun toRdf(doc: JsonElement): List<Quad> = ToRdfApi(parse(doc)).options(options()).get().toList().map { q ->
            fun res(r: com.apicatalog.rdf.RdfResource) = if (r.isBlankNode) BlankNode(r.value.removePrefix("_:")) else Iri(r.value)
            val o = q.`object`
            val obj = when {
                o.isLiteral -> o.asLiteral().let { l ->
                    val lang = l.language.orElse(null)
                    Literal(l.value, if (lang != null) RDF_LANG_STRING else l.datatype ?: XSD_STRING, lang)
                }
                o.isBlankNode -> BlankNode(o.value.removePrefix("_:"))
                else -> Iri(o.value)
            }
            Quad(res(q.subject), Iri(q.predicate.value), obj, q.graphName.orElse(null)?.let(::res))
        }
    }

    companion object {
        /** Documents Titanium compacts wrongly or not at all: relative IRIs needing a guard, index and language maps. */
        private val ROUND_TRIP = listOf(
            // A node reference with an @index its @id or @vocab term's container does not carry stays a node object.
            """{"@context":{"p":{"@id":"https://ex/p","@type":"@id"}},"https://ex/p":[{"@id":"https://ex/n","@index":"key"}]}""",
            """{"@context":{"@vocab":"https://ex/","p":{"@id":"https://ex/p","@type":"@vocab"}},"https://ex/p":[{"@id":"https://ex/n","@index":"key"},{"@id":"https://ex/m"}]}""",
            // A typed value with an @index its term's container does not carry keeps both (the @json type too); Titanium drops the index.
            """{"@context":{"p":{"@id":"https://ex/p","@type":"https://ex/T"}},"https://ex/p":[{"@value":"v","@type":"https://ex/T","@index":"key"}]}""",
            """{"@context":{"p":{"@id":"https://ex/p","@type":"@json"}},"https://ex/p":[{"@value":{"a":1},"@type":"@json","@index":"key"}]}""",
            // A container indexed by a property (its own @index) carries that property, not the keyword: a value's or a
            // node's @index stays in it. Titanium drops the index.
            """{"@context":{"slot":"https://ex/slot","p":{"@id":"https://ex/p","@container":"@index","@index":"slot","@type":"https://ex/T"}},"https://ex/p":[{"@value":"v","@type":"https://ex/T","@index":"key"}]}""",
            """{"@context":{"slot":"https://ex/slot","p":{"@id":"https://ex/p","@container":"@index","@index":"slot"}},"https://ex/p":[{"@value":"v","@index":"key"},{"@value":3,"@index":"n"}]}""",
            """{"@context":{"slot":"https://ex/slot","p":{"@id":"https://ex/p","@container":"@index","@index":"slot"}},"https://ex/p":[{"@id":"https://ex/n","@index":"key","https://ex/slot":[{"@value":"s"}]}]}""",
            // An @index container does not help a @json term (its value is read as the literal); an untyped @index term does.
            """{"@context":{"p":{"@id":"https://ex/p","@type":"@json","@container":"@index"}},"https://ex/p":[{"@value":{"a":1},"@type":"@json","@index":"key"}]}""",
            """{"@context":{"p":{"@id":"https://ex/p","@type":"@json","@container":"@index"},"q":{"@id":"https://ex/p","@container":"@index"}},"https://ex/p":[{"@value":{"a":1},"@type":"@json","@index":"key"},{"@value":[1],"@type":"@json"}]}""",
            // @json terms with map containers: the literal is read before the container, so it is written as itself.
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json","@container":"@index"}},"p":[1,2]}""",
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json","@container":"@language"}},"p":{"en":"x"}}""",
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json","@container":"@id"}},"p":{"a":1}}""",
            // An @id map item whose type-scoped context turns an @id alias into a property (Titanium drops
            // the property).
            """{"@context":{"i":"@id","p":{"@id":"https://ex.org/p","@container":"@id"},"T":{"@id":"https://ex.org/T","@context":{"i":"https://ex.org/i"}}},
               "p":{"https://ex.org/I":{"@type":"T","i":"keep"}}}""",
            // Two JSON literals of one @json term: the term holds one literal, so both keep the full IRI.
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json"}},
               "https://ex.org/p":[{"@value":[1],"@type":"@json"},{"@value":[2],"@type":"@json"}]}""",
            // A @json term with a @list container: one literal is written as itself, and a list of two keeps the full IRI.
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json","@container":"@list"}},"p":[1,2],
               "https://ex.org/p":{"@list":[{"@value":[1],"@type":"@json"},{"@value":{"a":1},"@type":"@json"}]}}""",
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json","@container":"@list"}},"p":{"a":[1]}}""",
            // A @json term without a list container reads {"@list": ...} as one literal, so a list keeps the full IRI.
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json"}},"https://ex.org/p":{"@list":[{"@value":[1,2],"@type":"@json"}]}}""",
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json","@container":"@set"}},
               "https://ex.org/p":{"@list":[{"@value":{"a":1},"@type":"@json"},{"@value":2,"@type":"@json"}]}}""",
            // An @nest alias with its own scoped context: the nested object is read with that context, so a term
            // nested there keeps the full IRI (Titanium nests it and the value moves to https://ex/other).
            """{"@context":{"n":{"@id":"@nest","@context":{"p":"https://ex/other"}},"p":{"@id":"https://ex/p","@nest":"n"}},"https://ex/p":"v"}""",
            """{"@context":{"n":{"@id":"@nest","@context":{"@vocab":"https://other/"}},"p":{"@id":"https://ex/p","@nest":"n"}},
               "https://ex/p":{"https://ex/q":"v"}}""",
            """{"@context":{"n":{"@id":"@nest","@context":{"p":"https://ex/other"}},"p":{"@id":"https://ex/p","@nest":"n"}},"https://ex/p":[]}""",
            // The same term nested under @nest.
            """{"@context":{"p":{"@id":"https://ex.org/p","@type":"@json","@container":"@list","@nest":"@nest"}},"p":[1,2]}""",
            // A custom @index property typed @id: the map key is compacted with the outer context, not the scoped one
            // that redefines the prefix.
            """{"@context":{"x":"https://ex.org/","slot":{"@id":"https://ex.org/slot","@type":"@id"},"p":{"@id":"https://ex.org/p","@container":"@index","@index":"slot","@context":{"x":"https://other.org/"}}},
               "p":{"@none":{"slot":"https://other.org/I","https://ex.org/name":"n"}}}""",
            // A custom @index property read as a vocabulary term with the outer context, while the term's scoped context
            // gives the same name another IRI.
            """{"@context":{"slot":"https://ex.org/slot","p":{"@id":"https://ex.org/p","@container":"@index","@index":"slot","@context":{"slot":"https://ex.org/other"}}},
               "p":{"key":{"slot":"keep","https://ex.org/slot":"k2"}}}""",
            // An @id map whose term's scoped context redefines the prefix: the key is read with the outer context.
            """{"@context":{"x":"https://ex.org/","p":{"@id":"https://ex.org/p","@container":"@id","@context":{"x":"https://other.org/"}}},
               "p":{"https://other.org/I":{"https://ex.org/name":"n"}}}""",
            // A suffix starting with "//" would read as an IRI with an authority, not a compact IRI.
            """{"@context":{"x":{"@id":"https://example.org/","@prefix":true},"p":{"@id":"https://ex.org/p","@type":"@id"}},
               "p":["https://example.org///target","https://example.org/plain"]}""",
            """{"@context":{"@base":"https://example.org/a?old=1","@vocab":"https://example.org/v#","link":{"@type":"@id"}},
               "@id":"https://example.org/a#new","link":["https://example.org/a:b","https://example.org/x/c:d","https://example.org/a?old=1#g",
               "https://example.org/a?new=2","https://example.org/a"]}""",
            // A language map read through an alias of @value (Titanium fails on it).
            """{"@context":{"v":"@value","l":"@language","p":{"@id":"https://ex.org/p","@container":"@language"}},
               "p":{"en":"hello","zh-Hant":["你好","哈囉"]}}""",
            // A term's scoped context that redefines the outer aliases of @list, @graph and @id.
            """{"@context":{"l":"@list","g":"@graph","i":"@id","p":{"@id":"https://ex/p","@context":{"l":"https://ex/l"}},
               "q":{"@id":"https://ex/q","@context":{"g":"https://ex/g","i":"https://ex/i"}}},
               "p":{"@list":["v"]},"q":{"@id":"https://ex/n","@graph":{"@id":"https://ex/m","https://ex/r":"w"}}}""",
            // Map containers whose term's scoped context redefines the outer aliases of @id and @type.
            """{"@context":{"i":"@id","t":"@type","p":{"@id":"https://ex/p","@container":"@id","@context":{"i":"https://ex/i"}},
               "q":{"@id":"https://ex/q","@container":"@type","@context":{"t":"https://ex/t"}}},
               "p":{"https://ex/I":{"i":"keep"}},"q":{"https://ex/T":{"t":"keep"}}}""",
            // A type map whose term's scoped context maps a prefix elsewhere: the key is read with the outer context.
            """{"@context":{"x":"https://ex/","p":{"@id":"https://ex/p","@container":"@type","@context":{"x":"https://other/"}}},
               "p":{"https://other/T":{"https://ex/q":"v"},"https://ex/U":{"https://ex/q":"w"}}}""",
            // JSON literal objects keep their keys, keywords and @vocab-like IRIs included.
            """{"@context":{"@vocab":"https://ex/","i":"@id","p":{"@id":"https://ex/p","@type":"@json"}},
               "p":{"@id":"literal","https://ex/k":1,"nested":{"@type":"x"}}}""",
            // The same with the alias only in the term's scoped context.
            """{"@context":{"p":{"@id":"https://ex.org/p","@container":"@language","@context":{"v":"@value"}}},
               "p":{"en":"hello","zh-Hant":["你好","哈囉"]}}""",
            // A @vocab suffix with a colon would read as an IRI or a compact IRI of another prefix.
            """{"@context":{"@vocab":"https://ex.org/","x":"https://other.org/"},"https://ex.org/a:b":"v","https://ex.org/x:y":"w",
               "https://ex.org/@id":"https://ex.org/value","https://ex.org/@foo":"z"}""",
            // A property-scoped context that maps a prefix elsewhere also applies to the types inside it.
            """{"@context":{"x":"https://ex.org/","p":{"@id":"https://ex.org/p","@context":{"x":"https://other.org/"}}},
               "p":{"@type":"https://ex.org/Type","https://ex.org/q":"v"}}""",
            // Index map keys come only from strings; numbers and nodes stay values under @none.
            """{"@context":{"@vocab":"https://ex.org/","p":{"@container":"@index","@index":"slot"}},
               "p":[{"slot":[1,2],"q":"x"},{"slot":[{"@id":"https://ex.org/n"},"k"],"q":"y"},{"slot":["s",3],"q":"z"}]}""",
            """{"@context":{"@base":"https://example.org/","@vocab":"https://example.org/v#","link":{"@type":"@id"}},
               "@id":"https://example.org/a:b","link":["https://example.org/c:d/e","https://example.org/#f","https://example.org/?q"]}""",
            // JSON literal arrays stay whole (jsonld.js flattens them and drops the outer array of one item).
            """{"@context":{"a":{"@id":"https://ex/a","@type":"@json"},"b":{"@id":"https://ex/b","@type":"@json"},
               "c":{"@id":"https://ex/c","@type":"@json"},"d":{"@id":"https://ex/d","@type":"@json","@container":"@set"}},
               "a":[1],"b":[[1,2],[3,4]],"c":[],"d":["x"]}""",
        )

        /** Shapes the fixtures lack: language maps, lists, nested graphs, @json, reverse properties, numbers. */
        private val INLINE = listOf(
            // A custom @index property defined after the term that uses it, and before it.
            """{"@context":{"p":{"@id":"https://ex.org/p","@container":"@index","@index":"slot"},"slot":"https://ex.org/slot"},
               "p":{"k":{"https://ex.org/name":"n"}}}""",
            """{"@context":{"slot":"https://ex.org/slot","p":{"@id":"https://ex.org/p","@container":"@index","@index":"slot"}},
               "p":{"k":{"https://ex.org/name":"n"}}}""",
            // IRIs whose host or port only starts like the base stay absolute when compacted.
            """{"@context":{"@base":"https://example.org/","@vocab":"https://example.org/v#","link":{"@type":"@id"}},
               "@id":"https://example.org.evil/b","link":["https://example.org:8443/c","https://example.org/d/e","https://example.orgx"]}""",
            """{"@context":["https://www.w3.org/ns/credentials/v2",{"@vocab":"https://example.org/v#"}],"type":["VerifiableCredential"],
               "issuer":"did:example:1","credentialSubject":{"id":"did:example:2","name":{"@value":"王小明","@language":"zh-TW"},
               "scores":{"@list":[1,2.5,1e21,-0.0]},"data":{"@value":{"b":[1,{"a":true}],"a":null},"@type":"@json"},
               "knows":{"@reverse":{"https://example.org/v#child":{"@id":"did:example:3"}}}}}""",
            """{"@context":{"@vocab":"https://example.org/v#","label":{"@container":"@language"},"tags":{"@container":"@set"},
               "g":{"@id":"https://example.org/v#g","@container":"@graph"},"when":{"@type":"http://www.w3.org/2001/XMLSchema#dateTime"}},
               "@id":"https://example.org/a","label":{"en":"Card","zh-Hant":["卡片","憑證"]},"tags":["x"],"when":"2026-12-18T00:00:00Z",
               "g":{"@id":"https://example.org/b","value":42}}""",
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"did:example:1",
               "credentialSubject":{"undefinedTerm":"refused in safe mode"}}""",
        )
    }
}
