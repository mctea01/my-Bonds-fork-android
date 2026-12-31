package diw.testservers.w3c

import diw.wallet.core.w3c.ld.JsonLdConformance
import diw.wallet.core.w3c.ld.Literal
import diw.wallet.core.w3c.ld.NQuads
import diw.wallet.core.w3c.ld.Quad
import diw.wallet.core.w3c.ld.Rdfc10
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * The W3C JSON-LD 1.1 test suite (expand, compact, toRdf) against the common JSON-LD processor. Runs when
 * DIW_JSONLD_SUITE names the "tests" folder of a w3c/json-ld-api checkout; skipped otherwise. Tests only for
 * JSON-LD 1.0 behaviour, HTML input and remote documents are not run.
 */
class JsonLdSuiteTest {
    private val root = System.getenv("DIW_JSONLD_SUITE")?.let(::File)?.takeIf { it.isDirectory }

    private fun loader(url: String): String? {
        if (!url.startsWith(PREFIX)) return null
        return File(root, url.removePrefix(PREFIX)).takeIf { it.isFile }?.readText()
    }

    private class Case(val id: String, val type: Set<String>, val json: JsonObject) {
        fun str(key: String) = json[key]?.jsonPrimitive?.content
        val option: JsonObject get() = json["option"]?.jsonObject ?: JsonObject(emptyMap())
        fun opt(key: String) = option[key]?.jsonPrimitive
    }

    @Test
    fun expand() = run("expand")

    @Test
    fun compact() = run("compact")

    @Test
    fun toRdf() = run("toRdf")

    private fun run(kind: String) {
        val dir = root ?: return
        val manifest = Json.parseToJsonElement(File(dir, "$kind-manifest.jsonld").readText()).jsonObject
        val failures = ArrayList<String>()
        var passed = 0
        var skipped = 0
        for (entry in manifest.getValue("sequence").jsonArray) {
            val o = entry.jsonObject
            val case = Case(o.getValue("@id").jsonPrimitive.content, o.getValue("@type").jsonArray.map { it.jsonPrimitive.content }.toSet(), o)
            if (case.opt("specVersion")?.content == "json-ld-1.0" || case.str("input")?.endsWith(".html") == true || case.id in SKIP) {
                skipped++
                continue
            }
            val outcome = runCatching { runCase(kind, dir, case) }
            val problem = outcome.exceptionOrNull()?.let { "${it::class.simpleName}: ${it.message}" } ?: outcome.getOrNull()
            if (problem == null) passed++ else failures.add("$kind ${case.id} ${case.str("name")}: $problem")
        }
        println("JSON-LD $kind: $passed passed, ${failures.size} failed, $skipped skipped")
        failures.forEach(::println)
        assertTrue(failures.isEmpty(), "${failures.size} $kind tests failed:\n" + failures.joinToString("\n"))
    }

    /** Null when the case passes, else what went wrong. */
    private fun runCase(kind: String, dir: File, case: Case): String? {
        val input = case.str("input")!!
        val document = Json.parseToJsonElement(File(dir, input).readText())
        val settings = JsonLdConformance.Settings(
            loader = ::loader,
            base = case.opt("base")?.content ?: (PREFIX + input),
            json10 = case.opt("processingMode")?.content == "json-ld-1.0",
            compactArrays = case.opt("compactArrays")?.booleanOrNull ?: true,
            compactToRelative = case.opt("compactToRelative")?.booleanOrNull ?: true,
            produceGeneralizedRdf = case.opt("produceGeneralizedRdf")?.booleanOrNull ?: false,
            rdfDirection = case.opt("rdfDirection")?.content,
            expandContext = case.opt("expandContext")?.content?.let { Json.parseToJsonElement(File(dir, it).readText()) },
        )
        val negative = "jld:NegativeEvaluationTest" in case.type
        val result = try {
            when (kind) {
                "expand" -> JsonLdConformance.expand(document, settings)
                "compact" -> {
                    val ctx = Json.parseToJsonElement(File(dir, case.str("context")!!).readText()).jsonObject.getValue("@context")
                    JsonLdConformance.compact(document, ctx, settings)
                }
                else -> JsonLdConformance.toRdf(document, settings)
            }
        } catch (e: JsonLdConformance.Failure) {
            if (!negative) return "unexpected error ${e.message}"
            val expected = case.str("expectErrorCode")
            return if (e.code == expected) null else "expected error \"$expected\", got \"${e.code}\" (${e.message})"
        }
        if (negative) return "expected error \"${case.str("expectErrorCode")}\", got a result"
        if ("jld:PositiveSyntaxTest" in case.type) return null
        val expectFile = File(dir, case.str("expect")!!)
        if (kind == "toRdf") {
            @Suppress("UNCHECKED_CAST")
            val actual = canonical(result as List<Quad>)
            val expected = canonical(NQuads.parse(expectFile.readText()))
            return if (actual == expected) null else "quads differ:\n--- expected\n${expected.joinToString("")}--- actual\n${actual.joinToString("")}"
        }
        val expected = Json.parseToJsonElement(expectFile.readText())
        val actual = result as JsonElement
        val ok = if (kind == "compact") {
            JsonLdCompare.same(expected.withoutContext(), (actual as JsonObject).withoutContext())
        } else {
            JsonLdCompare.same(expected, actual)
        }
        return if (ok) null else "output differs:\n--- expected\n$expected\n--- actual\n$actual"
    }

    private fun JsonElement.withoutContext(): JsonElement = if (this is JsonObject) JsonObject(this - "@context") else this

    private fun canonical(quads: List<Quad>): List<String> {
        val lowered = quads.map { q ->
            val o = q.obj
            if (o is Literal && o.language != null) q.copy(obj = o.copy(language = o.language!!.lowercase())) else q
        }
        return Rdfc10.canonicalize(lowered).nquads.sorted()
    }

    companion object {
        private const val PREFIX = "https://w3c.github.io/json-ld-api/tests/"

        /** Generalized RDF (a blank node as predicate), which the wallet's RDF model does not represent. */
        private val SKIP = setOf("#te075")
    }
}
