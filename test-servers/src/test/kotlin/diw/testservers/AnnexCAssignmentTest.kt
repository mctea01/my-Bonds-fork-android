package diw.testservers

import diw.wallet.core.util.str
import diw.wallet.core.verifier.PresentationVerifier
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals

/** Which DCQL query each ISO 18013-7 Annex C document answers, whatever the order of the documents. */
class AnnexCAssignmentTest {
    private val mdl = "org.iso.18013.5.1.mDL"

    private fun query(id: String, claims: List<String>, multiple: Boolean = false): JsonObject = Json.parseToJsonElement(
        """{"id":"$id","format":"mso_mdoc","multiple":$multiple,"meta":{"doctype_value":"$mdl"},
           "claims":[${claims.joinToString(",") { """{"path":["org.iso.18013.5.1","$it"]}""" }}]}""",
    ).jsonObject

    /** Documents by what they disclose; a document satisfies a query that asks for a subset of it. */
    private fun assign(queries: List<JsonObject>, docs: List<Set<String>>, types: List<String?> = docs.map { mdl },
                       sets: String = "[]"): List<String?> =
        PresentationVerifier.annexCAssignment(types, queries, Json.parseToJsonElement(sets).jsonArray.map { it.jsonObject }) { d, q ->
            q["claims"].toString().let { c -> Regex("\"([a-z_0-9]+)\"]").findAll(c).map { it.groupValues[1] }.all { it in docs[d] } }
        }.map { it?.str("id") }

    @Test
    fun aDocumentThatFitsBothQueriesLeavesTheNarrowOneToTheOther() {
        val queries = listOf(query("name", listOf("family_name")), query("adult", listOf("family_name", "age_over_18")))
        // The fuller document comes first; it must still go to the query only it can answer.
        assertEquals(listOf("adult", "name"), assign(queries, listOf(setOf("family_name", "age_over_18"), setOf("family_name"))))
        assertEquals(listOf("name", "adult"), assign(queries, listOf(setOf("family_name"), setOf("family_name", "age_over_18"))))
    }

    @Test
    fun aMultipleQueryTakesTheDocumentsLeftOverButNotOneAnotherQueryNeeds() {
        val queries = listOf(query("many", listOf("family_name"), multiple = true), query("one", listOf("family_name")))
        val docs = listOf(setOf("family_name"), setOf("family_name"), setOf("family_name"))
        val assigned = assign(queries, docs)
        assertEquals(1, assigned.count { it == "one" })
        assertEquals(2, assigned.count { it == "many" })
    }

    @Test
    fun aDocumentThatFitsNothingStillGoesToAQueryOfItsTypeAndAnUnaskedTypeToNone() {
        val queries = listOf(query("adult", listOf("age_over_18")))
        assertEquals(listOf("adult", null), assign(queries, listOf(setOf("family_name"), setOf("age_over_18")), listOf(mdl, "org.example.other")))
    }

    @Test
    fun aRequiredCredentialSetIsFilledBeforeAnOptionalQueryListedFirst() {
        val queries = listOf(query("extra", listOf("family_name")), query("main", listOf("family_name")))
        val sets = """[{"options":[["extra"]],"required":false},{"options":[["main"]]}]"""
        assertEquals(listOf("main"), assign(queries, listOf(setOf("family_name")), sets = sets))
        // Without sets the first query that fits takes the only document.
        assertEquals(listOf("extra"), assign(queries, listOf(setOf("family_name"))))
    }

    @Test
    fun anOptionThatCannotBeFilledWholeLeavesItsDocumentsToTheNext() {
        val queries = listOf(query("a", listOf("family_name")), query("b", listOf("age_over_18")), query("c", listOf("family_name")))
        // Option a+b cannot be met (no document discloses age_over_18), so the document goes to option c.
        val sets = """[{"options":[["a","b"],["c"]]}]"""
        assertEquals(listOf("c"), assign(queries, listOf(setOf("family_name")), sets = sets))
    }

    @Test
    fun anEarlierRequiredSetGivesWayWhenALaterOneNeedsItsDocument() {
        val queries = listOf(query("a", listOf("family_name")), query("b", listOf("birth_date")), query("c", listOf("family_name")))
        // Document 0 fits a and c, document 1 only b: the first set must take b so that the second can have c.
        val sets = """[{"options":[["a"],["b"]]},{"options":[["c"]]}]"""
        assertEquals(listOf("c", "b"), assign(queries, listOf(setOf("family_name"), setOf("birth_date")), sets = sets))
    }
}
