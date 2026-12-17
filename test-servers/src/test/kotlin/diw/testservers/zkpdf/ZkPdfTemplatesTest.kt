package diw.testservers.zkpdf

import diw.wallet.core.document.derived.MainlandEntryExitRecord
import diw.wallet.core.document.zkpdf.ZkPdfProfile
import diw.wallet.core.util.DiwJson
import kotlinx.serialization.json.JsonObject
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The published zkPDF templates (templates/zkpdf) parse, and their claim names agree with the text reading. */
class ZkPdfTemplatesTest {
    private val root = generateSequence(File(".").canonicalFile) { it.parentFile }.first { File(it, "settings.gradle.kts").isFile }

    private fun templates(): List<ZkPdfProfile> = File(root, "templates/zkpdf").listFiles { f -> f.name.endsWith(".json") }.orEmpty()
        .sortedBy { it.name }.map { ZkPdfProfile.parse(DiwJson.parseToJsonElement(it.readText(Charsets.UTF_8)) as JsonObject) }

    @Test fun entryExitRecordVersion2CoversTheOnlineQueryDocuments() {
        val all = templates()
        val v1 = all.single { it.id == "cn.nia.entry-exit/1" }
        val v2 = all.single { it.id == "cn.nia.entry-exit/2" }
        // The anchors of version 1 stay accepted, so the real sample it was checked with still fits; the alternatives
        // follow the line breaks of the Hong Kong and Macao permit sample.
        val permit = v2.field("travelPermitNumber")!!
        assertEquals(v1.field("documentNumber")!!.before, permit.before)
        assertTrue(permit.after.containsAll(v1.field("documentNumber")!!.after))
        assertTrue(v2.field("periodFrom")!!.before.containsAll(v1.field("periodFrom")!!.before))
        assertTrue(v2.field("periodTo")!!.after.containsAll(v1.field("periodTo")!!.after))
        // Only the two travel permits can query the record online; each number keeps the claim of the text reading.
        val online = listOf("travelPermitNumber", "hkMacaoTravelPermitNumber")
        for (claim in online) {
            val kind = MainlandEntryExitRecord.documentKinds.single { it.claim == claim }
            val rule = v2.field(claim)!!
            assertEquals(listOf(kind.printed + "号码:"), rule.before)
            assertEquals(kind.label, rule.label)
        }
        assertEquals(online, v2.claimSets.map { set -> set.single { it in online } })
        // Every set is the person, one document and the period.
        v2.claimSets.forEach { assertEquals(listOf("name", "gender", "birthDate", "periodFrom", "periodTo"), it.filter { c -> c in setOf("name", "gender", "birthDate", "periodFrom", "periodTo") }) }
    }

    @Test fun everyTemplateParses() {
        val all = templates()
        assertTrue(all.size >= 4)
        assertEquals(all.size, all.map { it.id }.toSet().size)
    }
}
