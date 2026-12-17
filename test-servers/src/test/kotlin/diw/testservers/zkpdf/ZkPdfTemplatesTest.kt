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

    @Test fun entryExitRecordVersion2CoversEveryQueryDocument() {
        val all = templates()
        val v1 = all.single { it.id == "cn.nia.entry-exit/1" }
        val v2 = all.single { it.id == "cn.nia.entry-exit/2" }
        // The fields of the permit variant prove the same text as version 1, so the real sample it was checked with still fits.
        val permit = v2.field("travelPermitNumber")!!
        assertEquals(v1.field("documentNumber")!!.before, permit.before)
        assertEquals(v1.field("documentNumber")!!.after, permit.after)
        for (kind in MainlandEntryExitRecord.documentKinds) {
            val rule = v2.field(kind.claim)!!
            assertEquals(listOf(kind.printed + "号码:"), rule.before)
            assertEquals(kind.label, rule.label)
            assertTrue(v2.claimSets.any { kind.claim in it }, kind.claim)
        }
        assertEquals(MainlandEntryExitRecord.documentKinds.size, v2.claimSets.size)
        // Every set is the person, one document and the period.
        v2.claimSets.forEach { assertEquals(listOf("name", "gender", "birthDate", "periodFrom", "periodTo"), it.filter { c -> c in setOf("name", "gender", "birthDate", "periodFrom", "periodTo") }) }
    }

    @Test fun everyTemplateParses() {
        val all = templates()
        assertTrue(all.size >= 4)
        assertEquals(all.size, all.map { it.id }.toSet().size)
    }
}
