package diw.testservers

import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.derived.DocumentFields
import diw.wallet.core.document.official.DeclaredRole
import diw.wallet.core.document.official.OfficialBundles
import diw.wallet.core.document.official.OfficialDocument
import diw.wallet.core.document.official.OfficialDocuments
import diw.wallet.core.document.official.OfficialEntry
import diw.wallet.core.document.official.OfficialMessage
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRole
import kotlinx.coroutines.runBlocking
import org.multipaz.crypto.X509Cert
import java.nio.charset.Charset
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

/** The files an official document declares in its DOCTYPE, whom it goes to, and what its message form says (synthetic data). */
class DeclaredFilesTest {
    private val noTrust = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision =
            TrustDecision.unknown("no anchors in this test")
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
    }

    private fun letter(
        entities: String = "",
        recipient: String = "<交換表 交換表單=\"表單\"/>",
        attachments: String = "",
        parties: String = "<正本><全銜>甲公司</全銜><單位名>乙處</單位名></正本>",
        number: String = "0000001",
    ) = """<?xml version="1.0" encoding="utf-8"?>
        <!DOCTYPE 函 SYSTEM "104_2_utf8.dtd"[
        $entities
        <!NOTATION _X SYSTEM "">
        <!NOTATION DI SYSTEM "">
        <!NOTATION DM SYSTEM "">
        ]>
        <函>
          <發文機關><全銜>測試機關</全銜><機關代碼>A00000000A</機關代碼></發文機關>
          <受文者>$recipient</受文者>
          <發文日期><年月日>中華民國115年12月1日</年月日></發文日期>
          <發文字號><字>測試</字><文號><年度>115</年度><流水號>$number</流水號><支號/></文號></發文字號>
          <附件>$attachments</附件>
          <主旨><文字>測試主旨</文字></主旨>
          $parties
        </函>
    """.encodeToByteArray()

    private val entities = """
        <!ENTITY att2 SYSTEM "115D0000001_ATTCH2.xlsx" NDATA _X>
        <!ENTITY att1 SYSTEM "115D0000001_ATTCH1.pdf" NDATA _X>
        <!ENTITY 表單 SYSTEM "115D0000001.sw" NDATA DI>
        <!ENTITY 訊息 SYSTEM "115D0000001.dm" NDATA DM>
    """

    private val full = letter(entities, attachments = "<文字>如文</文字><附件檔名 附件名=\"att1 att2\"/>")

    private fun roster(rows: String) =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><!DOCTYPE 交換表單 SYSTEM \"104_roster_utf8.dtd\"[]><交換表單>$rows</交換表單>".encodeToByteArray()

    private fun fields(d: OfficialDocument) = d.sections.flatMap { it.entries }.filterIsInstance<OfficialEntry.Field>()
    private fun value(d: OfficialDocument, label: String) = fields(d).firstOrNull { it.label == label }?.value
    private fun parse(b: ByteArray) = assertNotNull(OfficialDocuments.parse(b))

    @Test
    fun attachmentsFormAndMessageAreListedInOrder() {
        assertEquals(
            listOf(
                DeclaredRole.ATTACHMENT to "115D0000001_ATTCH1.pdf",
                DeclaredRole.ATTACHMENT to "115D0000001_ATTCH2.xlsx",
                DeclaredRole.EXCHANGE_FORM to "115D0000001.sw",
                DeclaredRole.MESSAGE to "115D0000001.dm",
            ),
            OfficialBundles.declared(full).map { it.role to it.name },
        )
        assertEquals("如文", value(parse(full), "附件"))
        assertTrue(OfficialBundles.declared(letter(recipient = "<全銜>甲公司</全銜>")).isEmpty())
    }

    @Test
    fun declaredFilesAreSuggested() {
        fun suggested(name: String, content: ByteArray = byteArrayOf(1)) = OfficialBundles.match("letter.di", full, name, content).suggested
        assertTrue(suggested("115D0000001_ATTCH1.pdf"))
        assertTrue(suggested("115d0000001_attch2.XLSX"), "case does not matter")
        assertTrue(suggested("letter_di.pdf"), "the readable copy")
        assertTrue(suggested("115D0000001.sw", roster("<單位名>乙處</單位名>")))
        assertFalse(suggested("115D0000001.sw", roster("<全銜>無關公司</全銜>")), "a form for other recipients is not, whatever its name")
        assertFalse(suggested("115D0000002_ATTCH1.pdf"))
    }

    @Test
    fun namesThatAreNotFileNamesNeverMatch() {
        for (name in listOf("../a.pdf", "/tmp/a.pdf", "C:\\a.pdf", "https://example.test/a.pdf", "..", "a\u202Efdp.exe")) {
            val doc = letter("<!ENTITY att1 SYSTEM \"$name\" NDATA _X>", attachments = "<附件檔名 附件名=\"att1\"/>")
            val d = OfficialBundles.declared(doc).single()
            assertFalse(d.usable, name)
            assertFalse(d.names(name))
            assertFalse(OfficialBundles.match("letter.di", doc, name.substringAfterLast('/'), byteArrayOf(1)).suggested)
        }
    }

    @Test
    fun entitiesWithoutANotationAreNotFiles() {
        assertTrue(OfficialBundles.declared(letter("<!ENTITY other SYSTEM \"other.pdf\">\n<!ENTITY words \"text\">")).isEmpty())
    }

    @Test
    fun recipientsOnTheExchangeForm() {
        val blank = parse(letter(entities))
        assertTrue(blank.recipientsByForm)
        assertEquals("列在交換表單", value(blank, "受文者"))
        val named = parse(letter(entities, recipient = "<交換表 交換表單=\"表單\">如行文單位</交換表>"))
        assertTrue(named.recipientsByForm)
        assertEquals("如行文單位", value(named, "受文者"))
        assertFalse(parse(letter(recipient = "<全銜>甲公司</全銜>")).recipientsByForm)
    }

    /** A 受文者 that only says to send the document to its addressees is shown, but is nobody's name in a credential. */
    @Test
    fun recipientThatIsAnInstruction() {
        fun claims(b: ByteArray) = DocumentFields.fromOfficialLetter(b).associate { it.name to it.value }
        val instructions = listOf(
            "如正副本行文單位", "如正、副本行文單位", "如正本、副本行文單位", "如正本及副本", "如行文單位", "如正副本", "詳如正、副本受文者",
            "同正副本", "如 正副本 行文機關", "（如正副本行文單位）", "如行文表",
        )
        for (text in instructions) {
            for (recipient in listOf("<全銜>$text</全銜><機關代碼/>", "<全銜>$text</全銜><機關代碼/><含附件>含附件</含附件>", "<單位名>$text</單位名>")) {
                val bytes = letter(recipient = recipient)
                val d = parse(bytes)
                assertTrue(d.recipientsByForm, recipient)
                assertTrue(value(d, "受文者").orEmpty().replace(" ", "").contains(text.replace(" ", "")), "still shown: ${value(d, "受文者")}")
                assertNull(claims(bytes)["letterRecipient"], recipient)
                assertEquals("測試主旨", claims(bytes)["letterSubject"])
                assertTrue(DocumentFields.fromOfficial(d).none { "受文者" in it.label.orEmpty() || text in it.value }, recipient)
            }
        }
        // The same wording in a notice, whose other fields stay.
        val notice = parse(
            ("<?xml version=\"1.0\" encoding=\"utf-8\"?><!DOCTYPE 會勘通知單 SYSTEM \"104_7_utf8.dtd\"[]><會勘通知單><發文機關><全銜>測試機關</全銜></發文機關>" +
                "<受文者><全銜>如正副本行文單位</全銜><機關代碼/></受文者><會勘事由><文字>測試會勘</文字></會勘事由><會勘地點>測試地點</會勘地點></會勘通知單>").encodeToByteArray(),
        )
        assertTrue(notice.recipientsByForm)
        val fields = DocumentFields.fromOfficial(notice)
        assertTrue(fields.none { "行文單位" in it.value }, fields.toString())
        assertTrue(fields.any { it.value == "測試地點" }, fields.toString())
        // Names stay names, also when they start with the same words or hold them.
        for (name in listOf("甲公司", "如意股份有限公司", "同德行文具有限公司", "正本單位股份有限公司", "如行文具行", "依正有限公司", "行文單位", "見正本堂")) {
            val bytes = letter(recipient = "<全銜>$name</全銜>")
            assertFalse(parse(bytes).recipientsByForm, name)
            assertEquals(name, claims(bytes)["letterRecipient"])
        }
    }

    @Test
    fun partiesKeepTheirTitleAndAttachments() {
        val d = parse(
            letter(
                recipient = "<姓名>王小明</姓名><職稱>君</職稱>",
                parties = "<正本><姓名>王小明</姓名><職稱>君</職稱></正本>" +
                    "<副本><全銜>甲公司</全銜><含附件>含附件</含附件><單位名>乙處</單位名><含附件>不含附件</含附件><姓名>李小華</姓名><職稱>主任</職稱></副本>",
            ),
        )
        assertEquals("王小明君", value(d, "受文者"))
        assertEquals("王小明君", value(d, "正本"))
        assertEquals("甲公司（含附件）、乙處（不含附件）、主任 李小華", value(d, "副本"))
    }

    @Test
    fun rosterHasOneRowForEachKindOfRecipient() {
        val merged = "<內含本文與附件之可攜式文件檔名>all.pdf</內含本文與附件之可攜式文件檔名>"
        val rows = fields(
            parse(
                roster(
                    "<全銜>甲公司</全銜><機關代碼>A1</機關代碼><含附件>含附件</含附件><本別><收發處理本別 代碼=\"正本\"/></本別>" +
                        "<單位名>乙處</單位名><機關代碼>A2</機關代碼><單位代碼>U1</單位代碼><含附件>不含附件</含附件><本別><收發處理本別 代碼=\"副本\"/></本別>" +
                        "<姓名>王小明</姓名><機關代碼/>$merged",
                ),
            ),
        ).map { it.label to it.value }
        assertEquals(
            listOf(
                "正本" to "甲公司（A1），含附件", "副本" to "乙處（A2 U1），不含附件", "受文者" to "王小明",
                "內含本文與附件之可攜式文件檔名" to "all.pdf",
            ),
            rows,
        )
        assertEquals(listOf("all.pdf"), OfficialBundles.mergedFiles(roster("<姓名>王小明</姓名>$merged")))
    }

    @Test
    fun attendeesCountAsRecipients() {
        val notice = ("<?xml version=\"1.0\" encoding=\"utf-8\"?><開會通知單><發文機關><全銜>測試機關</全銜></發文機關><受文者><交換表/></受文者>" +
            "<主持人><姓名>李主任</姓名></主持人><出席者><全銜>甲公司</全銜></出席者><列席者><單位名>乙處</單位名></列席者>" +
            "<副本><全銜>丙公司</全銜></副本></開會通知單>").encodeToByteArray()
        for (name in listOf("<全銜>甲公司</全銜>", "<單位名>乙處</單位名>", "<全銜>丙公司</全銜>", "<姓名>李主任</姓名>")) {
            assertTrue(OfficialBundles.match("a.di", notice, "b.sw", roster(name)).suggested, name)
        }
        assertTrue(OfficialBundles.match("a.di", notice, "b.sw", roster("<全銜>丁公司</全銜>")).contradicted)
        val group = letter(parties = "<正本><總稱>各縣市政府</總稱></正本>")
        assertFalse(OfficialBundles.match("a.di", group, "b.sw", roster("<全銜>測試縣政府</全銜>")).contradicted, "a group does not name its members")
    }

    @Test
    fun messageCodes() {
        fun message(attribute: String) =
            parse("<?xml version=\"1.0\" encoding=\"utf-8\"?><文書訊息表單><文書訊息代碼 $attribute/></文書訊息表單>".encodeToByteArray())
        assertEquals(OfficialMessage.entries.toList(), (1..6).map { message("代碼=\"$it\"").message })
        assertEquals("錯發（代碼 4）", value(message("代碼=\"4\""), "訊息代碼"))
        val absent = message("")
        assertEquals(OfficialMessage.BODY_CORRECTED, absent.message, "the DTD's default")
        assertEquals("文書本文修正重發（代碼 1）", value(absent, "訊息代碼"))
        val other = message("代碼=\"9\"")
        assertNull(other.message)
        assertEquals("代碼 9", value(other, "訊息代碼"))
        assertNull(parse(full).message)
    }

    @Test
    fun attachmentsToDownload() {
        assertTrue(parse(letter(attachments = "<文字>請至附件下載區下載，識別碼：測試</文字>")).attachmentsElsewhere)
        assertFalse(parse(full).attachmentsElsewhere)
    }

    @Test
    fun numberNamesTheDocumentAcrossVersions() {
        assertEquals(OfficialDocuments.numberOf(letter()), OfficialDocuments.numberOf(full))
        assertFalse(OfficialDocuments.numberOf(letter(number = "0000002")) == OfficialDocuments.numberOf(full))
        assertNull(OfficialDocuments.numberOf(roster("<全銜>甲公司</全銜>")))
    }

    @Test
    fun big5DocumentDeclaresTheSameFiles() {
        val big5 = full.decodeToString().replace("encoding=\"utf-8\"", "encoding=\"big5\"").toByteArray(Charset.forName("Big5"))
        assertEquals(OfficialBundles.declared(full), OfficialBundles.declared(big5))
        assertEquals("測試機關 函", parse(big5).title)
    }

    @Test
    fun reportSaysAnExchangedDocumentIsUnsigned() = runBlocking<Unit> {
        assertTrue(DocumentInspector.inspect(full, "a.di", noTrust).notes.any { "沒有電子簽章" in it })
        assertFalse(DocumentInspector.inspect(roster("<全銜>甲公司</全銜>"), "a.sw", noTrust).notes.any { "沒有電子簽章" in it })
    }
}
