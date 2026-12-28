package diw.testservers

import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.DocumentVerdict
import diw.wallet.core.document.official.ApprovalPoint
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.DocumentSigning
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.SignerSource
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRole
import kotlinx.coroutines.runBlocking
import org.multipaz.crypto.X509Cert
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Instant

/**
 * Online approval files (.si) whose digests and signatures were made without line breaks and indentation, and which
 * were then saved indented, as some systems do (synthetic data): reported with a caveat, never as passed, while any
 * change to a text, an attribute or a case file still fails.
 */
class ReformattedApprovalTest {
    private val anchorless = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision =
            TrustDecision.unknown("no anchors in this test")
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
    }

    private val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    private fun rsa(data: ByteArray): ByteArray = Signature.getInstance("SHA256withRSA").run { initSign(keys.private); update(data); sign() }

    private val certificate = runBlocking { DocumentSigning.selfIssuedCertificate(keys.public.encoded, "測試承辦人", { rsa(it) }, SignerKeyType.RSA, 30) }

    private val signer = object : DocumentSigner {
        override val certificateChain = listOf(certificate)
        override val keyType = SignerKeyType.RSA
        override val source = SignerSource.SMART_CARD
        override suspend fun sign(data: ByteArray): ByteArray = rsa(data)
    }

    private fun base64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
    private fun digest(b: ByteArray): String = base64(MessageDigest.getInstance("SHA-256").digest(b))

    private val files = mapOf("甲函.di" to "<函><主旨>測試</主旨></函>".encodeToByteArray(), "附件.txt" to "附件內容".encodeToByteArray())

    /** A Signature over [references] (URI and digest), written the way Canonical XML writes it: no layout, explicit end tags. */
    private fun signature(references: List<Pair<String, String>>): String {
        val info = "<SignedInfo><CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></CanonicalizationMethod>" +
            "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></SignatureMethod>" +
            references.joinToString("") { (uri, value) ->
                "<Reference URI=\"$uri\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#sha256\"></DigestMethod><DigestValue>$value</DigestValue></Reference>"
            } + "</SignedInfo>"
        return "<Signature>$info<SignatureValue>${base64(rsa(info.encodeToByteArray()))}</SignatureValue>" +
            "<KeyInfo><X509Data><X509Certificate>${base64(certificate)}</X509Certificate></X509Data></KeyInfo></Signature>"
    }

    private fun point(n: Int, action: String, opinion: String, previous: String?, borrowed: Boolean = false): String {
        val info = "<Object Id=\"Sign_info_$n\"><異動資訊${if (borrowed) " 借卡=\"Y\"" else ""}><簽核人員><單位></單位><職稱>科員</職稱><姓名>測試承辦人</姓名><帳號></帳號></簽核人員>" +
            "<異動別>$action</異動別><簽核意見>$opinion</簽核意見><簽章時間>11512010930</簽章時間></異動資訊></Object>"
        val references = files.map { (name, bytes) -> name to digest(bytes) } +
            listOfNotNull(previous?.let { "#Sign_P${n - 1}" to digest(it.encodeToByteArray()) }) + ("#Sign_info_$n" to digest(info.encodeToByteArray()))
        return "<簽核點定義 Id=\"Sign_P$n\" URI=\"#FLOW_P$n\">${signature(references)}$info</簽核點定義>"
    }

    /** An approval of two points without any layout, as signed. */
    private fun compact(borrowed: Boolean = false): String {
        val first = point(0, "呈核", "擬如擬辦理", null, borrowed)
        val second = point(1, "決行", "可", first)
        // The confirmation of a borrowed card is signed over the case files and the point's own information.
        val confirmation = if (!borrowed) "" else {
            val info = first.substring(first.indexOf("<Object"), first.indexOf("</Object>") + "</Object>".length)
            "<補簽追認 補簽人員數=\"1\"><補簽人員 URI=\"#Sign_P0\"><簽章資料>" +
                signature(files.map { (name, bytes) -> name to digest(bytes) } + ("#Sign_info_0" to digest(info.encodeToByteArray()))) + "</簽章資料></補簽人員></補簽追認>"
        }
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<線上簽核 Id=\"sign_1\"><線上簽核流程 Id=\"FlowInfo\"><簽核流程 Id=\"FLOW_P0\" 異動別=\"呈核\"></簽核流程>" +
            "<簽核流程 Id=\"FLOW_P1\" 異動別=\"決行\"></簽核流程></線上簽核流程><線上簽核資訊 Id=\"signInfo\">$first$second$confirmation</線上簽核資訊></線上簽核>"
    }

    /** [xml] with a line break and indentation between all tags, also inside elements that are empty. */
    private fun indented(xml: String): String = xml.replace("><", ">\n    <")

    private suspend fun inspect(xml: String, related: Map<String, ByteArray> = files): DocumentReport =
        DocumentInspector.inspect(xml.encodeToByteArray(), "case.si", anchorless, related = related)

    private fun checks(r: DocumentReport): List<Check> = r.signatures.map { it.integrity }

    @Test
    fun asSignedPasses() = runBlocking<Unit> {
        val r = inspect(compact())
        assertEquals(listOf(Check.PASS, Check.PASS), checks(r), r.signatures.map { it.problems }.toString())
        assertTrue(r.signatures.all { s -> s.notes.none { "重新排版" in it } })
    }

    @Test
    fun indentedAfterSigningIsACaution() = runBlocking<Unit> {
        val r = inspect(indented(compact()))
        assertEquals(listOf(Check.WARN, Check.WARN), checks(r), r.signatures.map { it.problems }.toString())
        for (s in r.signatures) {
            assertEquals(DocumentVerdict.PARTIAL, s.verdict)
            assertTrue(s.problems.isEmpty(), s.problems.toString())
            assertTrue(s.notes.any { "內容與簽核時相符，但檔案在簽核後重新排版過" in it }, s.notes.toString())
        }
        assertEquals(DocumentVerdict.PARTIAL, r.verdict)
        // Only part of the file laid out again is the same caution, for the points that cover that part.
        val at = compact().indexOf("<簽核點定義 Id=\"Sign_P1\"")
        assertEquals(listOf(Check.PASS, Check.WARN), checks(inspect(compact().substring(0, at) + indented(compact().substring(at)))))
    }

    /** A signature with a trusted certificate is still only a caution once the file was laid out again. */
    @Test
    fun neverValidOnceLaidOutAgain() = runBlocking<Unit> {
        val s = inspect(indented(compact())).signatures.first()
        val trusted = s.copy(trust = s.trust!!.copy(tier = "T1", labels = emptyList()), certificateValidity = Check.PASS)
        assertEquals(DocumentVerdict.PARTIAL, trusted.verdict)
        assertEquals(DocumentVerdict.VALID, trusted.copy(integrity = Check.PASS).verdict)
    }

    @Test
    fun changesStillFail() = runBlocking<Unit> {
        val xml = indented(compact())
        fun edit(from: String, to: String): String = xml.replaceFirst(from, to).also { assertTrue(it != xml, from) }
        val changed = listOf(
            "another opinion" to edit("擬如擬辦理", "擬不同意"),
            "a space inside the opinion" to edit("擬如擬辦理", "擬如擬 辦理"),
            "a line break inside the opinion" to edit("擬如擬辦理", "擬如擬\n辦理"),
            "a line break after the opinion" to edit("擬如擬辦理", "擬如擬辦理\n"),
            "no opinion" to edit("擬如擬辦理", ""),
            "spaces in an empty element" to edit("<帳號>\n    </帳號>", "<帳號>  </帳號>"),
            "text in an empty element" to edit("<帳號>\n    </帳號>", "<帳號>a</帳號>"),
            "an element added" to edit("<簽核人員>", "<簽核人員><角色>主管</角色>"),
            "a CDATA section of blanks" to edit("<簽核人員>", "<簽核人員><![CDATA[\n]]>"),
            "an attribute added" to edit("<異動資訊>", "<異動資訊 退文=\"Y\">"),
            "the action" to edit("<異動別>呈核</異動別>", "<異動別>決行</異動別>"),
            "the digest of a file" to edit(digest(files.getValue("附件.txt")), digest("別的".encodeToByteArray())),
        )
        // The second point covers the first, so a change to the first breaks both.
        for ((what, x) in changed) assertEquals(listOf(Check.FAIL, Check.FAIL), checks(inspect(x)), what)
        assertEquals(DocumentVerdict.INVALID, inspect(changed.first().second).verdict)
        // A change to the second point leaves the first as it was.
        assertEquals(listOf(Check.WARN, Check.FAIL), checks(inspect(edit("<簽核意見>可</簽核意見>", "<簽核意見>不可</簽核意見>"))))
    }

    @Test
    fun caseFilesStillHaveToMatch() = runBlocking<Unit> {
        val xml = indented(compact())
        // A case file laid out again is a changed file: the signature covers its bytes.
        val letter = files.getValue("甲函.di").decodeToString()
        val r = inspect(xml, files + ("甲函.di" to indented(letter).encodeToByteArray()))
        assertEquals(listOf(Check.FAIL, Check.FAIL), checks(r))
        assertTrue(r.signatures.all { s -> s.problems.any { "甲函.di" in it } })
        assertEquals(listOf(Check.FAIL, Check.FAIL), checks(inspect(xml, files + ("附件.txt" to "附件內容 ".encodeToByteArray()))))
        // A missing one cannot be compared, and the layout is still named.
        val missing = inspect(xml, files - "附件.txt")
        assertEquals(listOf(Check.NOT_CHECKED, Check.NOT_CHECKED), checks(missing))
        assertTrue(missing.signatures.all { s -> s.notes.any { "略過換行與縮排" in it } && s.notes.any { "不在錢包內" in it } })
    }

    @Test
    fun confirmationOfABorrowedCard() = runBlocking<Unit> {
        fun notes(r: DocumentReport) = r.signatures.first().notes
        val signed = inspect(compact(borrowed = true))
        assertEquals(listOf(Check.PASS, Check.PASS), checks(signed))
        assertTrue(notes(signed).any { "已有補簽追認" in it && "重新排版" !in it }, notes(signed).toString())
        val xml = indented(compact(borrowed = true))
        val laidOut = inspect(xml)
        assertEquals(listOf(Check.WARN, Check.WARN), checks(laidOut))
        assertTrue(notes(laidOut).any { "已有補簽追認，但檔案在簽章後重新排版過" in it }, notes(laidOut).toString())
        assertTrue(notes(inspect(xml.replaceFirst("擬如擬辦理", "擬不同意"))).any { "不算完成追認" in it })
    }

    /** The wallet signs only over the file as it stands: a point added to such a file passes, the earlier ones stay a caution. */
    @Test
    fun pointAddedAfterwards() = runBlocking<Unit> {
        val added = DocumentSigning.signApproval(indented(compact()).encodeToByteArray(), files.toList(), signer, ApprovalPoint("歸檔"))
        assertEquals(listOf(Check.WARN, Check.WARN, Check.PASS), checks(inspect(added.decodeToString())))
    }

    /** Other XML signatures stay strict: whitespace is part of what they sign. */
    @Test
    fun otherXmlSignaturesStayStrict() = runBlocking<Unit> {
        val signed = DocumentSigning.signXml("<資料><項目>一</項目><項目>二</項目></資料>".encodeToByteArray(), signer, null).decodeToString()
        assertEquals(Check.PASS, DocumentInspector.inspect(signed.encodeToByteArray(), "a.xml", anchorless).signatures.single().integrity)
        val laidOut = signed.replaceFirst("</項目><項目>", "</項目>\n<項目>")
        assertEquals(Check.FAIL, DocumentInspector.inspect(laidOut.encodeToByteArray(), "a.xml", anchorless).signatures.single().integrity)
    }
}
