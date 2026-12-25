package diw.testservers.zktls

import diw.testservers.tools.TemplatePackTool
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.zk.ZkTemplatePack
import diw.wallet.core.zktls.ZkTlsProfile
import kotlinx.coroutines.runBlocking
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.multipaz.crypto.EcPublicKey
import java.io.File
import java.io.StringWriter
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The release template pack: built from a folder, signed with the release key, refused when stale or foreign. */
class ZkTemplatePackTest {
    private fun keys(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun pem(o: Any): String = StringWriter().also { w -> JcaPEMWriter(w).use { it.writeObject(o) } }.toString()

    private fun folder(): File {
        val dir = Files.createTempDirectory("zk-templates").toFile()
        File(dir, "zktls").mkdirs()
        File(dir, "zkpdf").mkdirs()
        val profile = DiwJson.encodeToJsonElement(ZkTlsProfile.serializer(), ZkTlsRecordPage.profile(443, "record.example"))
        File(dir, "zktls/record.json").writeText(profile.toString())
        File(dir, "zkpdf/sample.json").writeText(
            """{"id":"example.student-status/1","title":"在學證明","opaqueImages":[],""" +
                """"fields":[{"claim":"name","label":"姓名","before":["姓名"],"after":["學號"],"normalize":"text"}]}""",
        )
        return dir
    }

    @Test
    fun signedPackRoundTrip() = runBlocking<Unit> {
        val pair = keys()
        val pack = TemplatePackTool.build(folder(), version = 1_800_000_000)
        val jws = TemplatePackTool.sign(pack, TemplatePackTool.privateKey(pem(pair.private)))
        val trusted = listOf(EcPublicKey.fromPem(pem(pair.public)))
        val read = ZkTemplatePack.verify(jws, trusted)
        assertEquals(1_800_000_000, read.version)
        assertEquals(listOf(ZkTlsRecordPage.PROFILE_ID), read.zktls.map { it.id })
        assertEquals(1, read.zkpdf.size)
        // A pack older than the installed one is refused; another key is refused.
        assertFailsWith<ProtocolException> { ZkTemplatePack.verify(jws, trusted, minimumVersion = 1_800_000_001) }
        assertFailsWith<ProtocolException> { ZkTemplatePack.verify(jws, listOf(EcPublicKey.fromPem(pem(keys().public)))) }
        assertFailsWith<ProtocolException> { ZkTemplatePack.verify(jws, emptyList()) }
    }

    /** The pages of this repository tell their documents by the printed title and read the query's inputs from them. */
    @Test
    fun repositoryPagesFitTheirDocuments() {
        val pages = listOf(File("../templates/zktls"), File("templates/zktls")).first { it.isDirectory }.listFiles()!!.filter { it.extension == "json" }
            .map { ZkTlsProfile.parse(DiwJson.parseToJsonElement(it.readText()) as kotlinx.serialization.json.JsonObject) }.associateBy { it.id.substringBefore('/') }
        val certificate = """
            入出國日期證明書
            證明書序號(Serial Number):000000000001 Page Number:1
            護照號碼或統一證號: A100000001 出生日期<年/月/日>:1990/01/02
            Passport No. or ID/UI No: A100000001 Date of Birth(Year/Month/Day):1990/01/02
        """.trimIndent()
        val report = "教育部学籍在线验证报告\n姓名 测试人\n在线验证码 AB12CD34EF56GH78\n①验证报告在线查验网址：https://www.chsi.com.cn/xlcx/bgcx.jsp"
        // A student record report prints the code after its label; a qualification report prints it in groups above the label.
        val english = "Online Verification Report of Student Record\nBarcode\n1234 5678 9012\nOnline Verification Code\n" +
            "3. Click on the online verification code in the report"
        val studentRecord = "Online Verification Report of Student Record\nOnline Verification Code AB12CD34EF56GH78\n" +
            "2. Online Verification Report of Student Record is the verification result"
        val statement = "学籍（在学）证明\n验证密钥(Verification Code)：ABCDEF0123456789"
        fun fitting(text: String) = pages.filterValues { it.fits(text) }.keys
        assertEquals(setOf("tw.gov.immigration.entryexit"), fitting(certificate))
        assertEquals(setOf("cn.chsi.xjbg"), fitting(report))
        assertEquals(setOf("cn.chsi.xjbg-en"), fitting(english))
        assertEquals(emptySet(), fitting(statement))
        fun values(id: String, text: String) = pages.getValue(id).request.inputs.mapNotNull { i -> i.fromDocument(text)?.let { i.name to it } }.toMap()
        assertEquals(mapOf("checkNo" to "A100000001", "serialNo" to "000000000001"), values("tw.gov.immigration.entryexit", certificate))
        assertEquals(mapOf("vcode" to "AB12CD34EF56GH78"), values("cn.chsi.xjbg", report))
        assertEquals(mapOf("vcode" to "AB12CD34EF56GH78"), values("cn.chsi.xjbg", "AB12 CD34 EF56 GH78\n在线验证码\n"))
        assertEquals(mapOf("vcode" to "123456789012"), values("cn.chsi.xjbg-en", english))
        assertEquals(mapOf("vcode" to "AB12CD34EF56GH78"), values("cn.chsi.xjbg-en", studentRecord))
    }

    @Test
    fun releaseKeyIsPinned() {
        val keys = ZkTemplatePack.trustedKeys()
        assertTrue(keys.isNotEmpty())
        assertTrue(keys.all { it.curve == org.multipaz.crypto.EcCurve.P256 })
    }

    @Test
    fun malformedTemplateStopsTheBuild() {
        val dir = folder()
        File(dir, "zktls/bad.json").writeText("""{"id":"Bad Id","title":"x","host":"x","request":{"path":"/"},"status":{"reveal":"a","success":"a"},"fields":[]}""")
        val e = assertFailsWith<IllegalArgumentException> { TemplatePackTool.build(dir) }
        assertTrue(e.message!!.startsWith("bad.json"))
    }

    @Test
    fun documentTemplatesAreCheckedAndNeverTestOnes() {
        val dir = folder()
        File(dir, "zkpdf/bad.json").writeText("""{"id":"example.other/1","note":"layout only"}""")
        assertTrue(assertFailsWith<IllegalArgumentException> { TemplatePackTool.build(dir) }.message!!.startsWith("bad.json"))
        File(dir, "zkpdf/bad.json").writeText(File(dir, "zkpdf/sample.json").readText()
            .replace("example.student-status/1", "example.other/1").replace("\"fields\"", "\"test\":true,\"fields\""))
        assertTrue(assertFailsWith<IllegalArgumentException> { TemplatePackTool.build(dir) }.message!!.contains("test template"))
    }

    @Test
    fun repositoryTemplatesBuild() {
        val root = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "templates").isDirectory }
        TemplatePackTool.build(File(root, "templates"))
    }
}
