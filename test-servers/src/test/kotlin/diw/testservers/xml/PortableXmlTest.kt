package diw.testservers.xml

import diw.wallet.core.document.XmlC14n
import diw.wallet.core.document.xml.DomDocument
import diw.wallet.core.document.xml.DomElement
import diw.wallet.core.document.xml.DomParent
import diw.wallet.core.document.xml.XmlParseException
import diw.wallet.core.document.xml.XmlParser
import diw.wallet.core.zk.native.NativeXml
import diw.wallet.core.zk.native.ZkNative
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.io.File
import java.util.zip.ZipInputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The common XML parser and canonicalization against the JDK DOM parser and the canonicalization the wallet used on
 * the JVM before ([JdkXmlC14n]): a document one refuses the other must refuse, and every canonical form (whole
 * document and each element's subtree, six algorithms) must be byte for byte the same. With DIW_XMLTS pointing at
 * the W3C XML conformance suite (xmlconf), every file of it is compared too. Each test runs on the Kotlin parser
 * and, when the Rust library is built (CI builds it; locally DIW_ZK_NATIVE_LIBRARY can name one), on libxml2.
 */
class PortableXmlTest {
    private val nativeWanted = System.getProperty("diw.zkNative") == "require" || System.getenv("DIW_ZK_NATIVE_LIBRARY") != null ||
        ZkNative::class.java.getResource("/zk/native") != null

    private val parsers: List<Pair<String, (ByteArray) -> DomDocument>> by lazy {
        val kotlin = "Kotlin" to { b: ByteArray -> XmlParser.parseInKotlin(b) }
        if (!nativeWanted) return@lazy listOf(kotlin)
        assertTrue(ZkNative.ensureLoaded(), "the Rust library does not load: ${ZkNative.loadFailure}")
        listOf(kotlin, "libxml2" to { b: ByteArray -> assertNotNull(XmlParser.parseWith(NativeXml, b)) })
    }

    private fun onEachParser(block: (String, (ByteArray) -> DomDocument) -> Unit) {
        for ((name, parse) in parsers) {
            try {
                block(name, parse)
            } catch (t: Throwable) {
                throw AssertionError("parser $name: ${t.message}", t)
            }
        }
    }

    private val algorithms = listOf(XmlC14n.C14N, XmlC14n.C14N_COMMENTS, XmlC14n.C14N11, XmlC14n.C14N11_COMMENTS, XmlC14n.EXC, XmlC14n.EXC_COMMENTS)

    private val inline = listOf(
        """<?xml version="1.0"?><doc>Hello, world!<!-- Comment 1 --></doc><?pi-without-data?><!-- Comment 2 -->""",
        "<doc>\r\n  <e1   />\r\n  <e2   ></e2>\r\n  <e3   name = \"elem3\"   id=\"elem3\"   />\r\n  <e4   name=\"elem4\"   id=\"elem4\"   ></e4>\r\n  <e5 a:attr=\"out\" b:attr=\"sorted\" attr2=\"all\" attr=\"I'm\"\r\n      xmlns:b=\"http://www.ietf.org\"\r\n      xmlns:a=\"http://www.w3.org\"\r\n      xmlns=\"http://example.org\"/>\r\n  <e6 xmlns=\"\" xmlns:a=\"http://www.w3.org\">\r\n    <e7 xmlns=\"http://www.ietf.org\">\r\n      <e8 xmlns=\"\" xmlns:a=\"http://www.w3.org\">\r\n        <e9 xmlns=\"\" xmlns:a=\"http://www.ietf.org\"/>\r\n      </e8>\r\n    </e7>\r\n  </e6>\r\n</doc>",
        "<doc>\n   <text>First line&#x0d;&#10;Second line</text>\n   <value>&#x32;</value>\n   <compute><![CDATA[value>\"0\" && value<\"10\" ?\"valid\":\"error\"]]></compute>\n   <compute expr='value>\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"'>valid</compute>\n   <norm attr=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n   <normNames attr='   A   &#x20;&#13;&#xa;&#9;   B   '/>\n   <normId id=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n</doc>",
        "<!DOCTYPE doc [<!ATTLIST normId id ID #IMPLIED>\n<!ATTLIST normNames attr NMTOKENS #IMPLIED>]>\n<doc>\n   <normNames attr='   A   &#x20;&#13;&#xa;&#9;   B   '/>\n   <normId id=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n</doc>",
        "<!DOCTYPE doc [\n<!ATTLIST e9 attr CDATA \"default\">\n<!ENTITY ent1 \"Hello\">\n<!ENTITY ent2 SYSTEM \"world.txt\">\n<!ENTITY entExt SYSTEM \"earth.gif\" NDATA gif>\n<!NOTATION gif SYSTEM \"viewgif.exe\">\n]>\n<doc attrExtEnt=\"entExt\">\n   &ent1;, &ent2;!\n</doc>\n\n<!-- Let world.txt contain \"world\" (excluding the quotes) -->",
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<doc>&#169;</doc>",
        "<!DOCTYPE doc [\n<!ATTLIST e2 xml:space (default|preserve) 'preserve'>\n<!ATTLIST e3 id ID #IMPLIED>\n]>\n<doc xmlns=\"http://www.ietf.org\" xmlns:w3c=\"http://www.w3.org\">\n   <e1>\n      <e2 xmlns=\"\">\n         <e3 id=\"E3\"/>\n      </e2>\n   </e1>\n</doc>",
        "<n0:local xmlns:n0=\"foo:bar\" xmlns:n3=\"ftp://example.org\"><n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\"><n3:stuff xmlns:n3=\"ftp://example.org\"/></n1:elem2></n0:local>",
        "<!DOCTYPE r [<!ENTITY e \"<a x='1'>t&amp;<b/></a>\"><!ENTITY f \"&e;&e;\">]><r xml:lang=\"zh\" xml:space=\"preserve\">&f;<c xml:lang=\"en\" xml:id=\"i\" xml:base=\"http://x/\"><d/></c></r>",
        "\uFEFF<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE 函 SYSTEM \"104_2_utf8.dtd\"><函><發文機關 代碼=\"A01\">數位發展部</發文機關><主旨>測試\t與 &lt;特殊&gt; 字元</主旨></函>",
        "<!DOCTYPE r [<!ENTITY % p \"<!ENTITY q 'from-pe'>\">%p;]><r a=\"&q;\">&q;</r>",
        // A general and a parameter entity of the same name are different entities, so this is no recursion.
        "<!DOCTYPE r [<!ENTITY e \"v\"><!ENTITY % e \"<!ATTLIST r a CDATA '&e;'>\">%e;]><r/>",
        "<r><a xmlns:p=\"urn:p\" p:x=\"1\" xmlns=\"urn:d\"><p:b xmlns:q=\"urn:q\" q:y=\"2\"/></a><!--c--><?t d?></r>",
        "<a:b:c xmlns:a=\"urn:a\"/>", "<r a:=\"1\"/>", "<?a:b c?><r/>",
        // Not well-formed: both must refuse.
        "<r>", "<r></s>", "<r a='1' a='2'/>", "<p:r/>", "<r xmlns:p=\"\"/>", "<r>&undeclared;</r>", "<r>]]></r>", "<r><!-- a -- b --></r>",
        "<!DOCTYPE r [<!ENTITY a \"aaaaaaaaaa\">" + (1..9).joinToString("") { i -> "<!ENTITY ${'a' + i} \"" + "&${'a' + (i - 1)};".repeat(10) + "\">" } + "]><r>&i;</r>",
        "<r>\u0001</r>", "<r/><r/>", "text<r/>", "<!DOCTYPE r [<!ENTITY a \"&a;\">]><r>&a;</r>", "<r a=\"<\"/>", "<?xml version='1.0'?><?xml version='1.0'?><r/>",
    )

    private fun jdk(bytes: ByteArray): Document? = runCatching { JdkXmlParsing.parse(bytes) }.getOrNull()


    private fun jdkElements(n: Node): List<Element> {
        val out = ArrayList<Element>()
        fun walk(x: Node) {
            var c = x.firstChild
            while (c != null) { if (c is Element) { out.add(c); walk(c) }; c = c.nextSibling }
        }
        walk(n)
        return out
    }

    private fun commonElements(n: DomParent): List<DomElement> {
        val out = ArrayList<DomElement>()
        fun walk(x: DomParent) { for (c in x.elements) { out.add(c); walk(c) } }
        walk(n)
        return out
    }

    /** Null when both agree, else what differs. */
    private fun compare(parse: (ByteArray) -> DomDocument, bytes: ByteArray, subsets: Int = 200): String? {
        val a = jdk(bytes)
        val b = runCatching { parse(bytes) }.onFailure { if (it !is XmlParseException) throw it }
        if (a == null || b.isFailure) {
            return if ((a == null) == b.isFailure) null else "JDK ${if (a == null) "refuses" else "accepts"}, common ${b.exceptionOrNull()?.message ?: "accepts"}"
        }
        val doc = b.getOrThrow()
        for (alg in algorithms) {
            val want = String(JdkXmlC14n.canonicalize(a, alg), Charsets.UTF_8)
            val got = String(XmlC14n.canonicalize(doc, alg), Charsets.UTF_8)
            if (want != got) return "document $alg\n  JDK:    ${want.take(400)}\n  common: ${got.take(400)}"
        }
        val ja = jdkElements(a)
        val cb = commonElements(doc)
        if (ja.size != cb.size) return "element count ${ja.size} vs ${cb.size}"
        for (i in 0 until minOf(ja.size, subsets)) for (alg in listOf(XmlC14n.C14N, XmlC14n.C14N11, XmlC14n.EXC)) {
            val want = String(JdkXmlC14n.canonicalize(ja[i], alg), Charsets.UTF_8)
            val got = String(XmlC14n.canonicalize(cb[i], alg), Charsets.UTF_8)
            if (want != got) return "element $i <${cb[i].name}> $alg\n  JDK:    ${want.take(400)}\n  common: ${got.take(400)}"
        }
        return null
    }

    @Test
    fun inlineDocumentsMatchTheJdk() = onEachParser { _, parse ->
        val failures = inline.mapIndexedNotNull { i, d -> compare(parse, d.toByteArray(if (d.contains("ISO-8859-1")) Charsets.ISO_8859_1 else Charsets.UTF_8))?.let { "#$i: $it" } }
        if (failures.isNotEmpty()) fail(failures.joinToString("\n"))
        assertTrue(inline.count { runCatching { parse(it.toByteArray()) }.isSuccess } >= 12)
    }

    @Test
    fun utf16AndBomMatchTheJdk() = onEachParser { _, parse ->
        val text = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><r a=\"\u4e2d\">\u6587\uD83D\uDE00</r>"
        for (bytes in listOf(text.toByteArray(Charsets.UTF_16), byteArrayOf(0xFF.toByte(), 0xFE.toByte()) + text.toByteArray(Charsets.UTF_16LE))) {
            assertEquals(null, compare(parse, bytes))
            parse(bytes)
        }
    }

    @Test
    fun theNativeParserIsUsedOnceLoaded() {
        if (parsers.size < 2) return
        assertTrue(XmlParser.native === NativeXml)
        assertEquals("t", XmlParser.parse("<r>t</r>".toByteArray()).documentElement!!.textContent)
        assertFailsWith<XmlParseException> { XmlParser.parse("<r>".toByteArray()) }
    }

    @Test
    fun resourceDocumentsMatchTheJdk() = onEachParser { _, parse ->
        val dir = File(javaClass.getResource("/documents/signed-xades-t.xml")!!.toURI()).parentFile
        val docs = ArrayList<Pair<String, ByteArray>>()
        dir.listFiles()!!.filter { it.name.endsWith(".xml") }.forEach { docs.add(it.name to it.readBytes()) }
        dir.listFiles()!!.filter { it.name.endsWith(".ofd") }.forEach { f ->
            ZipInputStream(f.inputStream()).use { z ->
                while (true) {
                    val e = z.nextEntry ?: break
                    if (e.name.endsWith(".xml")) docs.add("${f.name}/${e.name}" to z.readBytes())
                }
            }
        }
        assertTrue(docs.size >= 10, "resource XML missing")
        val failures = docs.mapNotNull { (name, b) -> compare(parse, b)?.let { "$name: $it" } }
        if (failures.isNotEmpty()) fail(failures.joinToString("\n"))
    }

    @Test
    fun conformanceSuiteMatchesTheJdk() = onEachParser { name, parse ->
        val root = System.getenv("DIW_XMLTS")?.let(::File) ?: return@onEachParser
        // The JDK parser keeps the name characters of XML 1.0 Fourth Edition and version 1.0 only; the common parser
        // follows the Fifth Edition (wider name characters, any 1.x version), so the tests of those rules differ.
        // XML 1.1 documents (NEL line ends, prefix unbinding) are read as XML 1.0.
        val fifthEdition = Regex("(ibm/(not-wf|valid|invalid)/P8[4-9]/|eduni/errata-4e/|/xml-1\\.1/|eduni/namespaces/1\\.1/)")
        val known = mapOf(
            "eduni/errata-2e/E50.xml" to "XML 1.1 NEL as white space",
            "xmltest/not-wf/sa/140.xml" to "U+309A starts a name in the Fifth Edition",
            "xmltest/not-wf/sa/141.xml" to "U+0E5C is a name character in the Fifth Edition",
            // The suite's expected output (xmltest/valid/sa/out/068.xml) keeps the carriage return; the JDK makes it a line feed.
            "xmltest/valid/sa/068.xml" to "&#13; in an entity value stays a carriage return",
        )
        // Where libxml2 follows the suite and the JDK does not: undeclared entities after a parameter entity
        // reference are validity errors (E13 invalid, E18 valid); an undefined parameter entity and a SYSTEM id with a
        // fragment are errors a processor may report (ibm69n05, uri01, TYPE="error").
        val libxml2Known = if (name != "libxml2") emptySet() else setOf(
            "eduni/errata-2e/E18.xml", "eduni/errata-3e/E13.xml", "ibm/not-wf/P69/ibm69n05.xml", "sun/not-wf/uri01.xml",
        )
        val files = root.walkTopDown().filter { it.isFile && it.name.endsWith(".xml") }.filter { f ->
            val rel = f.relativeTo(root).invariantSeparatorsPath
            !fifthEdition.containsMatchIn("$rel/") && rel !in known && rel !in libxml2Known
        }.sortedBy { it.path }.toList()
        val failures = files.mapNotNull { f -> runCatching { compare(parse, f.readBytes(), subsets = 20) }.getOrElse { "crash $it" }?.let { f.relativeTo(root).path + ": " + it } }
        println("XML conformance suite ($name): ${files.size} files, ${failures.size} differ")
        failures.forEach { println("  $it") }
        if (failures.isNotEmpty()) fail("${failures.size} of ${files.size} files differ from the JDK")
    }
    @Test
    fun deepNestingIsRefusedNotOverflowed() = onEachParser { _, parse ->
        // Truncated and complete documents nested past the limit fail as not well-formed instead of overflowing the
        // stack; a document within it parses.
        assertFailsWith<XmlParseException> { parse("<r>".repeat(10_000).toByteArray()) }
        val deep = XmlParser.MAX_DEPTH + 1
        assertFailsWith<XmlParseException> { parse(("<r>".repeat(deep) + "</r>".repeat(deep)).toByteArray()) }
        val ok = XmlParser.MAX_DEPTH
        assertEquals("r", parse(("<r>".repeat(ok) + "</r>".repeat(ok)).toByteArray()).documentElement!!.name)
        val chain = "<!DOCTYPE r [<!ENTITY e0 \"x\">" + (1..30).joinToString("") { "<!ENTITY e$it \"&e${it - 1};\">" } + "]><r>&e30;</r>"
        assertFailsWith<XmlParseException> { parse(chain.toByteArray()) }
        // Content model groups in a DTD are nested within the same limit, as libxml2 (the JDK accepts any depth).
        fun model(groups: Int) = "<!DOCTYPE r [<!ELEMENT r " + "(".repeat(groups) + "a" + ")".repeat(groups) + ">]><r/>"
        assertFailsWith<XmlParseException> { parse(model(10_000).toByteArray()) }
        assertFailsWith<XmlParseException> { parse(model(XmlParser.MAX_DEPTH + 1).toByteArray()) }
        assertEquals("r", parse(model(XmlParser.MAX_DEPTH).toByteArray()).documentElement!!.name)
    }

    @Test
    fun libxml2RefusesLargeEntityAmplification() {
        if (parsers.size < 2) return
        // 63,000 references to a 512-character entity: within the JDK's and the Kotlin parser's limits, but past
        // libxml2's amplification limit (output more than five times the input once over 1 MB).
        val xml = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY e \"${"a".repeat(512)}\">]><r>" + "&e;".repeat(63_000) + "</r>"
        val e = assertFailsWith<XmlParseException> { XmlParser.parseWith(NativeXml, xml.toByteArray()) }
        assertTrue(e.message!!.startsWith("limit: "), e.message)
    }

    @Test
    fun manyAdjacentEntityReferencesStayLinear() {
        // 63,000 references to a 512-character entity (about 32 MB of text) are within the limits; joining the text
        // used to copy everything expanded so far at every reference.
        val value = "a".repeat(512)
        val xml = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY e \"$value\">]><r>" + "&e;".repeat(63_000) + "</r>"
        val start = System.nanoTime()
        val doc = XmlParser.parseInKotlin(xml.toByteArray())
        val seconds = (System.nanoTime() - start) / 1e9
        assertEquals(512L * 63_000, doc.documentElement!!.textContent.length.toLong())
        assertTrue(seconds < 20, "took $seconds s")
    }
}
