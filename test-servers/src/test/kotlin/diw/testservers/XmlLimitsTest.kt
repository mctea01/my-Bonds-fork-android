package diw.testservers

import diw.wallet.core.document.XmlTree
import diw.wallet.core.document.xml.XmlParser
import diw.wallet.core.zk.native.NativeXml
import diw.wallet.core.zk.native.ZkNative
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * What the XML reader takes from a DOCTYPE: unparsed entities as names, declared text only within a bound, with both
 * parsers (libxml2 in the native library when the tests have it, and the Kotlin parser).
 */
class XmlLimitsTest {
    private val nativeWanted = System.getProperty("diw.zkNative") == "require" || System.getenv("DIW_ZK_NATIVE_LIBRARY") != null ||
        ZkNative::class.java.getResource("/zk/native") != null

    /** Runs [block] with libxml2 (when the native library is there), then with the Kotlin parser. */
    private fun withEachParser(block: (String) -> Unit) {
        if (nativeWanted) assertTrue(ZkNative.ensureLoaded(), "the Rust library does not load: ${ZkNative.loadFailure}")
        // Loading the library sets the engine; it is put back as it was for the tests that run after these.
        val saved = XmlParser.native
        try {
            if (nativeWanted) {
                XmlParser.native = NativeXml
                block("libxml2")
            }
            XmlParser.native = null
            block("Kotlin")
        } finally {
            XmlParser.native = saved
        }
    }

    private fun document(subset: String, body: String) = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE r SYSTEM \"r.dtd\" [\n$subset\n]>\n<r>$body</r>".encodeToByteArray()

    @Test
    fun declaredTextIsReadWithinTheBound() = withEachParser { parser ->
        val short = document("<!ENTITY 機關 \"合成機關\"><!ENTITY both \"&機關;、&機關;\">", "&both; &amp; &#20989;")
        assertEquals("合成機關、合成機關 & 函", assertNotNull(XmlTree.parse(short)).root.text)
        val long = "<!ENTITY t \"${"x".repeat(1_000)}\">"
        assertEquals(1_000_000, assertNotNull(XmlTree.parse(document(long, "&t;".repeat(1_000)))).root.text.length)
        assertNull(XmlTree.parse(document(long, "&t;".repeat(6_000))), "more than the bound is not read ($parser)")
        val nested = "$long<!ENTITY u \"${"&t;".repeat(1_000)}\">"
        assertNull(XmlTree.parse(document(nested, "&u;".repeat(6))), "text used through another entity counts in full ($parser)")
        val defaults = "<!ATTLIST a b CDATA \"${"x".repeat(1_000)}\">"
        assertEquals(1_000, assertNotNull(XmlTree.parse(document(defaults, "<a/>"))).root.children.single().attributes.getValue("b").length)
        assertNull(XmlTree.parse(document(defaults, "<a/>".repeat(6_000))), "attribute defaults count as well ($parser)")
    }

    @Test
    fun onlyUnparsedEntitiesAreListed() = withEachParser {
        val doc = assertNotNull(XmlTree.parse(document(
            "<!NOTATION PDF SYSTEM \"\"><!ENTITY a SYSTEM \"附件一.pdf\" NDATA PDF><!ENTITY b \"text\"><!ENTITY c SYSTEM \"other.txt\">", "x",
        )))
        assertEquals(listOf(Triple("a", "附件一.pdf", "PDF")), doc.unparsed.map { Triple(it.name, it.file, it.notation) })
        assertTrue(assertNotNull(XmlTree.parse("<r/>".encodeToByteArray())).unparsed.isEmpty())
    }

    @Test
    fun externalDeclarationsAloneAreSkipped() = withEachParser {
        val doc = assertNotNull(XmlTree.parse(document("<!ENTITY % ext SYSTEM \"ignored.dtd\">", "內容 &amp; x")))
        assertEquals("內容 & x", doc.root.text)
        assertTrue(doc.unparsed.isEmpty())
    }

    @Test
    fun declarationsQuotedInTheContentAreText() = withEachParser {
        val sample = "<!DOCTYPE a [<!ENTITY % x \"y\">]>"
        assertEquals(sample, assertNotNull(XmlTree.parse("<r><!-- $sample --><![CDATA[$sample]]></r>".encodeToByteArray())).root.text)
    }

    @Test
    fun encodingsThatAreNotSupportedAreRefused() = withEachParser { parser ->
        for (name in listOf("UTF-16", "IBM037", "no-such-encoding")) {
            assertNull(XmlTree.parse("<?xml version=\"1.0\" encoding=\"$name\"?><r>text</r>".encodeToByteArray()), "declared $name ($parser)")
        }
        assertNull(XmlTree.parse("<r>".encodeToByteArray() + byteArrayOf(-61, 40) + "</r>".encodeToByteArray()), "not UTF-8 ($parser)")
    }

    @Test
    fun textFollowsTheDeclaredEncoding() = withEachParser {
        val xml = "<?xml version=\"1.0\" encoding=\"Big5\"?><函>測試</函>"
        assertEquals(xml, XmlTree.text(xml.toByteArray(charset("Big5"))))
        assertEquals("測試", assertNotNull(XmlTree.parse(xml.toByteArray(charset("Big5")))).root.text)
        assertEquals("<a>測</a>", XmlTree.text("\uFEFF<a>測</a>".toByteArray(Charsets.UTF_16LE)))
        for (name in listOf("UTF-8", "UTF-16LE", "UTF-16BE", "Big5", "GB18030")) {
            assertEquals("測試", assertNotNull(XmlTree.parse("<?xml version=\"1.0\" encoding=\"$name\"?><函>測試</函>".toByteArray(charset(name))), name).root.text)
        }
        assertEquals("<a>測</a>", XmlTree.text("\uFEFF<a>測</a>".encodeToByteArray()))
    }
}
