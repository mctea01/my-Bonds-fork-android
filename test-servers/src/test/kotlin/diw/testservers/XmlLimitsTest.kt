package diw.testservers

import diw.wallet.core.document.XmlTree
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What the XML reader takes from a DOCTYPE: unparsed entities as names, declared text only within a bound. */
class XmlLimitsTest {
    private fun document(subset: String, body: String) = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE r SYSTEM \"r.dtd\" [\n$subset\n]>\n<r>$body</r>".encodeToByteArray()

    @Test
    fun declaredTextIsReadWithinTheBound() {
        val short = document("<!ENTITY 機關 \"合成機關\"><!ENTITY both \"&機關;、&機關;\">", "&both; &amp; &#20989;")
        assertEquals("合成機關、合成機關 & 函", assertNotNull(XmlTree.parse(short)).root.text)
        val long = "<!ENTITY t \"${"x".repeat(1_000)}\">"
        assertEquals(1_000_000, assertNotNull(XmlTree.parse(document(long, "&t;".repeat(1_000)))).root.text.length)
        assertNull(XmlTree.parse(document(long, "&t;".repeat(6_000))), "more than the bound is not read")
        val nested = "$long<!ENTITY u \"${"&t;".repeat(1_000)}\">"
        assertNull(XmlTree.parse(document(nested, "&u;".repeat(6))), "text used through another entity counts in full")
    }

    @Test
    fun onlyUnparsedEntitiesAreListed() {
        val doc = assertNotNull(XmlTree.parse(document(
            "<!NOTATION PDF SYSTEM \"\"><!ENTITY a SYSTEM \"附件一.pdf\" NDATA PDF><!ENTITY b \"text\"><!ENTITY c SYSTEM \"other.txt\">", "x",
        )))
        assertEquals(listOf(Triple("a", "附件一.pdf", "PDF")), doc.unparsed.map { Triple(it.name, it.file, it.notation) })
        assertTrue(assertNotNull(XmlTree.parse("<r/>".encodeToByteArray())).unparsed.isEmpty())
    }

    @Test
    fun externalDeclarationsAloneAreSkipped() {
        val doc = assertNotNull(XmlTree.parse(document("<!ENTITY % ext SYSTEM \"ignored.dtd\">", "內容 &amp; x")))
        assertEquals("內容 & x", doc.root.text)
        assertTrue(doc.unparsed.isEmpty())
    }

    @Test
    fun textFollowsTheDeclaredEncoding() {
        val xml = "<?xml version=\"1.0\" encoding=\"Big5\"?><函>測試</函>"
        assertEquals(xml, XmlTree.text(xml.toByteArray(charset("Big5"))))
        assertEquals("測試", assertNotNull(XmlTree.parse(xml.toByteArray(charset("Big5")))).root.text)
        assertEquals("<a>測</a>", XmlTree.text("\uFEFF<a>測</a>".toByteArray(Charsets.UTF_16LE)))
        assertEquals("<a>測</a>", XmlTree.text("\uFEFF<a>測</a>".encodeToByteArray()))
    }
}
