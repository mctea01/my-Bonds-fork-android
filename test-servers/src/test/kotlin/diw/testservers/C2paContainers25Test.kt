package diw.testservers

import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.c2pa.C2paAuthoring
import diw.wallet.core.document.c2pa.C2paBindings
import diw.wallet.core.document.c2pa.C2paContainers
import diw.wallet.core.document.c2pa.C2paFormat
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.document.c2pa.C2paSignRequest
import diw.wallet.core.document.c2pa.C2paSigned
import diw.wallet.core.document.c2pa.C2paStatus
import diw.wallet.core.document.c2pa.C2paWriter
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.JcaDocumentSigner
import diw.wallet.core.document.sign.SignerSource
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.X509Cert
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Date
import java.util.zip.GZIPOutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * The containers added in C2PA 2.5 (Appendix A): each is signed by the wallet's writer, read back with its binding
 * checked, changed outside the manifest (which the binding must catch) and signed again over the first manifest.
 */
class C2paContainers25Test {
    private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val cert = run {
        val now = Date()
        val b = JcaX509v3CertificateBuilder(X500Name("CN=C2PA 2.5 Container Test"), BigInteger.TEN, Date(now.time - 86_400_000), Date(now.time + 86_400_000L * 30), X500Name("CN=C2PA 2.5 Container Test"), key.public)
        b.addExtension(Extension.subjectKeyIdentifier, false, JcaX509ExtensionUtils().createSubjectKeyIdentifier(key.public))
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        b.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        b.build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private))
    }
    private val signer: DocumentSigner = JcaDocumentSigner(key.private, listOf(JcaX509CertificateConverter().getCertificate(cert)), SignerSource.PKCS12)
    private val registry = TrustRegistry(EphemeralStorage(), EnvironmentPolicy())
    private val trust = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision = registry.decide(role, chain, at)
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
    }

    private fun request(title: String, authoring: C2paAuthoring = C2paAuthoring.Created("digitalCreation"), update: Boolean = false) =
        C2paSignRequest(title, authoring, identity = true, roles = listOf("cawg.creator"), generatorVersion = "test", time = Clock.System.now(), update = update)

    private suspend fun sign(asset: ByteArray, title: String, type: String?, authoring: C2paAuthoring = C2paAuthoring.Created("digitalCreation")): C2paSigned =
        C2paWriter.sign(asset, request(title, authoring), signer, null, null, type)

    /** The hard binding statuses of the active manifest of [b]. */
    private fun binding(b: ByteArray, type: String? = null): List<C2paStatus> {
        val store = assertNotNull(C2paManifests.read(b, type), "no manifest store")
        return C2paBindings.check(store, assertNotNull(store.active))
    }

    private fun assertBinding(b: ByteArray, code: String, what: String, type: String? = null) {
        val r = binding(b, type)
        assertEquals(code, r.first().code, "$what: $r")
    }

    private fun assertFails(b: ByteArray, code: String, what: String, type: String? = null) {
        val r = binding(b, type)
        assertFalse(r.first().success, "$what: $r")
        assertEquals(code, r.first().code, "$what: $r")
    }

    /** Sign, check, change, and sign again over the first manifest (whose binding the new one replaces). */
    private suspend fun roundTrip(
        asset: ByteArray, name: String, type: String?, format: C2paFormat, match: String, mismatch: String, tamper: (ByteArray) -> ByteArray,
    ): ByteArray {
        val signed = sign(asset, name, type)
        assertFalse(signed.sidecar, "$name: ${signed.sidecarReason}")
        assertEquals(format.title, signed.container)
        assertEquals(format, C2paContainers.detect(signed.bytes), name)
        assertBinding(signed.bytes, match, name, type)
        assertFails(tamper(signed.bytes), mismatch, "$name changed", type)
        // The store comes out whole, so the file is the asset again.
        assertTrue(C2paWriter.strip(signed.bytes).let { C2paContainers.detect(it) != format || C2paManifests.read(it) == null }, "$name strip")
        val again = sign(signed.bytes, name, type, C2paAuthoring.Opened)
        assertBinding(again.bytes, match, "$name again", type)
        val store = assertNotNull(C2paManifests.read(again.bytes, type))
        assertEquals(2, store.manifests.size, "$name keeps the first manifest")
        assertEquals(again.manifestLabel, store.active?.label)
        return signed.bytes
    }

    /** [b] with the first [from] (UTF-8) replaced by [to]; [from] must not be text a Base64 store could contain. */
    private fun replace(b: ByteArray, from: String, to: String): ByteArray {
        val t = String(b, Charsets.ISO_8859_1)
        val f = String(utf8(from), Charsets.ISO_8859_1)
        val at = t.indexOf(f)
        assertTrue(at >= 0, "'$from' not found")
        return (t.substring(0, at) + String(utf8(to), Charsets.ISO_8859_1) + t.substring(at + f.length)).toByteArray(Charsets.ISO_8859_1)
    }

    private fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)
    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)

    // ---------------------------------------------------------------- text containers

    @Test
    fun htmlScriptInTheHead() = runBlocking<Unit> {
        val html = utf8("<!DOCTYPE html>\n<html lang=\"zh-Hant\">\n<head>\n<meta charset=\"utf-8\">\n<title>內容憑證測試</title>\n</head>\n<body><p>你好，世界</p><script>var a = \"<head>\";</script></body>\n</html>\n")
        val signed = roundTrip(html, "page.html", "text/html", C2paFormat.HTML, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "你好", "妳好") }
        val text = signed.toString(Charsets.UTF_8)
        assertTrue(text.indexOf("<script type=\"application/c2pa\">") in text.indexOf("<head>")..text.indexOf("</head>"), "the manifest goes in the head")
        // A second manifest element makes the file ambiguous.
        val twice = text.replace("</head>", "<script type=\"application/c2pa\">AAAA</script></head>")
        assertNull(C2paManifests.read(utf8(twice)), "two manifest elements are rejected")
        // "</scriptxx>" does not end the element: with the same length the body would become script text.
        val at = text.indexOf("<script type=\"application/c2pa\">")
        val close = text.indexOf("</script>", at)
        val unclosed = text.substring(0, at) + "<script type=application/c2pa>" + text.substring(at + 32, close) + "</scriptxx>" + text.substring(close + 9)
        assertEquals(signed.size, utf8(unclosed).size)
        assertFalse(runCatching { binding(utf8(unclosed)).first().success }.getOrDefault(false), "end tag must end the name")
        // Only HTML whitespace ends the name: U+000B is not one, so "</script\u000B\u000B>" leaves the script open.
        val vertical = text.substring(0, at) + "<script type=application/c2pa>" + text.substring(at + 32, close) + "</script\u000B\u000B>" + text.substring(close + 9)
        assertEquals(signed.size, utf8(vertical).size)
        assertFalse(runCatching { binding(utf8(vertical)).first().success }.getOrDefault(false), "vertical tab does not end the tag name")
    }

    @Test
    fun htmlLinkToAnExternalManifestIsNoted() = runBlocking<Unit> {
        val html = utf8("<!DOCTYPE html><html><head><link rel=\"c2pa-manifest\" href=\"https://example.com/m.c2pa\"></head><body>x</body></html>")
        assertEquals("https://example.com/m.c2pa", C2paContainers.externalReference(html))
        val r = DocumentInspector.inspect(html, "linked.html", trust, null, Clock.System.now())
        assertNull(r.c2pa)
        assertTrue(r.notes.any { "https://example.com/m.c2pa" in it }, r.notes.toString())
    }

    @Test
    fun ttmlMetadataElement() = runBlocking<Unit> {
        val ttml = utf8("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<tt xmlns=\"http://www.w3.org/ns/ttml\" xml:lang=\"zh-Hant\">\n<head>\n<styling/>\n</head>\n<body><div><p begin=\"0s\" end=\"2s\">字幕一</p></div></body>\n</tt>\n")
        val signed = roundTrip(ttml, "subtitles.ttml", "application/ttml+xml", C2paFormat.TTML, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "end=\"2s\"", "end=\"3s\"") }
        val text = signed.toString(Charsets.UTF_8)
        assertTrue("xmlns:c2pa=" in text && "<metadata>" in text && "<c2pa:manifest>" in text, text.take(400))
        // A TTML file without a head gets one.
        val bare = utf8("<tt xmlns=\"http://www.w3.org/ns/ttml\"><body><div><p>x</p></div></body></tt>")
        assertBinding(sign(bare, "bare.ttml", "application/ttml+xml").bytes, "assertion.dataHash.match", "TTML without head")
    }

    @Test
    fun structuredTextBlocks() = runBlocking<Unit> {
        // A script: after the shebang line, in the comment syntax of its type.
        val py = utf8("#!/usr/bin/env python3\n# 範例\nprint('hi')\n")
        val signedPy = roundTrip(py, "tool.py", "text/x-python", C2paFormat.TEXT_STRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "print('hi')", "print('ho')") }
        val lines = signedPy.toString(Charsets.UTF_8).lines()
        assertEquals("#!/usr/bin/env python3", lines.first())
        assertTrue(lines.any { it.startsWith("# -----BEGIN C2PA MANIFEST-----") }, lines.toString())
        // An encoding declaration in the first two lines stays there: the manifest goes at the end. (Bytes that are not
        // UTF-8 get a sidecar; here the declared encoding still changes how the bytes decode.)
        val latin = utf8("# module comment\n# coding: latin-1\nprint('caf\u00E9')\n")
        val signedLatin = sign(latin, "latin.py", "text/x-python").bytes
        val latinLines = signedLatin.toString(Charsets.UTF_8).lines()
        assertEquals(listOf("# module comment", "# coding: latin-1"), latinLines.take(2))
        assertTrue(latinLines.last { it.isNotEmpty() }.startsWith("# -----BEGIN C2PA MANIFEST-----"), "manifest at the end")
        assertBinding(signedLatin, "assertion.dataHash.match", "py with coding line", "text/x-python")
        // Front matter: a multi-line block inside it; CRLF line endings are kept.
        val md = utf8("---\r\ntitle: 筆記\r\n---\r\n# 標題\r\n內文\r\n")
        val signedMd = roundTrip(md, "note.md", "text/markdown", C2paFormat.TEXT_STRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "title: ", "Title: ") }
        assertFalse(Regex("[^\r]\n").containsMatchIn(signedMd.toString(Charsets.UTF_8)), "CRLF only")
        // JavaScript, CSS and WebVTT.
        roundTrip(utf8("const a = 1;\n"), "a.js", "text/javascript", C2paFormat.TEXT_STRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "= 1;", "= 2;") }
        val css = roundTrip(utf8("body { color: red; }\n"), "a.css", "text/css", C2paFormat.TEXT_STRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "color: red", "color: tan") }
        // Text moved out of the comment on the manifest line is not excluded: the same length, but the line no longer
        // is only the comment, so the exclusion does not match the block.
        assertFails(replace(css, "-----END C2PA MANIFEST----- */", "-----END C2PA MANIFEST-----*/a"), "assertion.dataHash.mismatch", "css comment closed early", "text/css")
        assertFails(replace(css, "/* -----BEGIN C2PA MANIFEST-----", "a{} -----BEGIN C2PA MANIFEST-----"), "assertion.dataHash.mismatch", "css text before the block", "text/css")
        // Another language's comment introducer of the same length: no longer a comment in Python, so not excluded.
        assertFails(replace(signedPy, "# -----BEGIN C2PA MANIFEST-----", "; -----BEGIN C2PA MANIFEST-----"), "assertion.dataHash.mismatch", "py with ; comment", "text/x-python")
        // Without the file's type the comment syntax cannot be confirmed: only the delimiters are the block.
        assertFails(signedPy, "assertion.dataHash.mismatch", "py without a media type")
        roundTrip(utf8("WEBVTT\n\n00:00.000 --> 00:01.000\n字幕\n"), "a.vtt", "text/vtt", C2paFormat.TEXT_STRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "01.000", "02.000") }
        // WebVTT with a byte order mark: the header stays the first line, the manifest a NOTE block after it.
        val bomVtt = roundTrip(byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) + utf8("WEBVTT\n\n00:00.000 --> 00:01.000\n字幕\n"), "bom.vtt", "text/vtt",
            C2paFormat.TEXT_STRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "01.000", "02.000") }
        val vttLines = bomVtt.toString(Charsets.UTF_8).lines()
        assertEquals("\uFEFFWEBVTT", vttLines[0])
        assertEquals("", vttLines[1])
        assertTrue(vttLines[2].startsWith("NOTE -----BEGIN C2PA MANIFEST-----"), vttLines[2].take(60))
        assertEquals("", vttLines[3])
        assertContentEquals(byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) + utf8("WEBVTT\n\n00:00.000 --> 00:01.000\n字幕\n"), C2paWriter.strip(bomVtt), "strip removes the NOTE block and its blank line")
        // A UTF-8 byte order mark stays first.
        val bomPy = roundTrip(byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) + utf8("print('ok')\n"), "bom.py", "text/x-python", C2paFormat.TEXT_STRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "'ok'", "'no'") }
        assertEquals(listOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte(), '#'.code.toByte()), bomPy.take(4))
        // PHP: inside the PHP region, on the line after the opening tag; text before the tag would be output.
        val php = roundTrip(utf8("<?php\necho 1;\n"), "a.php", "text/x-php", C2paFormat.TEXT_STRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") { replace(it, "echo 1;", "echo 2;") }
        val phpLines = php.toString(Charsets.UTF_8).lines()
        assertEquals("<?php", phpLines[0])
        assertTrue(phpLines[1].startsWith("// -----BEGIN C2PA MANIFEST-----"), phpLines[1].take(60))
        assertTrue(sign(utf8("<?php echo 1;\n"), "t.php", "text/x-php").sidecar)
    }

    @Test
    fun structuredTextWithoutCommentSyntaxGetsASidecar() = runBlocking<Unit> {
        val csv = utf8("a,b\n1,2\n")
        assertEquals(C2paFormat.SIDECAR, C2paWriter.formatOf(csv, "text/csv"))
        assertTrue(sign(csv, "data.csv", "text/csv").sidecar)
    }

    @Test
    fun unstructuredTextVariationSelectors() = runBlocking<Unit> {
        // Decomposed text: the hash covers its NFC form (C2PA 2.5 Appendix A, unstructured text).
        val txt = utf8("Cafe\u0301 與咖啡。\nSecond line.\n")
        assertEquals(C2paFormat.TEXT_UNSTRUCTURED, C2paWriter.formatOf(txt, "text/plain"))
        assertEquals(C2paFormat.SIDECAR, C2paWriter.formatOf(txt), "without a media type the text is not told apart")
        val signed = roundTrip(txt, "plain.txt", "text/plain", C2paFormat.TEXT_UNSTRUCTURED, "assertion.dataHash.match", "assertion.dataHash.mismatch") {
            utf8(it.toString(Charsets.UTF_8).replace("Second", "Third"))
        }
        val store = assertNotNull(C2paManifests.read(signed))
        val hash = Cbor.decode(assertNotNull(C2paManifests.signedAssertions(store.active!!).first { it.label == "c2pa.hash.data" }.content("cbor"))).bytes("hash")
        val nfc = java.text.Normalizer.normalize(txt.toString(Charsets.UTF_8), java.text.Normalizer.Form.NFC)
        assertTrue(sha256(utf8(nfc)).contentEquals(hash), "the data hash is over the NFC form")
        assertFalse(sha256(txt).contentEquals(hash))
        // The wrapper: a BOM, then only variation selectors (U+FE00..FE0F, U+E0100..E01EF), at the end of the text.
        val text = signed.toString(Charsets.UTF_8)
        val at = text.indexOf('\uFEFF')
        assertTrue(at > 0)
        assertTrue(text.substring(at + 1).codePoints().allMatch { it in 0xFE00..0xFE0F || it in 0xE0100..0xE01EF }, "only variation selectors follow")
        // Its length is fixed by the store size: E = 3 + (13 + M) * 4 + 6 bytes for a store of M bytes.
        val m = assertNotNull(C2paContainers.locate(signed)).jumbf.size
        assertEquals(3 + (13 + m) * 4 + 6, signed.size - utf8(text.substring(0, at)).size)
    }

    // ---------------------------------------------------------------- append-only text (segment hash)

    private fun segment(b: ByteArray): DataItem {
        val store = assertNotNull(C2paManifests.read(b))
        val box = assertNotNull(C2paManifests.signedAssertions(store.active!!).firstOrNull { it.label == "c2pa.hash.segment" })
        return Cbor.decode(assertNotNull(box.content("cbor")))
    }

    private fun DataItem.long(key: String) = ((this as CborMap).items.entries.first { it.key.asTstr == key }.value as CborInt).asNumber
    private fun DataItem.bytes(key: String) = ((this as CborMap).items.entries.first { it.key.asTstr == key }.value as Bstr).value
    private fun DataItem.map(key: String) = (this as CborMap).items.entries.firstOrNull { it.key.asTstr == key }?.value

    @Test
    fun appendOnlyCheckpointChain() = runBlocking<Unit> {
        val log = utf8("alpha\nbravo\n")
        val first = sign(log, "app.log", "text/x-log")
        assertEquals(C2paFormat.APPEND_ONLY.title, first.container)
        assertBinding(first.bytes, "assertion.segmentHash.match", "first checkpoint")
        // C2PA 2.5 test vector: the first segment of "alpha\nbravo\n" hashes to this digest.
        val d1 = segment(first.bytes)
        assertEquals("Hsg2fWyLWendDHpPRyFNuNLnbr0s1b9BVVCMsnJj3S8=", Base64.getEncoder().encodeToString(d1.bytes("hash")))
        assertEquals(0L, d1.long("segmentStart"))
        assertEquals(12L, d1.long("segmentEnd"))
        assertNull(d1.map("predecessorSentinel"))
        val line = first.bytes.copyOfRange(12, first.bytes.size).toString(Charsets.UTF_8)
        assertTrue(line.startsWith("-----BEGIN C2PA CHECKPOINT----- data:application/c2pa;base64,") && line.endsWith(" -----END C2PA CHECKPOINT-----\n"), line.take(80))

        // Content after the last checkpoint is not covered.
        assertFails(first.bytes + utf8("charlie\n"), "assertion.segmentHash.partialCoverage", "appended")
        // A second checkpoint links to the first sentinel line.
        val grown = first.bytes + utf8("charlie\n")
        val second = sign(grown, "app.log", "text/x-log")
        val r = binding(second.bytes)
        assertEquals("assertion.segmentHash.match", r.first().code, r.toString())
        val d2 = segment(second.bytes)
        assertEquals(first.bytes.size.toLong(), d2.long("segmentStart"))
        assertEquals(grown.size.toLong(), d2.long("segmentEnd"))
        val pred = assertNotNull(d2.map("predecessorSentinel"))
        assertEquals(12L, pred.long("start"))
        assertEquals((first.bytes.size - 12).toLong(), pred.long("length"))
        assertTrue(sha256(first.bytes.copyOfRange(12, first.bytes.size)).contentEquals(pred.bytes("hash")))
        // The second checkpoint's manifest has the first as its parent (a created action becomes opened).
        val store = assertNotNull(C2paManifests.read(second.bytes))
        assertEquals(2, store.manifests.size)
        // A change in the first segment breaks the chain; so does a change of the first sentinel line.
        assertFails(replace(second.bytes, "alpha", "ALPHA"), "assertion.segmentHash.mismatch", "first segment changed")
        assertFails(replace(second.bytes, "-----END C2PA CHECKPOINT-----\n", "-----END C2PA CHECKPOINT----- \n"), "assertion.segmentHash.mismatch", "sentinel changed")
        assertFailsWith<SigningException> { C2paWriter.sign(second.bytes, request("app.log", C2paAuthoring.Opened, update = true), signer, null, null, "text/x-log") }

        // A predecessor whose manifest is external is not fetched: the chain before it is not checked, so the binding
        // is not reported as covering the whole file.
        val external = utf8("alpha\n-----BEGIN C2PA CHECKPOINT----- https://example.com/m.c2pa -----END C2PA CHECKPOINT-----\nbravo\n")
        val after = sign(external, "app.log", "text/x-log")
        val rx = binding(after.bytes)
        assertEquals("assertion.segmentHash.notChecked", rx.first().code, rx.toString())
        assertTrue(rx.any { it.code == "manifest.inaccessible" && it.informational }, rx.toString())
        assertFalse(rx.first().failsIntegrity)
    }

    @Test
    fun appendOnlyCrlfAndJsonLines() = runBlocking<Unit> {
        // CRLF: the sentinel line ends with CRLF too, and the second segment starts after it.
        val crlf = utf8("alpha\r\nbravo\r\n")
        val first = sign(crlf, "crlf.log", "text/x-log")
        assertTrue(first.bytes.toString(Charsets.UTF_8).endsWith("-----END C2PA CHECKPOINT-----\r\n"))
        val second = sign(first.bytes + utf8("charlie\r\n"), "crlf.log", "text/x-log")
        assertBinding(second.bytes, "assertion.segmentHash.match", "CRLF chain")
        assertEquals(14L, segment(second.bytes).map("predecessorSentinel")!!.long("start"))
        // JSON Lines: the checkpoint is a JSON object line, and a file without a final line ending gets one.
        val jsonl = utf8("{\"n\":1}\n{\"n\":2}")
        val signed = sign(jsonl, "events.jsonl", "application/jsonl")
        val text = signed.bytes.toString(Charsets.UTF_8)
        assertTrue(text.startsWith("{\"n\":1}\n{\"n\":2}\n{\"c2pa:checkpoint\":\"data:application/c2pa;base64,"), text.take(60))
        assertBinding(signed.bytes, "assertion.segmentHash.match", "JSON Lines")
        assertEquals("application/jsonl", C2paContainers.mediaType(signed.bytes, C2paFormat.APPEND_ONLY))
        assertBinding(sign(signed.bytes + utf8("{\"n\":3}\n"), "events.jsonl", null).bytes, "assertion.segmentHash.match", "JSON Lines second checkpoint")
    }

    // ---------------------------------------------------------------- binary containers

    private fun be32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    private fun le32(v: Long) = ByteArray(4) { (v ushr (8 * it)).toByte() }
    private fun le64(v: Long) = ByteArray(8) { (v ushr (8 * it)).toByte() }

    private fun midiTrack(events: ByteArray) = "MTrk".encodeToByteArray() + be32(events.size) + events

    @Test
    fun midiMetaEvent() = runBlocking<Unit> {
        val notes = byteArrayOf(0, 0xFF.toByte(), 0x51, 3, 0x07, 0xA1.toByte(), 0x20, 0, 0x90.toByte(), 0x3C, 0x40, 0x60, 0x3C, 0, 0x30, 0xFF.toByte(), 0x2F, 0)
        val format0 = "MThd".encodeToByteArray() + be32(6) + byteArrayOf(0, 0, 0, 1, 0, 0x60) + midiTrack(notes)
        roundTrip(format0, "song.mid", null, C2paFormat.MIDI, "assertion.dataHash.match", "assertion.dataHash.mismatch") { b ->
            // The velocity of the note-on (the track length before it may hold any byte).
            val at = (22 until b.size - 2).first { i -> b[i] == 0x90.toByte() && b[i + 1] == 0x3C.toByte() && b[i + 2] == 0x40.toByte() }
            b.copyOf().also { it[at + 2] = 0x41 }
        }
        // Format 1: the store goes in the last track; the end of track keeps its delta time.
        val format1 = "MThd".encodeToByteArray() + be32(6) + byteArrayOf(0, 1, 0, 2, 0, 0x60) +
            midiTrack(byteArrayOf(0, 0xFF.toByte(), 0x51, 3, 0x07, 0xA1.toByte(), 0x20, 0, 0xFF.toByte(), 0x2F, 0)) + midiTrack(notes)
        val signed = sign(format1, "two.mid", null)
        assertBinding(signed.bytes, "assertion.dataHash.match", "MIDI format 1")
        val tail = signed.bytes.copyOfRange(signed.bytes.size - 4, signed.bytes.size)
        assertTrue(tail.contentEquals(byteArrayOf(0x30, 0xFF.toByte(), 0x2F, 0)), "end of track after the store, with its delta")
        val firstTracks = format1.size - notes.size - 4
        assertTrue(signed.bytes.copyOfRange(0, firstTracks).contentEquals(format1.copyOfRange(0, firstTracks)), "the first track is unchanged")
    }

    /** CRC-32 of Ogg pages: polynomial 0x04C11DB7, not reflected, initial value 0. */
    private fun oggCrc(b: ByteArray): Int {
        var c = 0
        for (x in b) {
            c = c xor ((x.toInt() and 0xFF) shl 24)
            repeat(8) { c = if (c and Int.MIN_VALUE != 0) (c shl 1) xor 0x04C11DB7 else c shl 1 }
        }
        return c
    }

    private fun oggPage(serial: Long, seq: Long, flags: Int, granule: Long, packet: ByteArray): ByteArray {
        require(packet.size < 255)
        val head = "OggS".encodeToByteArray() + byteArrayOf(0, flags.toByte()) + le64(granule) + le32(serial) + le32(seq) + ByteArray(4) + byteArrayOf(1, packet.size.toByte())
        val page = head + packet
        val crc = oggCrc(page)
        for (i in 0 until 4) page[22 + i] = (crc ushr (8 * i)).toByte()
        return page
    }

    @Test
    fun oggOwnLogicalBitstream() = runBlocking<Unit> {
        // Two streams with interleaved pages: each is one box of all its pages.
        val a = 0x1111L
        val b = 0x2222L
        val ogg = oggPage(a, 0, 2, 0, utf8("\u0001audio-header")) + oggPage(b, 0, 2, 0, utf8("\u0001text-header")) +
            oggPage(a, 1, 0, 100, ByteArray(80) { 1 }) + oggPage(b, 1, 0, 100, ByteArray(40) { 2 }) +
            oggPage(a, 2, 4, 200, ByteArray(60) { 3 }) + oggPage(b, 2, 4, 200, ByteArray(30) { 4 })
        val signed = roundTrip(ogg, "clip.ogg", null, C2paFormat.OGG, "assertion.boxesHash.match", "assertion.boxesHash.mismatch") { s ->
            s.copyOf().also { it[s.size - 5] = 9 }
        }
        // The BOS pages stay at the start: the store's first, then the two others.
        assertEquals(0x02, signed[5].toInt() and 0x02)
        val pages = generateSequence(0) { at -> (at + 27 + (signed[at + 26].toInt() and 0xFF) + (0 until (signed[at + 26].toInt() and 0xFF)).sumOf { signed[at + 27 + it].toInt() and 0xFF }).takeIf { it < signed.size } }.toList()
        val bos = pages.takeWhile { signed[it + 5].toInt() and 0x02 != 0 }
        assertEquals(3, bos.size)
        // Every page the writer made carries a valid CRC.
        for (p in pages) {
            val end = pages.firstOrNull { it > p } ?: signed.size
            val page = signed.copyOfRange(p, end)
            val stored = page.copyOfRange(22, 26)
            for (i in 22 until 26) page[i] = 0
            assertTrue(le32(oggCrc(page).toLong() and 0xFFFFFFFFL).contentEquals(stored), "page CRC at $p")
        }
    }

    /** Thrift compact FileMetaData: version 1, one schema element, 0 rows, no row groups, [kv] extra bytes as field 5. */
    private fun parquet(kv: ByteArray? = null): ByteArray {
        val schema = byteArrayOf(0x19, 0x1C, 0x48, 6) + "schema".encodeToByteArray() + byteArrayOf(0x15, 0, 0)
        val footer = byteArrayOf(0x15, 2) + schema + byteArrayOf(0x16, 0, 0x19, 0x0C) + (kv ?: ByteArray(0)) + byteArrayOf(0)
        return "PAR1".encodeToByteArray() + ByteArray(16) { (it + 1).toByte() } + footer + le32(footer.size.toLong()) + "PAR1".encodeToByteArray()
    }

    @Test
    fun parquetKeyValueMetadata() = runBlocking<Unit> {
        roundTrip(parquet(), "table.parquet", null, C2paFormat.PARQUET, "assertion.dataHash.match", "assertion.dataHash.mismatch") { s ->
            s.copyOf().also { it[6] = 0x7F }
        }
        // Existing key_value_metadata entries are kept.
        val entry = byteArrayOf(0x18, 3) + "app".encodeToByteArray() + byteArrayOf(0x18, 2) + "ok".encodeToByteArray() + byteArrayOf(0)
        val withKv = parquet(byteArrayOf(0x19, 0x1C) + entry)
        val signed = sign(withKv, "kv.parquet", null)
        assertBinding(signed.bytes, "assertion.dataHash.match", "Parquet with metadata")
        assertTrue(signed.bytes.toString(Charsets.ISO_8859_1).contains("app\u0018\u0002ok"), "the other entry stays")
        // An encrypted footer cannot take the entry.
        val encrypted = withKv.copyOfRange(0, withKv.size - 4) + "PARE".encodeToByteArray()
        assertTrue(sign(encrypted, "enc.parquet", null).sidecar)
    }

    @Test
    fun onnxMetadataProps() = runBlocking<Unit> {
        val graph = byteArrayOf(0x0A, 3, 0x12, 1, 0x78) + byteArrayOf(0x12, 5) + "graph".encodeToByteArray()
        val model = byteArrayOf(0x08, 0x08, 0x12, 4) + "test".encodeToByteArray() + byteArrayOf(0x3A, graph.size.toByte()) + graph
        assertEquals(C2paFormat.ONNX, C2paContainers.detect(model))
        roundTrip(model, "model.onnx", null, C2paFormat.ONNX, "assertion.dataHash.match", "assertion.dataHash.mismatch") { s -> replace(s, "graph", "grapf") }
    }

    private fun safetensors(header: String, data: ByteArray): ByteArray {
        val padded = header + " ".repeat((8 - header.length % 8) % 8)
        return le64(padded.length.toLong()) + padded.encodeToByteArray() + data
    }

    @Test
    fun safetensorsMetadata() = runBlocking<Unit> {
        val data = ByteArray(16) { it.toByte() }
        val plain = safetensors("{\"w\":{\"dtype\":\"F32\",\"shape\":[4],\"data_offsets\":[0,16]}}", data)
        val signed = roundTrip(plain, "model.safetensors", null, C2paFormat.SAFETENSORS, "assertion.dataHash.match", "assertion.dataHash.mismatch") { s ->
            s.copyOf().also { it[s.size - 1] = 0x55 }
        }
        val n = ByteArray(8).also { signed.copyInto(it, 0, 0, 8) }.foldIndexed(0L) { i, acc, x -> acc or ((x.toLong() and 0xFF) shl (8 * i)) }
        assertEquals(0L, n % 8, "the data stays 8-byte aligned")
        assertTrue(signed.copyOfRange(signed.size - 16, signed.size).contentEquals(data))
        // An existing __metadata__ keeps its members.
        val withMeta = safetensors("{\"__metadata__\":{\"format\":\"pt\"},\"w\":{\"dtype\":\"F32\",\"shape\":[4],\"data_offsets\":[0,16]}}", data)
        val again = sign(withMeta, "meta.safetensors", null)
        assertBinding(again.bytes, "assertion.dataHash.match", "SafeTensors with metadata")
        assertTrue("\"format\":\"pt\"" in again.bytes.toString(Charsets.ISO_8859_1))
        // A length field that hides bytes after the JSON makes the binding malformed.
        val hidden = again.bytes.copyOf().also { val m = n + 8; for (i in 0 until 8) it[i] = (m ushr (8 * i)).toByte() }
        assertFails(hidden, "assertion.dataHash.malformed", "SafeTensors length")
    }

    @Test
    fun blockFactC2paBlock() = runBlocking<Unit> {
        val payload = ByteArray(32) { (it * 3).toByte() }
        val meta = utf8("{\"format_version\":2,\"media_length\":${payload.size}}")
        val facti = byteArrayOf(0xFA.toByte(), 'I'.code.toByte(), 0, 1) + be32(meta.size) + meta + payload
        assertEquals(C2paFormat.BLOCKFACT, C2paContainers.detect(facti))
        assertEquals("image/vnd.blockfact.facti", C2paContainers.mediaType(facti, C2paFormat.BLOCKFACT))
        roundTrip(facti, "photo.facti", null, C2paFormat.BLOCKFACT, "assertion.dataHash.match", "assertion.dataHash.mismatch") { s ->
            s.copyOf().also { it[8 + meta.size + 4] = 0x01 }
        }
    }

    // ---------------------------------------------------------------- WARC (collection hash)

    private fun warcRecord(type: String, id: String, contentType: String, body: String): ByteArray {
        val b = utf8(body)
        return utf8("WARC/1.1\r\nWARC-Type: $type\r\nWARC-Record-ID: <urn:uuid:$id>\r\nWARC-Date: 2026-01-01T00:00:00Z\r\nContent-Type: $contentType\r\nContent-Length: ${b.size}\r\n\r\n") + b + utf8("\r\n\r\n")
    }

    private val warcRecords = listOf(
        warcRecord("warcinfo", "11111111-1111-4111-8111-111111111111", "application/warc-fields", "software: test\r\n"),
        warcRecord("response", "22222222-2222-4222-8222-222222222222", "application/http;msgtype=response", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n網頁內容"),
    )

    private fun gzip(b: ByteArray) = ByteArrayOutputStream().also { o -> GZIPOutputStream(o).use { it.write(b) } }.toByteArray()

    @Test
    fun warcUncompressedAndGzip() = runBlocking<Unit> {
        val plain = warcRecords.reduce { x, y -> x + y }
        val signed = roundTrip(plain, "crawl.warc", null, C2paFormat.WARC, "assertion.collectionHash.match", "assertion.collectionHash.mismatch") { s -> replace(s, "200 OK", "404 NO") }
        val text = signed.toString(Charsets.UTF_8)
        assertTrue(text.contains("WARC-Type: c2pa-provenance\r\n") && text.contains("Content-Type: application/c2pa\r\n"))
        // A record added after signing is not in the collection hash.
        val extra = warcRecord("resource", "33333333-3333-4333-8333-333333333333", "text/plain", "later")
        assertFails(signed + extra, "assertion.collectionHash.mismatch", "unlisted record")
        // Per-record gzip and whole-file gzip.
        val perRecord = warcRecords.map(::gzip).reduce { x, y -> x + y }
        val signedGz = sign(perRecord, "crawl.warc.gz", null)
        assertEquals(C2paFormat.WARC.title, signedGz.container)
        assertBinding(signedGz.bytes, "assertion.collectionHash.match", "per-record gzip")
        val whole = gzip(plain)
        val signedWhole = sign(whole, "whole.warc.gz", null)
        assertBinding(signedWhole.bytes, "assertion.collectionHash.match", "whole-file gzip")
        assertBinding(sign(signedWhole.bytes, "whole.warc.gz", null, C2paAuthoring.Opened).bytes, "assertion.collectionHash.match", "whole-file gzip again")
        // Records sharing an ID cannot be signed into the archive.
        assertTrue(sign(warcRecords[1] + warcRecords[1], "dup.warc", null).sidecar)
    }

    @Test
    fun inspectorReadsTheNewContainers() = runBlocking<Unit> {
        registry.addAnchor(TrustRole.CONTENT, TrustEnvironment.USER, X509Cert(ByteString(cert.encoded)), "C2PA 2.5 test", official = false, source = "test")
        val samples = listOf(
            Triple("page.html", utf8("<html><head><title>t</title></head><body>x</body></html>"), "text/html"),
            Triple("app.log", utf8("one\ntwo\n"), "text/x-log"),
            Triple("crawl.warc", warcRecords.reduce { x, y -> x + y }, null),
        )
        for ((name, bytes, type) in samples) {
            val signed = sign(bytes, name, type)
            val r: DocumentReport = DocumentInspector.inspect(signed.bytes, name, trust, null, Clock.System.now())
            val m = assertNotNull(r.c2pa, name).manifests.first { it.active }
            val codes = m.statuses.map { it.code }
            assertTrue("claimSignature.validated" in codes, "$name: $codes")
            assertTrue(codes.any { it.endsWith("Hash.match") }, "$name: $codes")
            assertEquals(Check.PASS, r.signatures.last().integrity, "$name: ${r.signatures.last().problems}")
        }
    }
}
