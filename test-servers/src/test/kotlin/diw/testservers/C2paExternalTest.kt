package diw.testservers

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import diw.wallet.core.document.c2pa.C2paCbor
import diw.wallet.core.document.c2pa.C2paExternal
import diw.wallet.core.document.c2pa.C2paExternalKind
import diw.wallet.core.document.c2pa.C2paFetch
import diw.wallet.core.document.c2pa.C2paFetchEngine
import diw.wallet.core.document.c2pa.C2paFetchException
import diw.wallet.core.document.c2pa.C2paFetched
import diw.wallet.core.document.c2pa.C2paInfo
import diw.wallet.core.document.c2pa.C2paManifestInfo
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.document.c2pa.C2paSecureFetch
import diw.wallet.core.document.c2pa.C2paStatus
import diw.wallet.core.document.c2pa.C2paValidation
import diw.wallet.core.document.c2pa.NativeC2paFetch
import diw.wallet.core.zk.native.NativeC2paFetchEngine
import diw.wallet.core.zk.native.ZkNative
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.util.Date
import java.util.zip.GZIPOutputStream
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * External data validation (C2PA 2.5 14.10.5): the references found in a manifest, the comparison of retrieved data
 * (size, media type, algorithm, JUMBF or whole-data hash, label) with the codes of cloud data, external reference and
 * linked resource integrity, and the countermeasures of the retrieval (14.10.5.3) against a local HTTPS server.
 */
class C2paExternalTest {
    private val manifestLabel = "urn:c2pa:0b5e1c7a-0000-4000-8000-0000000000e1"

    private fun box(type: String, body: ByteArray) = java.nio.ByteBuffer.allocate(8).putInt(8 + body.size).put(type.toByteArray(Charsets.US_ASCII)).array() + body
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun superbox(uuid: String, label: String, vararg contents: ByteArray) =
        box("jumb", box("jumd", hex(uuid) + byteArrayOf(0x03) + label.toByteArray() + 0) + contents.fold(ByteArray(0)) { a, b -> a + b })

    private fun assertion(label: String, cbor: ByteArray) = superbox("63626f7200110010800000aa00389b71", label, box("cbor", cbor))
    private fun t(s: String) = C2paCbor.tstr(s)
    private fun n(v: Long) = C2paCbor.int(v)
    private fun b(v: ByteArray) = C2paCbor.bstr(v)
    private fun map(vararg e: Pair<String, ByteArray>) = C2paCbor.map(e.toList())
    private fun arr(vararg e: ByteArray) = C2paCbor.array(e.toList())
    private fun sha256(x: ByteArray) = MessageDigest.getInstance("SHA-256").digest(x)

    private fun labelOf(a: ByteArray): String {
        val start = 16 + 17
        var end = start
        while (a[end] != 0.toByte()) end++
        return String(a, start, end - start)
    }

    private fun hashedUri(a: ByteArray) = map("url" to t("self#jumbf=c2pa.assertions/${labelOf(a)}"), "hash" to b(sha256(a.copyOfRange(8, a.size))))

    private fun store(created: List<ByteArray>): ByteArray {
        val claim = map(
            "instanceID" to t("xmp:iid:test"),
            "claim_generator_info" to map("name" to t("diw-test")),
            "signature" to t("self#jumbf=c2pa.signature"),
            "created_assertions" to C2paCbor.array(created.map { hashedUri(it) }),
            "gathered_assertions" to arr(),
            "alg" to t("sha256"),
        )
        val assertions = superbox("6332617300110010800000aa00389b71", "c2pa.assertions", *created.toTypedArray())
        val claimBox = superbox("6332636c00110010800000aa00389b71", "c2pa.claim.v2", box("cbor", claim))
        return superbox("6332706100110010800000aa00389b71", "c2pa", superbox(C2paManifests.STANDARD_UUID, manifestLabel, assertions, claimBox))
    }

    // ---------------------------------------------------------------- the data behind the references

    /** A cloud-hosted assertion: a JUMBF box whose content (without its header) is what the hash covers. */
    private val cloud = assertion("c2pa.metadata", map("@context" to map("dc" to t("http://purl.org/dc/elements/1.1/")), "dc:title" to t("cloud")))
    /** The same size as [cloud], under another label. */
    private val wrongLabel = assertion("c2pa.metadat2", map("@context" to map("dc" to t("http://purl.org/dc/elements/1.1/")), "dc:title" to t("cloud")))
    private val log = "entry 1\nentry 2\n".toByteArray()
    private val page = "<html>linked</html>".toByteArray()
    private val thumb = ByteArray(40) { it.toByte() }

    private fun ext(url: String, data: ByteArray, format: String?, size: Long? = data.size.toLong(), hash: ByteArray = sha256(data)) = C2paCbor.map(listOfNotNull(
        "url" to t(url), "alg" to t("sha256"), "hash" to b(hash), format?.let { "dc:format" to t(it) }, size?.let { "size" to n(it) },
    ))

    private fun manifestWithReferences(cloudHash: ByteArray = sha256(cloud.copyOfRange(8, cloud.size))): ByteArray = store(listOf(
        assertion("c2pa.cloud-data", map("label" to t("c2pa.metadata"), "size" to n(cloud.size.toLong()),
            "location" to ext("https://cdn.example/cloud.jumbf", cloud, null, null, cloudHash))),
        assertion("c2pa.external-reference", map("location" to ext("https://log.example/entries", log, "text/plain"))),
        assertion("c2pa.linked-resource-integrity", map("resources" to map("externalResources" to arr(
            ext("https://site.example/page.html", page, "text/html"),
            ext("https://site.example/gone.html", page, "text/html"),
            ext("https://site.example/wrongtype.html", page, "text/html"),
            ext("https://site.example/short.html", page, null, 3),
            ext("https://site.example/changed.html", page, null),
        )))),
        assertion("c2pa.thumbnail.ingredient", map("data" to ext("https://img.example/thumb.bin", thumb, "application/octet-stream"))),
    ))

    private val served = mapOf(
        "https://cdn.example/cloud.jumbf" to C2paFetched(cloud, "application/jumbf"),
        "https://log.example/entries" to C2paFetched(log, "text/plain; charset=utf-8"),
        "https://site.example/page.html" to C2paFetched(page, "text/html"),
        "https://site.example/wrongtype.html" to C2paFetched(page, "text/plain"),
        "https://site.example/short.html" to C2paFetched(page, "text/html"),
        "https://site.example/changed.html" to C2paFetched(page.copyOf().also { it[0] = 'X'.code.toByte() }, "text/html"),
        "https://img.example/thumb.bin" to C2paFetched(thumb, "application/octet-stream"),
    )

    private fun fakeFetch(data: Map<String, C2paFetched> = served) = C2paFetch { url, max ->
        val f = data[url] ?: throw C2paFetchException("404")
        if (f.bytes.size > max) throw C2paFetchException("too large", tooLarge = true)
        f
    }

    @Test
    fun referencesOfAManifest() {
        val s = C2paManifests.read(manifestWithReferences())!!
        val refs = C2paExternal.references(s.active!!)
        assertEquals(listOf(C2paExternalKind.CLOUD_DATA, C2paExternalKind.EXTERNAL_REFERENCE) + List(5) { C2paExternalKind.LINKED_RESOURCE } + C2paExternalKind.HASHED_EXT_URI,
            refs.map { it.kind })
        val c = refs.first()
        assertEquals("application/jumbf", c.format)
        assertEquals("c2pa.metadata", c.label)
        assertEquals(cloud.size.toLong(), c.size)
    }

    @Test
    fun retrievedDataIsCompared() = runBlocking<Unit> {
        val s = C2paManifests.read(manifestWithReferences())!!
        val m = s.active!!
        val r = C2paExternal.retrieve(s, m, setOf(m.label), fakeFetch(), intArrayOf(C2paExternal.MAX_OPERATIONS))
        val byUrl = r.statuses.associate { it.resourceUrl to it.code }
        assertEquals("assertion.hashedURI.match", byUrl["https://cdn.example/cloud.jumbf"])
        assertEquals("assertion.hashedURI.match", byUrl["https://log.example/entries"])
        assertEquals("assertion.linkedResourceIntegrity.match", byUrl["https://site.example/page.html"])
        assertEquals("assertion.linkedResourceIntegrity.inaccessible", byUrl["https://site.example/gone.html"])
        assertEquals("assertion.linkedResourceIntegrity.formatMismatch", byUrl["https://site.example/wrongtype.html"])
        assertEquals("assertion.linkedResourceIntegrity.sizeMismatch", byUrl["https://site.example/short.html"])
        assertEquals("assertion.linkedResourceIntegrity.hashMismatch", byUrl["https://site.example/changed.html"])
        assertEquals("assertion.hashedURI.match", byUrl["https://img.example/thumb.bin"])
        // Linked resource results never reject the claim (14.10.4.2.3); nothing here does.
        assertTrue(r.statuses.filter { it.code.startsWith("assertion.linkedResourceIntegrity.") && !it.success }.all { it.informational })
        assertEquals(emptyList(), r.rejections)
    }

    @Test
    fun mismatchesHaveTheirOwnCodes() = runBlocking<Unit> {
        val s = C2paManifests.read(manifestWithReferences())!!
        val m = s.active!!
        val changed = served + mapOf(
            "https://log.example/entries" to C2paFetched("entry 1\n".toByteArray() + "entry X\n".toByteArray(), "text/plain"),
            "https://cdn.example/cloud.jumbf" to C2paFetched(cloud, "application/octet-stream"),
        )
        val r = C2paExternal.retrieve(s, m, setOf(m.label), fakeFetch(changed), intArrayOf(C2paExternal.MAX_OPERATIONS))
        val byUrl = r.statuses.associate { it.resourceUrl to it }
        assertEquals("assertion.external-reference.hashMismatch", byUrl["https://log.example/entries"]!!.code)
        assertEquals("assertion.hashedURI.mismatch", byUrl["https://cdn.example/cloud.jumbf"]!!.code, "cloud data defaults to application/jumbf")

        // Cloud data whose box has another label rejects the claim.
        val relabelled = C2paManifests.read(manifestWithReferences(sha256(wrongLabel.copyOfRange(8, wrongLabel.size))))!!
        val rr = C2paExternal.retrieve(relabelled, relabelled.active!!, setOf(manifestLabel),
            fakeFetch(served + ("https://cdn.example/cloud.jumbf" to C2paFetched(wrongLabel, "application/jumbf"))), intArrayOf(C2paExternal.MAX_OPERATIONS))
        assertEquals(listOf("assertion.cloud-data.labelMismatch"), rr.rejections.map { it.code })

        // The size field bounds the read: a longer response is a size mismatch, never read whole.
        val long = C2paExternal.retrieve(s, m, setOf(m.label), fakeFetch(served + ("https://site.example/page.html" to C2paFetched(page + page, "text/html"))),
            intArrayOf(C2paExternal.MAX_OPERATIONS))
        assertEquals("assertion.linkedResourceIntegrity.sizeMismatch", long.statuses.first { it.resourceUrl == "https://site.example/page.html" }.code)

        // A declared size above the local limit is not fetched at all: the file does not set the memory budget.
        val huge = C2paManifests.read(store(listOf(assertion("c2pa.thumbnail.ingredient", map("data" to ext("https://img.example/huge.bin", thumb, null, 1L shl 30))))))!!
        var asked = false
        val hr = C2paExternal.retrieve(huge, huge.active!!, setOf(manifestLabel), C2paFetch { _, _ -> asked = true; C2paFetched(thumb, null) }, intArrayOf(4))
        assertEquals("assertion.inaccessible", hr.statuses.single().code)
        assertFalse(asked)

        // The retrieval budget: what is left over is reported as skipped.
        val few = C2paExternal.retrieve(s, m, setOf(m.label), fakeFetch(), intArrayOf(2))
        assertEquals(5, few.statuses.count { it.code == "assertion.linkedResourceIntegrity.skipped" })
    }

    @Test
    fun nonStandardHashIsAcceptedAndMarked() = runBlocking<Unit> {
        // A generator that hashed the whole JUMBF box (header included) instead of its content (9.4.2.3).
        val s = C2paManifests.read(manifestWithReferences(sha256(cloud)))!!
        val r = C2paExternal.retrieve(s, s.active!!, setOf(manifestLabel), fakeFetch(), intArrayOf(C2paExternal.MAX_OPERATIONS))
        val c = r.statuses.first { it.resourceUrl == "https://cdn.example/cloud.jumbf" }
        assertEquals("assertion.hashedURI.match", c.code)
        assertTrue(c.explanation!!.isNotEmpty())
        val plain = C2paManifests.read(manifestWithReferences())!!
        val standard = C2paExternal.retrieve(plain, plain.active!!, setOf(manifestLabel), fakeFetch(), intArrayOf(32))
        assertEquals("assertion.hashedURI.match", standard.statuses.first().code)
        assertFalse(standard.statuses.first().explanation == c.explanation)
    }

    @Test
    fun applyReplacesSkippedLinkedResources() = runBlocking<Unit> {
        val bytes = manifestWithReferences()
        val s = C2paManifests.read(bytes)!!
        val m = s.active!!
        // The structure checks of a full manifest (actions, hard binding) are not what this test is about.
        val base = C2paValidation.check(s, m, active = true, verified = setOf(m.label)).filterNot { it.failsIntegrity }
        assertEquals(5, base.count { it.code == "assertion.linkedResourceIntegrity.skipped" })
        val info = C2paInfo(m.label, listOf(C2paManifestInfo(m.label, true, 2, null, null, null, null, statuses = base)), "sidecar")
        val counted = C2paExternal.apply(s, info, null).manifests.single()
        assertEquals(8, counted.externalData)
        assertNull(counted.external)
        val done = C2paExternal.apply(s, info, fakeFetch()).manifests.single()
        assertEquals(8, done.external!!.size)
        assertEquals(0, done.statuses.count { it.code == "assertion.linkedResourceIntegrity.skipped" })
        // Never from a manifest that failed (14.10.5.1).
        val failed = info.copy(manifests = listOf(info.manifests.single().copy(statuses = base + C2paStatus("claimSignature.mismatch", null, false))))
        assertNull(C2paExternal.apply(s, failed, fakeFetch()).manifests.single().external)
    }

    // ---------------------------------------------------------------- retrieval security (14.10.5.3)

    @Test
    fun addressPolicy() {
        val refused = listOf("127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
            "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.10", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1", "2001:db8::1", "2001::1")
        val allowed = listOf("8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1")
        refused.forEach { assertFalse(C2paSecureFetch.isPublic(InetAddress.getByName(it)), it) }
        allowed.forEach { assertTrue(C2paSecureFetch.isPublic(InetAddress.getByName(it)), it) }
    }

    private class Server(val port: Int, val ssl: SSLContext, val cert: ByteArray, val stop: () -> Unit)

    /** An HTTPS server on 127.0.0.1 with a certificate for localhost; [routes] answer by path. */
    private fun server(routes: Map<String, (com.sun.net.httpserver.HttpExchange) -> Unit>): Server {
        val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val now = Date()
        val builder = JcaX509v3CertificateBuilder(X500Name("CN=localhost"), BigInteger.ONE, Date(now.time - 60_000), Date(now.time + 3_600_000), X500Name("CN=localhost"), keys.public)
        builder.addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, "localhost")))
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(keys.private)))
        val ks = KeyStore.getInstance("PKCS12").apply { load(null, null); setKeyEntry("k", keys.private, "p".toCharArray(), arrayOf(cert)) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, "p".toCharArray()) }
        val serverSsl = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
        val ts = KeyStore.getInstance("PKCS12").apply { load(null, null); setCertificateEntry("c", cert) }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ts) }
        val clientSsl = SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }
        val http = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        http.httpsConfigurator = HttpsConfigurator(serverSsl)
        http.createContext("/") { ex ->
            if (ex.requestHeaders.containsKey("Cookie") || ex.requestHeaders.containsKey("Authorization")) {
                ex.sendResponseHeaders(400, -1); ex.close(); return@createContext
            }
            val route = routes[ex.requestURI.path]
            if (route == null) { ex.sendResponseHeaders(404, -1); ex.close() } else route(ex)
        }
        http.start()
        return Server(http.address.port, clientSsl, cert.encoded) { http.stop(0) }
    }

    private fun send(ex: com.sun.net.httpserver.HttpExchange, body: ByteArray, type: String, chunked: Boolean = false, encoding: String? = null) {
        ex.responseHeaders.add("Content-Type", type)
        encoding?.let { ex.responseHeaders.add("Content-Encoding", it) }
        ex.sendResponseHeaders(200, if (chunked) 0 else body.size.toLong())
        ex.responseBody.use { it.write(body) }
    }

    private fun gzip(x: ByteArray) = ByteArrayOutputStream().also { o -> GZIPOutputStream(o).use { it.write(x) } }.toByteArray()

    private class Client(val name: String, val fetch: C2paFetch, val strict: C2paFetch, val otherName: C2paFetch)

    /**
     * The JVM client and, when the Rust library is built for this run (CI; locally with DIW_ZK_NATIVE_LIBRARY), the
     * native one (native/diw-zk-ffi/src/fetch.rs), each permitted to reach the test server on loopback.
     */
    private fun clients(srv: Server): List<Client> {
        val loopback = InetAddress.getLoopbackAddress()
        val jvm = Client(
            "jvm",
            C2paSecureFetch(allow = { it.isLoopbackAddress }, ssl = srv.ssl.socketFactory, resolve = { listOf(loopback) }),
            C2paSecureFetch(ssl = srv.ssl.socketFactory, resolve = { listOf(loopback) }),
            C2paSecureFetch(allow = { true }, ssl = srv.ssl.socketFactory, resolve = { listOf(loopback) }),
        )
        val wanted = System.getProperty("diw.zkNative") == "require" || System.getenv("DIW_ZK_NATIVE_LIBRARY") != null ||
            ZkNative::class.java.getResource("/zk/native") != null
        if (!wanted) return listOf(jvm)
        assertTrue(ZkNative.ensureLoaded(), "the Rust library does not load: ${ZkNative.loadFailure}")
        C2paFetchEngine.native = NativeC2paFetchEngine
        val names = listOf("localhost=${loopback.hostAddress}", "example.test=${loopback.hostAddress}")
        val native = Client(
            "native",
            NativeC2paFetch(fallback = null, allow = listOf(loopback.hostAddress), roots = listOf(srv.cert), resolve = names),
            NativeC2paFetch(fallback = null, roots = listOf(srv.cert), resolve = names),
            NativeC2paFetch(fallback = null, allow = listOf(loopback.hostAddress), roots = listOf(srv.cert), resolve = names),
        )
        return listOf(jvm, native)
    }

    @Test
    fun secureRetrieval() = runBlocking<Unit> {
        val data = ByteArray(5000) { (it % 251).toByte() }
        val srv = server(mapOf(
            "/plain" to { ex -> send(ex, data, "application/octet-stream") },
            "/chunked" to { ex -> send(ex, data, "application/octet-stream", chunked = true) },
            "/gzip" to { ex -> send(ex, gzip(data), "application/octet-stream", encoding = "gzip") },
            "/bomb" to { ex -> send(ex, gzip(ByteArray(10_000_000)), "application/octet-stream", encoding = "gzip") },
            "/br" to { ex -> send(ex, diw.wallet.core.document.c2pa.BrotliEncoder.encode(data), "application/octet-stream", encoding = "br") },
            "/brbomb" to { ex -> send(ex, diw.wallet.core.document.c2pa.BrotliEncoder.encode(ByteArray(10_000_000)), "application/octet-stream", encoding = "br") },
            "/brbad" to { ex -> send(ex, byteArrayOf(0x1b, 0x7f, 0x00, 0x11), "application/octet-stream", encoding = "br") },
            "/redirect" to { ex -> ex.responseHeaders.add("Location", "/plain"); ex.sendResponseHeaders(302, -1); ex.close() },
            "/loop" to { ex -> ex.responseHeaders.add("Location", "/loop"); ex.sendResponseHeaders(302, -1); ex.close() },
            "/downgrade" to { ex -> ex.responseHeaders.add("Location", "http://localhost/plain"); ex.sendResponseHeaders(301, -1); ex.close() },
        ))
        try {
            for (c in clients(srv)) {
                val base = "https://localhost:${srv.port}"
                for (path in listOf("/plain", "/chunked", "/gzip", "/br", "/redirect")) {
                    val got = c.fetch.fetch("$base$path", data.size.toLong())
                    assertContentEquals(data, got.bytes, "${c.name} $path")
                    assertEquals("application/octet-stream", got.contentType, "${c.name} $path")
                }
                assertTrue(assertFailsWith<C2paFetchException>(c.name) { c.fetch.fetch("$base/plain", 100) }.tooLarge)
                assertTrue(assertFailsWith<C2paFetchException>(c.name) { c.fetch.fetch("$base/bomb", 1_000_000) }.tooLarge, "${c.name} decoded limit")
                assertTrue(assertFailsWith<C2paFetchException>(c.name) { c.fetch.fetch("$base/brbomb", 1_000_000) }.tooLarge, "${c.name} decoded Brotli limit")
                assertFalse(assertFailsWith<C2paFetchException>(c.name) { c.fetch.fetch("$base/brbad", 1_000_000) }.tooLarge, "${c.name} invalid Brotli")
                assertFailsWith<C2paFetchException>(c.name) { c.fetch.fetch("$base/loop", 1000) }
                assertFailsWith<C2paFetchException>(c.name) { c.fetch.fetch("$base/downgrade", 1000) }
                assertFailsWith<C2paFetchException>(c.name) { c.fetch.fetch("http://localhost:${srv.port}/plain", 1000) }
                assertFailsWith<C2paFetchException>(c.name) { c.fetch.fetch("https://user:pw@localhost:${srv.port}/plain", 1000) }
                // Without the operator's permission the loopback address is refused before any connection.
                assertTrue(assertFailsWith<C2paFetchException>(c.name) { c.strict.fetch("$base/plain", 10_000) }.message!!.contains("not allowed"), c.name)
                // The certificate must name the host asked for.
                assertFailsWith<Exception>(c.name) { c.otherName.fetch("https://example.test:${srv.port}/plain", 10_000) }
            }
        } finally {
            srv.stop()
        }
    }
}
