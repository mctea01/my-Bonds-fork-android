package diw.testservers.zktls

import diw.testservers.TestPki
import diw.testservers.TestServers
import diw.wallet.core.did.DidResolver
import diw.wallet.core.zk.ZkBackend
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zktls.NativeZkTlsEngine
import diw.wallet.core.zktls.WebSocketChannel
import diw.wallet.core.zktls.ZkTlsChannelEnd
import diw.wallet.core.zktls.ZkTlsCheck
import diw.wallet.core.zktls.ZkTlsPlanner
import diw.wallet.core.zktls.ZkTlsProfiles
import diw.wallet.core.zktls.ZkTlsProved
import diw.wallet.core.zktls.ZkTlsSeen
import diw.wallet.core.zktls.ZkTlsSessionRequest
import diw.wallet.core.zktls.ZkTlsTransport
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.websocket.Frame
import io.ktor.websocket.close
import io.ktor.websocket.readBytes
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.multipaz.util.toBase64Url
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * zkTLS sessions end to end on one machine: the holder proves the synthetic record page through a verifier that is
 * the test server (wss), a device on the local network (TCP on 127.0.0.1, which the request rules accept as a private
 * address) or a device behind the relay. The relay itself is tested without the engine.
 */
class ZkTlsSessionTest {
    private val port = ServerSocket(0).use { it.localPort }
    private val base = "http://localhost:$port"
    private val insecure = setOf("localhost:$port")
    private lateinit var servers: TestServers
    private lateinit var server: io.ktor.server.engine.EmbeddedServer<*, *>
    private val http = HttpClient(Java)
    private val okHttp = HttpClient(OkHttp)

    private fun tlsn(): Boolean {
        if (ZkNative::class.java.getResource("/zk/native") == null) return false
        val status = (ZkNative.load(Files.createTempDirectory("diw-zk-native").toFile()) as? ZkResult.Ok)?.value
        return status != null && ZkBackend.TLSN in status.backends
    }

    @BeforeTest
    fun start() = runBlocking {
        servers = TestServers(base, TestPki.create(), zkTls = { tlsn() }).init()
        server = servers.start(port, wait = false)
    }

    @AfterTest
    fun stop() {
        server.stop(100, 500)
        http.close()
        okHttp.close()
    }

    private val inputs = mapOf("serial" to ZkTlsRecordPage.SERIAL, "code" to ZkTlsRecordPage.CODE)

    private fun engine(addresses: List<String> = emptyList(), client: HttpClient = http) = NativeZkTlsEngine(client, { addresses })

    private suspend fun holder(jws: String, values: Map<String, String> = inputs, client: HttpClient = http): ZkResult<ZkTlsProved> {
        val verified = ZkTlsSessionRequest.verify(jws, DidResolver(http), insecureHosts = insecure)
        val profile = ZkTlsProfiles.resolve(verified.request, allowInline = true)
        val request = ZkTlsPlanner.request(profile, values)
        return engine(client = client).prove(verified, profile, request, listOf(servers.recordPage.caDer)) {}
    }

    @Test
    fun serverVerifierOverWss() = runBlocking {
        assumeTrue(tlsn(), "Native library built without tlsn")
        val session = servers.zkTlsVerifier.create(ZkTlsRecordPage.PROFILE_ID, listOf("name", "date"), "入學查核", "proxy")
        val proved = holder(session.jws)
        assertTrue(proved is ZkResult.Ok, proved.toString())
        assertTrue(proved.value.outcome.passed)
        assertTrue(proved.value.transport is ZkTlsTransport.Wss)
        val state = withTimeout(30_000) {
            while (session.status == "verifying" || session.status == "waiting") delay(50)
            session.status
        }
        assertEquals("done", state, session.reason)
        val outcome = session.outcome!!
        assertTrue(outcome.passed)
        assertEquals(mapOf("name" to ZkTlsRecordPage.NAME, "date" to ZkTlsRecordPage.DATE), outcome.fields)
        // The site got the private query; a second holder on the same session is refused.
        assertTrue(servers.recordPage.requests.single().contains("serial=${ZkTlsRecordPage.SERIAL}"))
        assertTrue(holder(session.jws) is ZkResult.Failed)
    }

    /** The Android engine (OkHttp) as holder of a server session and as both sides of a relay room. */
    @Test
    fun okHttpHolderOverWssAndTheRelay() = runBlocking {
        assumeTrue(tlsn(), "Native library built without tlsn")
        val session = servers.zkTlsVerifier.create(ZkTlsRecordPage.PROFILE_ID, listOf("name"), "測試", "proxy")
        val proved = holder(session.jws, client = okHttp)
        assertTrue(proved is ZkResult.Ok, proved.toString())
        assertTrue(proved.value.outcome.passed)
        deviceSession(lan = false, relay = base, values = inputs, client = okHttp)
        withTimeout(10_000) { while (servers.zkTlsRelay.size != 0) delay(50) }
    }

    /**
     * Without the native library: the OkHttp engine opens a relay room for a verifier (it refused every session
     * while the engine asked for a maximum frame size), and a refused host session says so instead of reading as
     * an unreachable verifier.
     */
    @Test
    fun okHttpOpensRelayRoomsAndReadsHostRefusals() = runBlocking {
        val verifier = NativeZkTlsEngine(okHttp, { emptyList() }).open(lan = false, relayUrl = base)
        assertTrue(verifier.transports.single() is ZkTlsTransport.Relay)
        verifier.close()
        val client = okHttp.config { install(WebSockets) }
        val channel = WebSocketChannel(client.webSocketSession("ws://localhost:$port/zktls/sessions/unknown/ws"), firstReplyMs = 5_000)
        assertFailsWith<diw.wallet.core.zk.ffi.ZkException> { channel.receive() }
        assertEquals(ZkTlsChannelEnd.HOST_UNKNOWN, channel.end)
        channel.close()
        val failed = NativeZkTlsEngine.unreachable(listOf(ZkTlsTransport.Wss("wss://host.example/zktls/sessions/a/ws")))
        assertTrue("host.example" in failed.reason, failed.reason)
        withTimeout(10_000) { while (servers.zkTlsRelay.size != 0) delay(50) }
    }

    @Test
    fun deviceVerifierOnTheLocalNetwork() = runBlocking {
        assumeTrue(tlsn(), "Native library built without tlsn")
        val seen = deviceSession(lan = true, relay = null, values = inputs)
        val text = seen.received.decodeToString()
        assertFalse(ZkTlsRecordPage.HIDDEN in text)
        assertFalse(ZkTlsRecordPage.SERIAL in seen.sent.decodeToString())
    }

    @Test
    fun deviceVerifierBehindTheRelay() = runBlocking {
        assumeTrue(tlsn(), "Native library built without tlsn")
        deviceSession(lan = false, relay = base, values = inputs)
        // The relay drops the room once both sockets close, which can trail the holder's result.
        withTimeout(10_000) { while (servers.zkTlsRelay.size != 0) delay(50) }
    }

    /**
     * Another device at a listed private address takes the connection and drops it: nothing private has been sent,
     * so the holder moves on to the relay instead of failing.
     */
    @Test
    fun aWrongLocalPeerFallsThroughToTheRelay() = runBlocking {
        assumeTrue(tlsn(), "Native library built without tlsn")
        ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1")).use { decoy ->
            val dropper = Thread { runCatching { while (true) decoy.accept().close() } }.apply { isDaemon = true; start() }
            deviceSession(lan = false, relay = base, values = inputs, extra = listOf(ZkTlsTransport.Lan("127.0.0.1", decoy.localPort)))
            dropper.interrupt()
        }
        withTimeout(10_000) { while (servers.zkTlsRelay.size != 0) delay(50) }
    }

    @Test
    fun recordNotFound() = runBlocking {
        assumeTrue(tlsn(), "Native library built without tlsn")
        val session = servers.zkTlsVerifier.create(ZkTlsRecordPage.PROFILE_ID, listOf("name"), "測試", "proxy")
        val proved = holder(session.jws, inputs + ("serial" to "Z900000002"))
        assertTrue(proved is ZkResult.Ok, proved.toString())
        assertFalse(proved.value.outcome.found)
        withTimeout(30_000) { while (session.status != "done" && session.status != "failed") delay(50) }
        assertFalse(session.outcome!!.found)
        assertTrue(session.outcome!!.problems.isEmpty())
    }

    /** A device verifier ([lan] on 127.0.0.1, or in a relay room on [relay]) and a holder, run at once. */
    private suspend fun deviceSession(
        lan: Boolean, relay: String?, values: Map<String, String>, extra: List<ZkTlsTransport> = emptyList(),
        client: HttpClient = http,
    ): ZkTlsSeen = kotlinx.coroutines.coroutineScope {
        val verifier = engine(listOf("127.0.0.1"), client).open(lan, relay)
        val profile = servers.zkTlsVerifier.profile(ZkTlsRecordPage.PROFILE_ID)!!
        val request = ZkTlsSessionRequest.create(extra + verifier.transports, verifier.publicKey, profile, listOf("name", "date"), "測試", inlineProfile = true)
        val signer = servers.pki.readerKey("verifier.example")
        val jws = ZkTlsSessionRequest.sign(request, signer, chain = signer.certChain.certificates)
        val verified = async { verifier.verify(jws, request, profile, listOf(servers.recordPage.caDer)) {} }
        val proved = holder(jws, values, client)
        val result = verified.await()
        assertTrue(proved is ZkResult.Ok, proved.toString())
        assertTrue(result is ZkResult.Ok, result.toString())
        assertEquals(if (lan) ZkTlsTransport.Lan::class else ZkTlsTransport.Relay::class, proved.value.transport::class)
        val outcome = ZkTlsCheck.check(request, profile, result.value)
        assertTrue(outcome.passed, outcome.problems.toString())
        assertEquals(proved.value.outcome.fields, outcome.fields)
        result.value
    }

    @Test
    fun relayPairsTwoAndRefusesAThird() = runBlocking {
        val client = HttpClient(Java) { install(WebSockets) }
        try {
            val room = ByteArray(16) { 9 }.toBase64Url()
            val url = "ws://localhost:$port/zktls/relay/$room"
            val a = client.webSocketSession(url)
            val b = client.webSocketSession(url)
            a.send(Frame.Binary(true, byteArrayOf(1, 2, 3)))
            assertEquals(listOf<Byte>(1, 2, 3), withTimeout(5_000) { (b.incoming.receive() as Frame.Binary).readBytes().toList() })
            b.send(Frame.Binary(true, byteArrayOf(4)))
            assertEquals(listOf<Byte>(4), withTimeout(5_000) { (a.incoming.receive() as Frame.Binary).readBytes().toList() })
            val c = client.webSocketSession(url)
            val refused = withTimeout(5_000) { runCatching { c.incoming.receive() }.getOrNull() }
            assertTrue(refused == null || refused is Frame.Close)
            a.close(io.ktor.websocket.CloseReason(io.ktor.websocket.CloseReason.Codes.NORMAL, ""))
            // Closing one side closes the other and frees the room.
            withTimeout(5_000) { runCatching { while (true) b.incoming.receive() } }
            withTimeout(5_000) { while (servers.zkTlsRelay.size > 0) delay(20) }
        } finally {
            client.close()
        }
    }

    /** The last bytes before a close, the end of stream of a finished proof, still reach the peer. */
    @Test
    fun aClosingChannelDeliversItsLastBytes() = runBlocking {
        for (client in listOf(http, okHttp)) client.config { install(WebSockets) }.use { ws ->
            repeat(20) { n ->
                val room = "ws://localhost:$port/zktls/relay/" + ByteArray(16) { (it + n).toByte() }.toBase64Url()
                val a = WebSocketChannel(ws.webSocketSession(room))
                val b = WebSocketChannel(ws.webSocketSession(room))
                val received = async(Dispatchers.IO) {
                    var bytes = 0
                    while (bytes < 18) bytes += runCatching { b.receive().size }.getOrNull() ?: break
                    b.close()
                    bytes
                }
                withContext(Dispatchers.IO) {
                    a.send(ByteArray(2))
                    a.send(ByteArray(16))
                    a.close()
                }
                assertEquals(18, received.await(), "round $n")
            }
        }
    }

    /** A holder learns why a relay channel ended: the peer left, or no verifier answered in the room. */
    @Test
    fun relayChannelsSayHowTheyEnded() = runBlocking {
        val client = HttpClient(Java) { install(WebSockets) }
        try {
            val url = "ws://localhost:$port/zktls/relay/" + ByteArray(16) { 7 }.toBase64Url()
            val verifier = WebSocketChannel(client.webSocketSession(url))
            val holder = WebSocketChannel(client.webSocketSession(url), firstReplyMs = 5_000)
            holder.send(byteArrayOf(1))
            assertEquals(listOf<Byte>(1), verifier.receive().toList())
            verifier.send(byteArrayOf(2))
            assertEquals(listOf<Byte>(2), holder.receive().toList())
            verifier.close()
            assertFailsWith<diw.wallet.core.zk.ffi.ZkException> { holder.receive() }
            assertEquals(ZkTlsChannelEnd.PEER_LEFT, holder.end)
            val failed = assertIs<ZkResult.Failed>(NativeZkTlsEngine.failure(ZkException.Internal(502u), holder))
            assertEquals(ZkTlsChannelEnd.PEER_LEFT.message, failed.reason)
            holder.close()

            // Alone in a room (the verifier already left): no answer within the first-reply time.
            val alone = WebSocketChannel(client.webSocketSession("ws://localhost:$port/zktls/relay/" + ByteArray(16) { 8 }.toBase64Url()), firstReplyMs = 300)
            alone.send(byteArrayOf(1))
            assertFailsWith<diw.wallet.core.zk.ffi.ZkException> { alone.receive() }
            assertEquals(ZkTlsChannelEnd.NO_REPLY, alone.end)
            alone.close()
            withTimeout(5_000) { while (servers.zkTlsRelay.size > 0) delay(20) }
        } finally {
            client.close()
        }
    }
}
