package diw.testservers

import diw.wallet.core.document.sign.CleartextHttp
import diw.wallet.core.profile.bonds.LanInterface
import diw.wallet.core.profile.bonds.LanNic
import diw.wallet.core.profile.bonds.LanNics
import diw.wallet.core.profile.bonds.PortableBondsLanLink
import diw.wallet.core.profile.bonds.jvmLanNics
import diw.wallet.core.profile.bonds.postFirst
import diw.wallet.core.zktls.KtorZkTlsLan
import diw.wallet.core.zktls.PrimedChannel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The local network route of iOS (ktor-network sockets), run on the JVM against the same clients as the JVM link. */
class PortableBondsLanLinkTest {
    private val link = PortableBondsLanLink(::jvmLanNics)

    @Test
    fun serverAnswersUntilAnExchangeEnds() = runBlocking<Unit> {
        val url = CompletableDeferred<String>()
        val bodies = mutableListOf<String>()
        val served = async {
            link.serve(listOf("127.0.0.1"), "/age/secret", 4096, { url.complete(it.single()) }, { target ->
                if (target == "/request/1") "application/oauth-authz-req+jwt" to "jwt".encodeToByteArray() else null
            }) { body ->
                val text = body.decodeToString()
                bodies += text
                """{"status":"$text"}""".encodeToByteArray() to (text == "package")
            }
        }
        val at = withTimeout(10.seconds) { url.await() }
        assertTrue(at.startsWith("http://127.0.0.1:") && at.endsWith("/age/secret"), at)
        // The JVM's own clear-text client talks to it as to the JVM server.
        val raw = CleartextHttp()
        assertEquals(404, raw.exchange(at.replace("secret", "other"), "x".encodeToByteArray(), "application/json", null).status)
        assertEquals(413, raw.exchange(at, ByteArray(5000), "application/json", null).status)
        val got = link.exchange(at.replace("/age/secret", "/request/1"), null, null, null, 10.seconds)
        assertEquals(200, got.status)
        assertEquals("jwt", got.body.decodeToString())
        assertEquals(404, link.exchange(at.replace("/age/secret", "/request/2"), null, null, null, 10.seconds).status)
        assertEquals(200 to """{"status":"junk"}""", link.post(at, "junk".encodeToByteArray(), 10.seconds))
        assertFalse(served.isCompleted, "a body that is not the package does not end the exchange")
        assertEquals(200 to """{"status":"package"}""", raw.exchange(at, "package".encodeToByteArray(), "application/json", null).let { it.status to it.body.decodeToString() })
        assertEquals("package", withTimeout(10.seconds) { served.await() }.decodeToString())
        assertEquals(listOf("junk", "package"), bodies)
        assertTrue(runCatching { link.post(at, "late".encodeToByteArray(), 2.seconds) }.isFailure, "the server is closed afterwards")
    }

    @Test
    fun cancellingStopsListening() = runBlocking<Unit> {
        val url = CompletableDeferred<String>()
        val served = async { link.serve(listOf("127.0.0.1"), "/p", 10, { url.complete(it.single()) }) { ByteArray(0) to true } }
        val at = withTimeout(10.seconds) { url.await() }
        served.cancel()
        runCatching { served.await() }
        assertTrue(runCatching { link.post(at, "x".encodeToByteArray(), 2.seconds) }.isFailure)
    }

    @Test
    fun postFirstMovesPastAnAddressThatDoesNotAnswer() = runBlocking<Unit> {
        val dead = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { "http://127.0.0.1:${it.localPort}/age/x" }
        val url = CompletableDeferred<String>()
        val served = async { link.serve(listOf("127.0.0.1"), "/age/x", 4096, { url.complete(it.single()) }) { "{}".encodeToByteArray() to true } }
        val live = withTimeout(10.seconds) { url.await() }
        assertEquals(200 to "{}", link.postFirst(listOf(dead, live), "package".encodeToByteArray(), 10.seconds))
        withTimeout(10.seconds) { served.await() }
    }

    /** iOS names: Wi-Fi en0 and the Personal Hotspot bridge100 stay; mobile data, VPN and peer-to-peer Wi-Fi go. */
    @Test
    fun iosCardsAreClassified() {
        fun nic(name: String, a: String, prefix: Int = 24) = LanNic(name, if (name == "en0") "Wi-Fi" else "", LanNics.ipv4(a)!!, prefix)
        val nics = listOf(
            nic("pdp_ip0", "10.64.3.2", 30), nic("utun3", "10.8.0.2"), nic("bridge100", "172.20.10.1", 28),
            nic("en0", "192.168.1.20"), nic("awdl0", "192.168.9.9"), nic("en2", "8.8.8.8"),
        )
        val found = LanNics.interfaces(nics)
        assertEquals(listOf("192.168.1.20", "172.20.10.1"), found.map { it.address })
        assertEquals(listOf(LanInterface.Kind.WIFI, LanInterface.Kind.HOTSPOT), found.map { it.kind })
        assertEquals(listOf("http://172.20.10.3:1/x", "http://10.0.0.1:1/x"), LanNics.preferred(nics, listOf("http://10.0.0.1:1/x", "http://172.20.10.3:1/x")))
        assertNull(LanNics.ipv4("192.168.1"))
        assertNull(LanNics.ipv4("192.168.1.256"))
    }

    /** zkTLS straight over the local network with ktor-network sockets: the holder's first bytes are put back. */
    @Test
    fun zkTlsChannelsCarryTheStream() = runBlocking<Unit> {
        val lan = KtorZkTlsLan()
        val listener = lan.listen("127.0.0.1")!!
        val accepted = async(Dispatchers.IO) { listener.next(5_000) { it.decodeToString().startsWith("hello") } }
        val holder = withContext(Dispatchers.IO) { lan.connect("127.0.0.1", listener.port, 5_000, 5_000) }
        withContext(Dispatchers.IO) { holder.send("hello verifier".encodeToByteArray()) }
        val verifier = withTimeout(10.seconds) { accepted.await() }!!
        assertIs<PrimedChannel>(verifier)
        withContext(Dispatchers.IO) {
            assertEquals("hello verifier", verifier.receive().decodeToString())
            verifier.send(ByteArray(40_000) { it.toByte() })
            val back = java.io.ByteArrayOutputStream()
            while (back.size() < 40_000) back.write(holder.receive())
            assertContentEquals(ByteArray(40_000) { it.toByte() }, back.toByteArray())
            holder.close()
            assertTrue(runCatching { verifier.receive() }.isFailure, "the holder left")
            verifier.close()
        }
        listener.close()
        assertNull(withContext(Dispatchers.IO) { listener.next(1_000) { true } })
    }
}
