package diw.testservers.zkpassport

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.zk.ffi.ZkFfi
import diw.wallet.core.zk.native.NativeCrypto
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zkpassport.ZkPassport
import diw.wallet.core.zkpassport.ZkPassportBridgeChannel
import diw.wallet.core.zkpassport.ZkPassportBridgeProtocol
import diw.wallet.core.zkpassport.ZkPassportHolderBridge
import diw.wallet.core.zkpassport.ZkPassportRequest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.bouncycastle.asn1.sec.SECNamedCurves
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Base64
import org.junit.jupiter.api.Assumptions.assumeTrue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The bridge's envelope version 2 (@obsidion/bridge 0.13, the request link's `bv=2`) against the vectors of
 * @obsidion/bridge's tests/vectors/envelope-v2.json (creator key 0x09..., joiner key 0x07...), as zkPassport's Rust
 * bridge crate checks them, and both sides of this wallet talking to each other with it.
 */
class ZkPassportBridgeEnvelopeTest {
    private val curve = SECNamedCurves.getByName("secp256k1")
    private val creatorKey = ByteArray(32) { 9 }
    private val joinerKey = ByteArray(32) { 7 }
    private val creatorPublic = curve.g.multiply(BigInteger(1, creatorKey)).normalize().getEncoded(true)
    private val joinerPublic = curve.g.multiply(BigInteger(1, joinerKey)).normalize().getEncoded(true)
    private val secure = SecureRandom()
    private val random = { n: Int -> ByteArray(n).also(secure::nextBytes) }

    private fun hex(b: ByteArray) = ZkPassportBridgeProtocol.hex(b)
    private fun unhex(s: String) = ZkPassportBridgeProtocol.unhex(s)!!

    private fun channel(version: Int, creator: Boolean) = if (creator) {
        ZkPassportBridgeChannel.create(version, joinerPublic, creatorKey, creatorPublic, creator = true, random)!!
    } else {
        ZkPassportBridgeChannel.create(version, creatorPublic, joinerKey, joinerPublic, creator = false, random)!!
    }

    @Test
    fun theVectorsOpen() {
        assertEquals("0256b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967", hex(creatorPublic))
        val creator = channel(2, creator = true)
        val joiner = channel(2, creator = false)
        // What the joiner sent, with its nonces: the creator opens it under the same outer id only.
        val sent = listOf(
            Triple("000102030405060708090a0b0c0d0e0f", "hello", "02000000000000000000000001820b4c4f78afba6095eed1137a92dbb6698ff63c1c"),
            Triple("handshake-1", "", "02ffffffffffffffffffffffff0f683477d32b7eb781860944120231f4"),
        )
        for ((id, plain, envelope) in sent) {
            assertEquals(plain, creator.open(unhex(envelope), id).decodeToString())
            assertFailsWith<Exception> { creator.open(unhex(envelope), "another-id") }
            // A frame is never opened by its own sender: the directions have their own keys.
            assertFailsWith<Exception> { joiner.open(unhex(envelope), id) }
        }
        // What the creator sent: the joiner opens it.
        val received = "02a0a1a2a3a4a5a6a7a8a9aaaba3ea0aa7adc1a4d59e34fa89e74f8ddaa0d4448863ee848ef35d74a523bb830c10b4580b53f4ecd73a708cfcc662"
        assertEquals("""{"method":"hello","params":{}}""", joiner.open(unhex(received), "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").decodeToString())
        assertFailsWith<Exception> { joiner.open(unhex(received), "another-id") }
    }

    @Test
    fun versionOneMatchesTheBridge() {
        // AES-GCM("hello") under the version 1 key and session nonce, from @obsidion/bridge's encryption.ts.
        val creator = channel(1, creator = true)
        assertEquals("hello", creator.open(unhex("72db6df8651ea177554399a55f9294837d6680b1de"), "").decodeToString())
        assertNull(ZkPassportBridgeChannel.create(3, creatorPublic, joinerKey, joinerPublic, creator = false, random))
    }

    @Test
    fun noNonceRepeatsAcrossFrames() {
        val joiner = channel(2, creator = false)
        val noise = buildString { var x = 1L; repeat(80_000) { x = x * 6364136223846793005L + 1442695040888963407L; append('a' + ((x ushr 33) % 26).toInt()) } }
        val frames = joiner.frames("proof", buildJsonObject { put("proof", noise) })
        assertTrue(frames.size > 1)
        val nonces = frames.map { f ->
            val payload = (Json.parseToJsonElement(f).jsonObject["params"] as JsonObject)["payload"] as JsonPrimitive
            Base64.getDecoder().decode(payload.content).copyOfRange(1, 13).toList()
        }.toSet()
        assertEquals(frames.size, nonces.size)
    }

    @Test
    fun bothSidesTalkWithVersionTwo() {
        val creator = ZkPassportBridgeProtocol()
        val holder = ZkPassportHolderBridge(creator.bridgeId, envelopeVersion = 2)
        val handshake = holder.handshake()
        assertEquals(JsonPrimitive(2), (Json.parseToJsonElement(handshake).jsonObject["params"] as JsonObject)["v"])
        val (hello, events) = creator.receive(handshake, 1)
        assertEquals(listOf<ZkPassportBridgeProtocol.Event>(ZkPassportBridgeProtocol.Event.Handshake), events)
        assertEquals("hello", (holder.receive(hello.single()).second.single() as ZkPassportHolderBridge.Event.Message).method)
        val proof = buildJsonObject { put("proof", "x".repeat(40_000)); put("index", 0) }
        val received = holder.frames("proof", proof).flatMap { creator.receive(it, 2).second }
        assertEquals(listOf<ZkPassportBridgeProtocol.Event>(ZkPassportBridgeProtocol.Event.Message("proof", proof)), received)
        // A frame replayed under another outer id is not read.
        val note = creator.encrypted("note", buildJsonObject { put("x", 1) }).single()
        val moved = JsonObject(Json.parseToJsonElement(note).jsonObject + ("id" to JsonPrimitive("0".repeat(32)))).toString()
        assertTrue(holder.receive(moved).second.isEmpty())
        assertEquals(buildJsonObject { put("x", 1) }, (holder.receive(note).second.single() as ZkPassportHolderBridge.Event.Message).params)
    }

    @Test
    fun aVersionOneHolderStillWorksAndLinksAskForTwo() {
        val creator = ZkPassportBridgeProtocol()
        val holder = ZkPassportHolderBridge(creator.bridgeId)
        assertNull((Json.parseToJsonElement(holder.handshake()).jsonObject["params"] as JsonObject)["v"])
        val (hello, _) = creator.receive(holder.handshake(), 1)
        assertEquals("hello", (holder.receive(hello.single()).second.single() as ZkPassportHolderBridge.Event.Message).method)
        val link = ZkPassport.url(ZkPassportRequest(domain = "verifier.example", name = "Door", purpose = "Entry"), creator.bridgeId, 1_800_000_000)
        assertTrue("&bv=2" in link, link)
        assertEquals(2, ZkPassport.parseLink(link)!!.bridgeEnvelopeVersion)
        assertEquals(1, ZkPassport.parseLink(link.replace("&bv=2", ""))!!.bridgeEnvelopeVersion)
    }

    /**
     * The same vectors and a whole exchange with the Rust library first in the chain (secp256k1, AES-GCM, zlib), as iOS
     * runs them; the runs above use whatever is loaded, the JVM providers when nothing is.
     */
    @Test
    fun theRustLibraryRunsTheBridge() {
        val wanted = System.getenv("DIW_ZK_NATIVE_LIBRARY") != null || ZkNative::class.java.getResource("/zk/native") != null
        assumeTrue(wanted, "ZK native library not built")
        assertTrue(ZkNative.ensureLoaded(), "the Rust library does not load: ${ZkNative.loadFailure}")
        assertTrue(CryptoChain.native === NativeCrypto && ZkFfi.installed)
        val packed = ZkPassportBridgeProtocol.deflate("hello".repeat(50).encodeToByteArray())
        assertEquals("hello".repeat(50), java.util.zip.InflaterInputStream(packed.inputStream()).readBytes().decodeToString())
        assertFailsWith<Exception> { ZkPassportBridgeProtocol.inflate(packed.copyOf(packed.size / 2)) }
        theVectorsOpen()
        versionOneMatchesTheBridge()
        bothSidesTalkWithVersionTwo()
    }
}
