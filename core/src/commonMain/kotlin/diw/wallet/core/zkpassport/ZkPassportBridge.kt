package diw.wallet.core.zkpassport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.crypto.CurveOids
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.zk.native.ZkNativeCalls
import kotlin.io.encoding.Base64

/**
 * The encryption both ends of zkPassport's bridge share (@obsidion/bridge 0.13), and zlib-compressed JSON in 16 KB
 * chunks. Envelope version 1: AES-GCM under the first 32 bytes of the compressed secp256k1 ECDH point with one nonce
 * per session (SHA-256 of the bridge id, 12 bytes). Envelope version 2 (the request link's `bv=2`): one key per
 * direction, HKDF-SHA256 over the point's X with salt creator key then joiner key and info
 * `obsidion-bridge v2 <direction>`, a fresh nonce per message (`0x02 || nonce || ciphertext || tag`), and the outer
 * JSON-RPC id with the direction as associated data, so a frame can be neither replayed under another id nor
 * reflected back to its sender.
 *
 * Common code: secp256k1, AES-GCM and zlib come from the Rust library first (the only source on iOS), HKDF from the
 * platform's provider; the JVM falls back to its providers.
 */
class ZkPassportBridgeChannel private constructor(
    val version: Int,
    private val sendKey: ByteArray,
    private val receiveKey: ByteArray,
    private val sessionNonce: ByteArray?,
    private val sendDirection: Byte,
    private val receiveDirection: Byte,
    private val random: (Int) -> ByteArray,
) {
    private val chunks = HashMap<String, Array<String?>>()

    /** Seals [input] for the frame whose outer JSON-RPC id is [id]. */
    fun seal(input: ByteArray, id: String): ByteArray {
        if (version == 1) return aes(true, sendKey, sessionNonce!!, null, input)
        val nonce = random(12)
        return byteArrayOf(ENVELOPE_V2) + nonce + aes(true, sendKey, nonce, aad(sendDirection, id), input)
    }

    /** Opens what the peer sealed for the frame whose outer JSON-RPC id is [id]. */
    fun open(input: ByteArray, id: String): ByteArray {
        if (version == 1) return aes(false, receiveKey, sessionNonce!!, null, input)
        require(input.size >= 1 + 12 + 16 && input[0] == ENVELOPE_V2) { "not a version 2 envelope" }
        return aes(false, receiveKey, input.copyOfRange(1, 13), aad(receiveDirection, id), input.copyOfRange(13, input.size))
    }

    /** The message an `encryptedMessage` payload carries, once all its chunks are in; null otherwise. */
    fun message(payload: String, id: String): ZkPassportBridgeProtocol.Event.Message? {
        val plain = runCatching { open(BASE64.decode(payload), id).decodeToString() }.getOrNull() ?: return null
        val inner = runCatching { Json.parseToJsonElement(plain).jsonObject }.getOrNull() ?: return null
        val method = (inner["method"] as? JsonPrimitive)?.contentOrNull ?: return null
        val chunk = inner["chunk"] as? JsonObject
        val params = inner["params"] ?: JsonNull
        if (chunk == null) return ZkPassportBridgeProtocol.Event.Message(method, decode(params) ?: return null)
        val id = (chunk["id"] as? JsonPrimitive)?.contentOrNull ?: return null
        val index = (chunk["index"] as? JsonPrimitive)?.intOrNull ?: return null
        val length = (chunk["length"] as? JsonPrimitive)?.intOrNull ?: return null
        if (length !in 1..MAX_CHUNKS || index !in 0 until length) return null
        if (chunks.size > 32 && id !in chunks) return null
        val parts = chunks.getOrPut(id) { arrayOfNulls(length) }
        if (parts.size != length) return null
        parts[index] = (params as? JsonPrimitive)?.contentOrNull ?: return null
        if (parts.any { it == null }) return null
        chunks.remove(id)
        return ZkPassportBridgeProtocol.Event.Message(method, decode(JsonPrimitive(parts.joinToString(""))) ?: return null)
    }

    /** Params arrive as base64 zlib JSON, or as JSON itself. */
    private fun decode(params: JsonElement): JsonElement? {
        val s = (params as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return params
        if (s.isEmpty()) return JsonObject(emptyMap())
        val inflated = runCatching { ZkPassportBridgeProtocol.inflate(BASE64.decode(s)).decodeToString() }.getOrNull()
        return runCatching { Json.parseToJsonElement(inflated ?: s) }.getOrNull()
    }

    /** Frames carrying [method]: one plain frame without params, otherwise 16 KB chunks of base64 zlib JSON; [sent] gets their ids. */
    fun frames(method: String, params: JsonElement?, sent: (String) -> Unit = {}): List<String> {
        val messages = if (params == null) {
            listOf(buildJsonObject { put("method", method); putJsonObject("params") {} })
        } else {
            val compressed = BASE64.encode(
                ZkPassportBridgeProtocol.deflate(Json.encodeToString(JsonElement.serializer(), params).encodeToByteArray()),
            )
            val pieces = compressed.chunked(CHUNK)
            val id = ZkPassportBridgeProtocol.hex(random(16))
            pieces.mapIndexed { i, piece ->
                buildJsonObject {
                    put("method", method)
                    put("params", piece)
                    putJsonObject("chunk") { put("id", id); put("index", i); put("length", pieces.size) }
                }
            }
        }
        return messages.map { inner ->
            val id = ZkPassportBridgeProtocol.hex(random(16))
            sent(id)
            val payload = BASE64.encode(seal(inner.toString().encodeToByteArray(), id))
            buildJsonObject {
                put("jsonrpc", "2.0")
                put("id", id)
                put("method", "encryptedMessage")
                putJsonObject("params") { put("payload", payload) }
            }.toString()
        }
    }

    // No associated data (version 1) is the same as empty associated data in GCM.
    private fun aes(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray?, input: ByteArray): ByteArray =
        CryptoChain.aesGcm(encrypt, key, nonce, aad ?: ByteArray(0), input)

    companion object {
        private const val CHUNK = 16 * 1024
        private const val MAX_CHUNKS = 256
        private const val ENVELOPE_V2: Byte = 0x02
        private const val CREATOR_TO_JOINER: Byte = 0x01
        private const val JOINER_TO_CREATOR: Byte = 0x02

        private fun aad(direction: Byte, id: String) = byteArrayOf(ENVELOPE_V2, direction) + id.encodeToByteArray()

        /**
         * The channel of envelope [version] (1 or 2) between this side's key [privateKey] (public key [ownPublic])
         * and the peer's compressed key [remote]; [creator] is the side whose public key is the bridge id. Null for a
         * key that is not on the curve or an unknown version.
         */
        fun create(
            version: Int,
            remote: ByteArray,
            privateKey: ByteArray,
            ownPublic: ByteArray,
            creator: Boolean,
            random: (Int) -> ByteArray,
        ): ZkPassportBridgeChannel? {
            if (version != 1 && version != 2) return null
            val point = runCatching { CryptoChain.ecMultiply(CurveOids.SECP256K1, privateKey, remote) }.getOrNull() ?: return null
            val compressed = compress(point) ?: return null
            val creatorKey = if (creator) ownPublic else remote
            return when (version) {
                1 -> {
                    val key = compressed.copyOf(32)
                    val nonce = CryptoChain.digest("SHA-256", hex(creatorKey).encodeToByteArray()).copyOf(12)
                    ZkPassportBridgeChannel(1, key, key, nonce, 0, 0, random)
                }
                2 -> {
                    val x = compressed.copyOfRange(1, 33)
                    val salt = if (creator) ownPublic + remote else remote + ownPublic
                    fun derive(direction: String) = CryptoChain.hkdf("SHA-256", x, salt, "obsidion-bridge v2 $direction".encodeToByteArray(), 32)
                    val toJoiner = derive("creator-to-joiner")
                    val toCreator = derive("joiner-to-creator")
                    if (creator) ZkPassportBridgeChannel(2, toJoiner, toCreator, null, CREATOR_TO_JOINER, JOINER_TO_CREATOR, random)
                    else ZkPassportBridgeChannel(2, toCreator, toJoiner, null, JOINER_TO_CREATOR, CREATOR_TO_JOINER, random)
                }
                else -> null
            }
        }

        private fun hex(b: ByteArray) = ZkPassportBridgeProtocol.hex(b)

        /** The compressed form of an uncompressed secp256k1 point (04 || X || Y); null for anything else. */
        private fun compress(point: ByteArray): ByteArray? {
            if (point.size != 65 || point[0] != 4.toByte()) return null
            return byteArrayOf((2 + (point[64].toInt() and 1)).toByte()) + point.copyOfRange(1, 33)
        }

        /** A fresh secp256k1 private key (32 bytes) and its compressed public key; a scalar out of range is drawn again. */
        fun keyPair(random: (Int) -> ByteArray): Pair<ByteArray, ByteArray> {
            while (true) {
                val d = random(32)
                val public = runCatching { CryptoChain.ecPublicKey(CurveOids.SECP256K1, d) }.getOrNull()?.let(::compress) ?: continue
                return d to public
            }
        }

        internal val BASE64 = Base64.Default.withPadding(Base64.PaddingOption.PRESENT_OPTIONAL)

    }
}

/**
 * The creator side of zkPassport's bridge: a secp256k1 key whose compressed public key is the bridge id, ECDH with
 * the holder's key, then [ZkPassportBridgeChannel] of the envelope version the holder's handshake announces (`v`). Pure frame-in, frames-out logic so it can be tested without a
 * network.
 */
class ZkPassportBridgeProtocol(random: (Int) -> ByteArray = PlatformCrypto::randomBytes) {
    sealed interface Event {
        data object Handshake : Event
        data class Message(val method: String, val params: JsonElement) : Event
    }

    private val privateKey: ByteArray
    val publicKey: ByteArray
    val bridgeId: String
    private var channel: ZkPassportBridgeChannel? = null
    private var remote: ByteArray? = null
    private val seen = LinkedHashSet<String>()
    private val random = random
    var lastMessageMillis = 0L
        private set

    init {
        val (d, pub) = ZkPassportBridgeChannel.keyPair(random)
        privateKey = d
        publicKey = pub
        bridgeId = hex(publicKey)
    }

    val established: Boolean get() = channel != null

    /** Handles one text frame; returns the frames to send back and the events for the session. */
    fun receive(text: String, nowMillis: Long): Pair<List<String>, List<Event>> {
        val data = runCatching { Json.parseToJsonElement(text).jsonObject }.getOrNull() ?: return none
        val method = data["method"].text()
        if (method == "ping") return listOf(control("pong")) to emptyList()
        val id = data["id"].text() ?: return none
        if (method == "encryptedMessage" && channel == null) return none
        if (!seen.add(id)) return none
        if (seen.size > 4096) seen.remove(seen.first())
        lastMessageMillis = nowMillis
        val params = data["params"] as? JsonObject ?: return none
        return when (method) {
            "handshake" -> handshake(id, params)
            "encryptedMessage" -> emptyList<String>() to listOfNotNull(channel?.message(params["payload"].text() ?: return none, id))
            else -> none
        }
    }

    private fun handshake(id: String, params: JsonObject): Pair<List<String>, List<Event>> {
        val pub = params["pubkey"].text()?.let(::unhex) ?: return none
        if (remote != null && !remote.contentEquals(pub)) return none
        // A handshake without a version is envelope version 1, as joiners that predate versions send it.
        val version = when (val v = params["v"]) {
            null, JsonNull -> 1
            else -> (v as? JsonPrimitive)?.intOrNull?.takeIf { it == 1 || it == 2 } ?: return none
        }
        val candidate = channel?.takeIf { it.version == version }
            ?: (if (channel == null) ZkPassportBridgeChannel.create(version, pub, privateKey, publicKey, creator = true, random) else null)
            ?: return none
        val greeting = params["greeting"].text()?.let(::unhex) ?: return none
        if (runCatching { candidate.open(greeting, id).decodeToString() }.getOrNull() != "hello") return none
        val first = remote == null
        remote = pub
        channel = candidate
        return encrypted("hello", null) to if (first) listOf(Event.Handshake) else emptyList()
    }

    /** Frames carrying [method] to the holder; none before the handshake. */
    fun encrypted(method: String, params: JsonElement?): List<String> =
        channel?.frames(method, params) { seen.add(it) }.orEmpty()

    /** Asks the bridge for the messages missed while disconnected. */
    fun replay(): String? = lastMessageMillis.takeIf { it > 0 }?.let {
        buildJsonObject { put("method", "replay"); putJsonObject("params") { put("timestamp", maxOf(1L, it - 1000)) } }.toString()
    }

    fun ping(): String = control("ping")

    private fun control(method: String) =
        buildJsonObject { put("method", method); putJsonObject("params") {}; put("nocache", true) }.toString()

    companion object {
        const val URL = "wss://bridge.zkpassport.id"
        private const val MAX_INFLATED = 8 * 1024 * 1024
        private val none = emptyList<String>() to emptyList<Event>()

        internal fun JsonElement?.text(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

        fun hex(b: ByteArray): String = b.toHexString()

        fun unhex(s: String): ByteArray? {
            val h = s.removePrefix("0x")
            if (h.length % 2 != 0 || h.any { it.digitToIntOrNull(16) == null }) return null
            return ByteArray(h.length / 2) { ((h[2 * it].digitToInt(16) shl 4) or h[2 * it + 1].digitToInt(16)).toByte() }
        }

        /** zlib, as java.util.zip.Deflater and pako write it. */
        fun deflate(input: ByteArray): ByteArray = ZkNativeCalls.zlibCompress(input)

        /** zlib of at most 8 MB; a damaged, cut or larger stream throws. */
        fun inflate(input: ByteArray): ByteArray = ZkNativeCalls.zlibDecompress(input, MAX_INFLATED)
    }
}
