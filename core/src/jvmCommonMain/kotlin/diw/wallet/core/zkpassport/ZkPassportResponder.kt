package diw.wallet.core.zkpassport

import diw.wallet.core.zkpassport.ZkPassportBridgeProtocol.Companion.hex
import diw.wallet.core.zkpassport.ZkPassportBridgeProtocol.Companion.text
import diw.wallet.core.zkpassport.ZkPassportBridgeProtocol.Companion.unhex
import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.websocket.Frame
import io.ktor.websocket.WebSocketSession
import io.ktor.websocket.close
import io.ktor.websocket.readText
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.zkpassportFacematchNonce
import diw.wallet.core.zk.native.bindings.zkpassportFacematchStatement
import java.security.SecureRandom
import java.util.Base64

/**
 * The holder (joiner) side of zkPassport's bridge. The first connection carries the handshake in `moc` and asks
 * with `ooc` for the creator connection's origin, which the bridge reports itself. As in @obsidion/bridge's joiner,
 * the origin the bridge stamps on the requester's encrypted `hello` (its answer to the handshake) counts too when
 * no `ooc` came first; once known, frames the bridge marks with another origin are dropped. Pure frame logic,
 * tested without a network.
 */
class ZkPassportHolderBridge(
    verifierPublicKey: String,
    /** The request link's bridge envelope version (`bv`), 1 when the link has none. */
    envelopeVersion: Int = 1,
    private val random: SecureRandom = SecureRandom(),
) {
    sealed interface Event {
        /** The origin the bridge reports for the requester's connection. */
        data class Origin(val origin: String) : Event
        data class Message(val method: String, val params: JsonElement) : Event
    }

    val bridgeId: String = verifierPublicKey.lowercase().removePrefix("0x")
    private val channel: ZkPassportBridgeChannel
    val publicKey: ByteArray
    private val seen = LinkedHashSet<String>()

    /** The requester's origin as the bridge reported it; null until the `ooc` message arrives. */
    var origin: String? = null
        private set

    init {
        val remote = unhex(bridgeId)?.takeIf { it.size == 33 } ?: throw IllegalArgumentException("verifier key")
        val (d, pub) = ZkPassportBridgeChannel.keyPair(random)
        publicKey = pub
        channel = ZkPassportBridgeChannel.create(envelopeVersion, remote, d, pub, creator = false, random)
            ?: throw IllegalArgumentException("verifier key or bridge envelope version")
    }

    /** The first connection's address: the handshake in `moc` (base64 JSON, percent-encoded) and `ooc`. */
    fun connectUrl(base: String): String = "$base?id=$bridgeId&v=1&moc=${encode(Base64.getEncoder().encodeToString(handshake().encodeToByteArray()))}&ooc"

    /** A later connection: the channel already exists, so only the origin is asked for again. */
    fun reconnectUrl(base: String): String = "$base?id=$bridgeId&v=1&ooc"

    fun handshake(): String {
        val id = id()
        return buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", id)
            put("method", "handshake")
            putJsonObject("params") {
                put("pubkey", hex(publicKey))
                put("greeting", hex(channel.seal("hello".encodeToByteArray(), id)))
                // A version 1 handshake carries no version, so that requesters that predate versions accept it.
                if (channel.version == 2) put("v", 2)
            }
        }.toString()
    }

    /** Handles one text frame; returns the frames to send back and the events for the session. */
    fun receive(text: String): Pair<List<String>, List<Event>> {
        val data = runCatching { Json.parseToJsonElement(text).jsonObject }.getOrNull() ?: return none
        val method = data["method"].text()
        if (method == "ping") return listOf(PONG) to emptyList()
        if (method == "ooc") {
            val reported = ((data["params"] as? JsonObject)?.get("origin")).text()?.let(::originOf) ?: return none
            if (origin != null) return none
            origin = reported
            return emptyList<String>() to listOf(Event.Origin(reported))
        }
        val id = data["id"].text() ?: return none
        if (method != "encryptedMessage" || !seen.add(id)) return none
        if (seen.size > 4096) seen.remove(seen.first())
        val pinned = origin
        val stamped = data["origin"].text()?.let(::originOf)
        if (pinned != null && stamped != pinned) return none
        val payload = ((data["params"] as? JsonObject)?.get("payload")).text() ?: return none
        val message = channel.message(payload, id) ?: return none
        // Only the requester holds the channel key, so a frame that decrypts is its own; the bridge stamped the origin.
        if (pinned == null && stamped != null) {
            origin = stamped
            return emptyList<String>() to listOf(Event.Origin(stamped), Event.Message(message.method, message.params))
        }
        return emptyList<String>() to listOf(Event.Message(message.method, message.params))
    }

    /** Frames carrying [method] to the requester. */
    fun frames(method: String, params: JsonElement?): List<String> = channel.frames(method, params) { seen.add(it) }

    private fun id() = hex(ByteArray(16).also { random.nextBytes(it) })

    companion object {
        private val none = emptyList<String>() to emptyList<Event>()
        private const val PONG = """{"method":"pong","params":{},"nocache":true}"""

        /** As @obsidion/bridge's parseOriginHeader: scheme and host, without port or path. */
        fun originOf(header: String): String? = runCatching {
            val u = java.net.URI(header.trim())
            if (u.scheme.isNullOrEmpty() || u.host.isNullOrEmpty()) null else "${u.scheme.lowercase()}://${u.host.lowercase()}"
        }.getOrNull()

        private fun encode(s: String): String = s.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    }
}

/**
 * Answers one zkPassport request over the bridge (Z3): [connect] opens the channel and learns the requester's
 * origin, [accept] or [reject] tell the requester the holder's choice, [send] delivers the prover's messages. The
 * connection is opened again when it drops while the proofs are made; the bridge keeps what was sent meanwhile, and
 * over the DIW relay, which keeps nothing, everything is sent again.
 */
class ZkPassportResponder(
    http: HttpClient,
    private val incoming: ZkPassportIncoming,
    private val bridgeUrl: String = ZkPassportBridgeProtocol.URL,
    /** How long each connection waits for the origin before it is opened again. */
    private val originWaitMs: Long = ORIGIN_MS,
    /**
     * Answers in the room the link names on a diw-wallet-server relay when it names one (DIW extension: the requester
     * is this wallet), falling back to the bridge when the room does not answer.
     */
    private val useRelay: Boolean = true,
    /**
     * The app's way to the requester's local network or BLE link, when the link names them (DIW extension): the answer
     * is then collected and delivered in one exchange once it is complete.
     */
    private val nearby: ZkPassportNearbyLink? = null,
    /** How long a relay room that was lost is joined again before sending fails. */
    private val relayGraceMs: Long = RELAY_GRACE_MS,
) {
    class Failure(val code: String) : Exception(code)

    private val client = http.config { install(WebSockets) }
    private val bridge = ZkPassportHolderBridge(incoming.verifierPublicKey, incoming.bridgeEnvelopeVersion)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Mutex()
    private var ws: WebSocketSession? = null
    private var reader: Job? = null
    private var originKnown = CompletableDeferred<String>()
    private val received = ArrayList<String>()

    /** The relay room the answer goes through, once its requester said hello there; null over the bridge. */
    @Volatile private var relay: ZkPassportDiwRelay? = null
    /** The live connection to that room; null while it is lost and joined again in the background. */
    private val relaySocket = MutableStateFlow<WebSocketSession?>(null)
    /** Every frame sent over the relay: a room keeps nothing, so a room joined again gets them all once more. */
    private val relayFrames = ArrayList<String>()
    /** How many of [relayFrames] went to [relayFlushed]. */
    private var relaySent = 0
    private var relayFlushed: WebSocketSession? = null
    private val relayLock = Mutex()
    private var rejoining: Job? = null
    @Volatile private var closed = false

    /** The way a nearby answer goes (`lan` or `ble`) once chosen; null over a relay or the bridge. */
    @Volatile private var nearbyWay: String? = null
    /** A nearby answer's frames, the handshake first, until the last message completes it. */
    private val pending = ArrayList<String>()

    /**
     * The requester's origin as the bridge reports it, or over the DIW relay the relay's own origin, shown for
     * reference only: the relay pairs a room by its id alone, so it proves who runs the server, not who is in the room.
     * Nearby nothing reports one.
     */
    val origin: String? get() = relay?.origin ?: if (nearbyWay != null) null else bridge.origin

    /**
     * Whether the bridge reported the https origin of the link's domain (5.3; a relay attack otherwise). Over the DIW
     * relay or nearby nothing vouches for the requester, so it never matches there.
     */
    val originMatches: Boolean get() = relay == null && nearbyWay == null && origin == incoming.expectedOrigin

    /** Whether the answer goes through the DIW relay rather than zkPassport's bridge. */
    val viaRelay: Boolean get() = relay != null

    val channel: ZkPassportChannel get() = when {
        relay != null -> ZkPassportChannel.DIW_RELAY
        nearbyWay == NEARBY_BLE -> ZkPassportChannel.DIW_BLE
        nearbyWay != null -> ZkPassportChannel.DIW_LAN
        else -> ZkPassportChannel.BRIDGE
    }

    /**
     * Connects and waits for the bridge's report of the requester's origin; returns it. The bridge reports it only
     * while the request page is connected, and a page in a phone's background may have lost its connection, so the
     * connection is opened again a few times before giving up.
     */
    suspend fun connect(): String {
        incoming.diwRelay?.takeIf { useRelay }?.let { r -> if (openRelay(r)) return r.origin }
        if (nearby != null && incoming.diwNearby != null) {
            val way = try {
                nearby.probe()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
            if (way != null) {
                lock.withLock {
                    nearbyWay = way
                    pending.clear()
                    pending.add(bridge.handshake())
                }
                return ""
            }
        }
        repeat(ORIGIN_ATTEMPTS) {
            lock.withLock { open(bridge.connectUrl(bridgeUrl)) }
            withTimeoutOrNull(originWaitMs) { originKnown.await() }?.let { return it }
        }
        // What the bridge sent meanwhile (methods only), so the failure tells a silent bridge from a refusal.
        val methods = synchronized(received) { received.toList() }
        // The bridge reports the origin "none" for a topic no request page ever opened, or one it no longer knows.
        if (methods.isNotEmpty() && methods.all { it == OOC_NONE }) throw Failure("bridge_unknown_request")
        throw Failure("bridge_origin:${ORIGIN_ATTEMPTS}x" + methods.joinToString(",", prefix = if (methods.isEmpty()) "" else ":"))
    }

    suspend fun accept() = send(listOf("accept" to null))

    suspend fun reject() = send(listOf("reject" to null))

    /** Sends [messages] in order (method and params; null params for a bare method), reconnecting once if needed. */
    suspend fun send(messages: List<Pair<String, JsonElement?>>) = lock.withLock {
        val frames = messages.flatMap { (method, params) -> bridge.frames(method, params) }
        val link = nearby
        if (nearbyWay != null && link != null) {
            pending.addAll(frames)
            if (messages.none { it.first in LAST }) return@withLock
            val payload = ZkPassportNearbyPayload.encode(pending.toList())
            pending.clear()
            if (payload.size > ZkPassportDiwNearby.MAX_PAYLOAD) throw Failure("nearby_too_large")
            val reply = try {
                link.deliver(payload)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                throw Failure("nearby_$nearbyWay")
            }
            ZkPassportNearbyPayload.replyError(reply)?.let { throw Failure("nearby_reply:$it") }
            return@withLock
        }
        relay?.let { r ->
            relayLock.withLock { relayFrames.addAll(frames) }
            val until = nowMs() + relayGraceMs
            while (true) {
                if (relaySocket.value == null) rejoin(r)
                val left = until - nowMs()
                val socket = (if (left > 0) withTimeoutOrNull(left) { relaySocket.first { it != null } } else null) ?: throw Failure("connection")
                if (flush(socket)) return@withLock
            }
        }
        var attempt = 0
        var index = 0
        while (index < frames.size) {
            val socket = ws ?: run {
                if (attempt++ >= MAX_RECONNECTS) throw Failure("connection")
                delay(1000L * attempt)
                open(bridge.reconnectUrl(bridgeUrl))
                ws!!
            }
            try {
                socket.send(Frame.Text(frames[index]))
                index++
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                ws = null
            }
        }
    }

    /**
     * The proofs of [proved] and the query result, after `accept` was sent. To another copy of this wallet (a DIW
     * relay or nearby) each proof also carries its verification key, so a requester without the Internet need not
     * download it; its checker hashes the key against the manifest before using it. zkPassport's bridge gets the
     * standard messages.
     */
    suspend fun send(proved: ZkPassportProver.Proved) {
        val diw = channel != ZkPassportChannel.BRIDGE
        val keys = proved.proofs.associate { it.name to it.vkey }
        send(
            proved.messages.filter { it.first != "accept" }.map { (method, params) ->
                val o = params as? JsonObject
                val name = (o?.get("name") as? JsonPrimitive)?.contentOrNull
                val key = name?.let { keys[it] }?.takeIf { it.isNotEmpty() }
                method to if (diw && method == "proof" && o != null && key != null && "vkey" !in o) JsonObject(o + ("vkey" to JsonPrimitive(key))) else params
            },
        )
    }

    fun close() {
        closed = true
        reader?.cancel()
        synchronized(this) { rejoining?.cancel() }
        val socket = ws
        ws = null
        val inRoom = relaySocket.value
        relaySocket.value = null
        scope.launch { runCatching { socket?.close() }; runCatching { inRoom?.close() } }.invokeOnCompletion { scope.cancel() }
    }

    /** Uses the requester's room on the DIW relay; false when the relay cannot be reached or nobody answers there. */
    private suspend fun openRelay(r: ZkPassportDiwRelay): Boolean {
        relaySocket.value = joinRoom(r) ?: return false
        relay = r
        return true
    }

    /**
     * Joins the room and sends the handshake there; the connection once the requester answered it with its encrypted
     * hello, null (and the room left) otherwise. A requester that knows this side's key answers a repeated handshake
     * the same way, so this also finds it again after either side lost its connection.
     */
    private suspend fun joinRoom(r: ZkPassportDiwRelay): WebSocketSession? {
        val socket = try {
            withTimeout(CONNECT_MS) { client.webSocketSession(r.address) }
        } catch (e: kotlinx.coroutines.CancellationException) {
            if (e is kotlinx.coroutines.TimeoutCancellationException) return null else throw e
        } catch (_: Exception) {
            return null
        }
        val hello = CompletableDeferred<Boolean>()
        scope.launch {
            var heard = nowMs()
            // The requester answers a ping itself, so silence also tells of a connection lost on its side.
            val pinger = launch {
                while (isActive) {
                    delay(PING_MS)
                    // Sending waits when the connection takes nothing any more, so it must not hold up this check.
                    withTimeoutOrNull(PING_MS) { runCatching { socket.send(Frame.Binary(true, PING.encodeToByteArray())) } }
                    if (nowMs() - heard > RELAY_SILENCE_MS) {
                        runCatching { socket.close() }
                        socket.cancel()
                    }
                }
            }
            try {
                for (frame in socket.incoming) {
                    if (frame !is Frame.Binary) continue
                    heard = nowMs()
                    val (_, events) = bridge.receive(frame.data.decodeToString())
                    if (events.any { it is ZkPassportHolderBridge.Event.Message && it.method == "hello" }) hello.complete(true)
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                if (!isActive) throw e
            } catch (_: Exception) {
                // Joined again below.
            } finally {
                pinger.cancel()
                hello.complete(false)
                if (relaySocket.compareAndSet(socket, null)) rejoin(r)
            }
        }
        val answered = try {
            socket.send(Frame.Binary(true, bridge.handshake().encodeToByteArray()))
            withTimeoutOrNull(RELAY_HELLO_MS) { hello.await() } == true
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
        if (answered) return socket
        runCatching { socket.close() }
        socket.cancel()
        return null
    }

    /**
     * Joins the room again in the background after its connection was lost (a phone changing networks, the room's
     * time limit, the requester reconnecting) and repeats what was sent; the requester ignores frames it already has.
     */
    private fun rejoin(r: ZkPassportDiwRelay) {
        synchronized(this) {
            if (closed || rejoining?.isActive == true) return
            rejoining = scope.launch {
                val until = nowMs() + relayGraceMs
                var attempt = 0
                while (nowMs() < until) {
                    delay(minOf(500L shl minOf(attempt++, 4), 8_000L))
                    val socket = joinRoom(r) ?: continue
                    if (!flush(socket)) continue
                    relaySocket.value = socket
                    // Lost between the two lines above: its reader had nothing to clear yet.
                    if (socket.isActive) return@launch
                    relaySocket.compareAndSet(socket, null)
                }
            }
        }
    }

    /** Sends the frames [socket] has not carried yet; false when it is lost. */
    private suspend fun flush(socket: WebSocketSession): Boolean = relayLock.withLock {
        if (relayFlushed !== socket) {
            relayFlushed = socket
            relaySent = 0
        }
        try {
            while (relaySent < relayFrames.size) {
                socket.send(Frame.Binary(true, relayFrames[relaySent].encodeToByteArray()))
                relaySent++
            }
            true
        } catch (e: kotlinx.coroutines.CancellationException) {
            currentCoroutineContext().ensureActive()
            relaySocket.compareAndSet(socket, null)
            false
        } catch (_: Exception) {
            relaySocket.compareAndSet(socket, null)
            false
        }
    }

    private fun nowMs() = System.nanoTime() / 1_000_000

    private suspend fun open(url: String) {
        val socket = try {
            withTimeout(CONNECT_MS) { client.webSocketSession(url) }
        } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
            throw Failure("connection")
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            throw Failure("connection")
        }
        val previous = ws
        ws = socket
        reader?.cancel()
        if (previous != null) scope.launch { runCatching { previous.close() } }
        reader = scope.launch {
            val pinger = launch {
                while (isActive) {
                    delay(PING_MS)
                    runCatching { socket.send(Frame.Text(PING)) }
                }
            }
            try {
                for (frame in socket.incoming) {
                    if (frame !is Frame.Text) continue
                    val text = frame.readText()
                    if (!originKnown.isCompleted) synchronized(received) {
                        if (received.size < MAX_RECORDED) received.add(methodOf(text))
                    }
                    val (replies, events) = bridge.receive(text)
                    replies.forEach { socket.send(Frame.Text(it)) }
                    events.forEach { if (it is ZkPassportHolderBridge.Event.Origin) originKnown.complete(it.origin) }
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // The next send reconnects.
            } finally {
                pinger.cancel()
                if (ws === socket) ws = null
            }
        }
    }

    /**
     * A frame's JSON-RPC method, limited to a short word: the bridge's frames are not shown otherwise. An origin
     * report of "none" is told apart, as it means the bridge does not know the request.
     */
    private fun methodOf(text: String): String {
        val data = runCatching { Json.parseToJsonElement(text).jsonObject }.getOrNull() ?: return "?"
        val method = (data["method"] as? JsonPrimitive)?.contentOrNull?.takeIf { METHOD.matches(it) } ?: return "?"
        val origin = ((data["params"] as? JsonObject)?.get("origin") as? JsonPrimitive)?.contentOrNull
        return if (method == "ooc" && origin == "none") OOC_NONE else method
    }

    companion object {
        private val METHOD = Regex("^[A-Za-z_]{1,24}$")
        /** Messages after which a nearby answer is complete and goes out. */
        private val LAST = setOf("done", "reject", "error")
        const val NEARBY_LAN = "lan"
        const val NEARBY_BLE = "ble"
        private const val OOC_NONE = "ooc:none"
        private const val MAX_RECORDED = 8
        private const val CONNECT_MS = 15_000L
        private const val ORIGIN_MS = 15_000L
        private const val ORIGIN_ATTEMPTS = 3
        private const val PING_MS = 25_000L
        private const val MAX_RECONNECTS = 3
        /** How long the requester has to answer the handshake in its relay room before the bridge is tried. */
        private const val RELAY_HELLO_MS = 15_000L
        /** Two pings without any frame from the requester: the connection is lost. */
        private const val RELAY_SILENCE_MS = 60_000L
        /** Longer than the relay needs to notice a connection that vanished (its ping timeout). */
        private const val RELAY_GRACE_MS = 150_000L
        private const val PING = """{"method":"ping","params":{},"nocache":true}"""
    }
}

/** [ZkPassportHolder] over zkPassport's bridge and [ZkPassportProver]. */
class JvmZkPassportHolder(
    private val http: HttpClient,
    private val prover: ZkPassportProver,
    private val bridgeUrl: String = ZkPassportBridgeProtocol.URL,
    /** The socket factory of the local network that reaches a paired prover (Android); null for the default route. */
    private val network: (String) -> javax.net.SocketFactory? = { null },
) : ZkPassportHolder {
    override suspend fun connect(incoming: ZkPassportIncoming, rpc: String?, nearby: ZkPassportNearbyLink?): ZkPassportAnswer {
        val responder = ZkPassportResponder(http, incoming, bridgeUrl, nearby = nearby)
        val origin = try {
            responder.connect()
        } catch (e: ZkPassportResponder.Failure) {
            responder.close()
            throw ZkPassportAnswerFailure(e.code)
        }
        return Answer(responder, incoming, origin, rpc)
    }

    override suspend fun prepareOffline(chip: ZkPassportChip, devMode: Boolean, rpc: String?, progress: (ZkPassportAnswerProgress) -> Unit): Int = try {
        prover.prepare(ZkPassportProver.Chip(chip.sod, chip.dg1, chip.dg2), devMode, rpc) { p ->
            progress(
                when (p) {
                    ZkPassportProver.Progress.Registry -> ZkPassportAnswerProgress.Registry
                    is ZkPassportProver.Progress.Circuits -> ZkPassportAnswerProgress.Circuits(p.count)
                    is ZkPassportProver.Progress.Proving -> ZkPassportAnswerProgress.Proving(p.index, p.total, p.name)
                },
            )
        }.circuits
    } catch (e: ZkPassportProver.Failure) {
        throw ZkPassportAnswerFailure(e.code)
    } catch (e: ZkPassportRegistry.Unreachable) {
        throw ZkPassportAnswerFailure(e.code)
    }

    override suspend fun pair(link: String): ZkPassportPairedProver = try {
        ZkPassportPairedClient.pair(link, network)
    } catch (e: ZkPassportProver.Failure) {
        throw ZkPassportAnswerFailure(e.code)
    }

    override suspend fun faceMatchStatement(
        chip: ZkPassportChip,
        appVersion: String,
        strict: Boolean,
        embedding: FloatArray,
        cosine: Long,
        threshold: Long,
    ): ZkPassportFaceMatchStatement = withContext(Dispatchers.IO) {
        val b64 = Base64.getEncoder()
        val request = buildJsonObject {
            put("sod", b64.encodeToString(diw.wallet.core.document.mrtd.BerToDer.sod(chip.sod)))
            chip.dg2?.let { put("dg2", b64.encodeToString(it)) }
            put("app_version", appVersion)
            put("mode", if (strict) "strict" else "regular")
            putJsonArray("embedding") { embedding.forEach { add(JsonPrimitive(it)) } }
            put("cosine", cosine)
            put("threshold", threshold)
        }
        try {
            val o = Json.parseToJsonElement(zkpassportFacematchStatement(request.toString())).jsonObject
            val decoder = Base64.getDecoder()
            ZkPassportFaceMatchStatement(
                decoder.decode((o["clientData"] as JsonPrimitive).content), decoder.decode((o["toSign"] as JsonPrimitive).content),
            )
        } catch (e: ZkException.InvalidInput) {
            throw ZkPassportAnswerFailure("facematch:" + (e.reason.takeIf { Regex("^[a-z0-9_]{1,40}$").matches(it) } ?: "other"))
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            throw ZkPassportAnswerFailure("facematch_unsupported")
        }
    }

    override suspend fun faceMatchNonce(clientData: ByteArray, signature: ByteArray): String = withContext(Dispatchers.IO) {
        val b64 = Base64.getEncoder()
        val request = buildJsonObject {
            put("client_data", b64.encodeToString(clientData))
            put("signature", b64.encodeToString(signature))
        }
        try {
            (Json.parseToJsonElement(zkpassportFacematchNonce(request.toString())).jsonObject["nonce"] as JsonPrimitive).content
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            throw ZkPassportAnswerFailure("facematch_integrity")
        }
    }

    private companion object {
        const val PROJECT_FACEMATCH = "diw_facematch_"
        const val PLATFORM_FACEMATCH = "facematch_android_"
    }

    private inner class Answer(
        private val responder: ZkPassportResponder,
        private val incoming: ZkPassportIncoming,
        override val origin: String,
        private val rpc: String?,
    ) : ZkPassportAnswer {
        override val originMatches: Boolean get() = responder.originMatches

        override val channel: ZkPassportChannel get() = responder.channel

        override suspend fun reject() = bridged { responder.reject() }

        override suspend fun answer(
            chip: ZkPassportChip,
            target: ZkPassportProverTarget,
            faceMatch: ZkPassportFaceMatchEvidence?,
            progress: (ZkPassportAnswerProgress) -> Unit,
        ) {
            // Checked before the requester hears "accept": an answer that cannot hold what was asked is not started.
            val asked = incoming.faceMatchMode
            if (asked != null && (faceMatch == null || faceMatch.kind !in incoming.faceMatchKinds || (asked == "strict") != faceMatch.strict)) {
                throw ZkPassportAnswerFailure("facematch_unsupported")
            }
            bridged { responder.accept() }
            val job = ZkPassportProver.Job(
                query = incoming.query, domain = incoming.domain, scope = incoming.scope, devMode = incoming.devMode, rpc = rpc,
                faceMatch = faceMatch.takeIf { asked != null },
            )
            val step: (ZkPassportProver.Progress) -> Unit = { p ->
                progress(
                    when (p) {
                        ZkPassportProver.Progress.Registry -> ZkPassportAnswerProgress.Registry
                        is ZkPassportProver.Progress.Circuits -> ZkPassportAnswerProgress.Circuits(p.count)
                        is ZkPassportProver.Progress.Proving -> ZkPassportAnswerProgress.Proving(p.index, p.total, p.name)
                    },
                )
            }
            val proved = try {
                when (target) {
                    ZkPassportProverTarget.Device -> prover.prove(ZkPassportProver.Chip(chip.sod, chip.dg1, chip.dg2), job, progress = step)
                    // DG2 never leaves this device; the prover reads the registries from its own node.
                    is ZkPassportProverTarget.Host ->
                        ZkPassportRemote.prove(ZkPassportRemote.Host(http, target.url, target.token), ZkPassportProver.Chip(chip.sod, chip.dg1, null), job, step)
                    is ZkPassportProverTarget.Paired -> {
                        val client = target.prover as? ZkPassportPairedClient ?: throw ZkPassportProver.Failure("pairing_lost")
                        ZkPassportRemote.prove(client, ZkPassportProver.Chip(chip.sod, chip.dg1, null), job, step)
                    }
                }.also { proved ->
                    // A prover from before FaceMatch ignores that part of the job; the answer would lack the proof.
                    if (job.faceMatch != null && proved.proofs.none { it.name.startsWith(PROJECT_FACEMATCH) || it.name.startsWith(PLATFORM_FACEMATCH) }) {
                        throw ZkPassportProver.Failure("facematch_remote")
                    }
                }
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                // Registry downloads fail with their own code; anything else is named by its type for the details.
                val code = when (e) {
                    is ZkPassportProver.Failure -> e.code
                    is ZkPassportRegistry.Unreachable -> e.code
                    else -> "other:" + (e::class.simpleName ?: "error")
                }
                // The requester's app reads these texts; the one for documents without inputs is the SDK's own.
                val text = if (code == "inputs" || code.startsWith("inputs:")) "This ID is not supported yet" else "Proof generation failed: $code"
                runCatching { responder.send(listOf("error" to buildJsonObject { put("error", text) })) }
                throw ZkPassportAnswerFailure(code)
            }
            progress(ZkPassportAnswerProgress.Sending)
            bridged { responder.send(proved) }
        }

        override fun close() = responder.close()

        private suspend fun bridged(block: suspend () -> Unit) = try {
            block()
        } catch (e: ZkPassportResponder.Failure) {
            throw ZkPassportAnswerFailure(e.code)
        }
    }
}
