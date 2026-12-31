package diw.wallet.core.zkpassport

import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.ZkProofCheck
import diw.wallet.core.zk.ZkProofChecker
import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.zkpassportCertificates
import diw.wallet.core.zk.ffi.zkpassportCircuitRoot
import diw.wallet.core.zk.ffi.zkpassportFacematchCircuits
import diw.wallet.core.zk.ffi.zkpassportInspect
import diw.wallet.core.zk.ffi.zkpassportPlan
import diw.wallet.core.zk.ffi.zkpassportVerify
import diw.wallet.core.zk.ffi.zkpassportVerifyLegacy
import diw.wallet.core.zk.native.ZkDir
import diw.wallet.core.zk.native.ZkFiles
import diw.wallet.core.zk.native.ensurePlatformZkFfi
import diw.wallet.core.zk.native.zkDirPath
import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.contentType
import io.ktor.websocket.Frame
import io.ktor.websocket.WebSocketSession
import io.ktor.websocket.close
import io.ktor.websocket.readText
import kotlin.concurrent.Volatile
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.datetime.TimeZone
import kotlinx.datetime.atStartOfDayIn
import kotlinx.datetime.todayIn
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

/**
 * zkPassport requests over the bridge, verified by the native checker (native/zkpassport-verify) with keys from the
 * circuit registry. [crsDirectory] is the zkPDF asset folder when its full CRS is installed, so zkPDF proving keeps
 * working after a verification in the same process; [nativeReady] reports whether the library has the zkPDF backend
 * and [legacyReady] whether Barretenberg 5 is open for circuit versions before 0.22.0 (ZkEnvironment.zkPassportLegacy).
 * Common code over the native library's common interface (iOS included); JVM callers know it as JvmZkPassportVerifier,
 * with java.io.File directories.
 */
class NativeZkPassportVerifier(
    http: HttpClient,
    cache: ZkDir,
    private val crsDirectory: () -> ZkDir?,
    private val nativeReady: suspend () -> Boolean,
    /** zkPassport's bridge; tests point it at a local relay. */
    private val bridgeUrl: String = ZkPassportBridgeProtocol.URL,
    private val legacyReady: suspend () -> Boolean = { false },
    /** How long a holder that answered over the DIW relay may stay away before the session fails. */
    private val relayGraceMs: Long = RELAY_GRACE_MS,
    /**
     * Whether the library can check everything but the proofs (feature `zkcheck`), so a request with a
     * [ZkPassportConfig.proofChecker] needs no Barretenberg here.
     */
    private val statementReady: suspend () -> Boolean = { false },
) : ZkPassportVerifier {
    init {
        ensurePlatformZkFfi()
    }

    private val client = http.config { followRedirects = true; install(WebSockets) }
    private val registry = ZkPassportRegistry(client, cache)

    override fun open(request: ZkPassportRequest, config: ZkPassportConfig, scope: CoroutineScope): ZkPassportSession {
        val session = Session(request, config, scope)
        session.job = scope.launch(Dispatchers.IO) { session.run() }
        return session
    }

    private inner class Session(
        private val request: ZkPassportRequest,
        private val config: ZkPassportConfig,
        private val scope: CoroutineScope,
    ) : ZkPassportSession {
        override val state = MutableStateFlow<ZkPassportState>(ZkPassportState.Connecting)
        var job: Job? = null
        private val protocol = ZkPassportBridgeProtocol()
        /** One protocol, two connections (bridge and DIW relay): frames are handled one at a time. */
        private val protocolLock = Mutex()
        private val domain = ZkPassport.normalizeDomain(request.domain)
        /** The room on the user's relay a copy of this wallet can answer in (DIW extension); null without a relay. */
        private val relay = config.diwRelay?.let { url ->
            runCatching { ZkPassportDiwRelay.open(url, PlatformCrypto.randomBytes(16)) }.getOrNull()
        }
        /** The local network addresses and BLE service the app listens on for a nearby answer (DIW extension). */
        private val nearby = config.diwNearby?.takeUnless { it.isEmpty }
        private val url = ZkPassport.url(request, protocol.bridgeId, Clock.System.now().epochSeconds, relay, nearby)
        /** Ways that gave up; with none left and nothing nearby, the session fails. */
        @Volatile private var bridgeDown = false
        @Volatile private var relayDown = relay == null
        /** Which connection the holder's handshake came over; the other one is then left alone. */
        @Volatile private var via: String? = null
        private val proofs = ArrayList<JsonObject>()
        private var total = -1
        private var failedProofs = 0
        private var queryResult: JsonElement? = null
        private var finished = false

        override fun close() {
            finished = true
            job?.cancel()
        }

        private val started = TimeSource.Monotonic.markNow()

        private fun nowMs() = started.elapsedNow().inWholeMilliseconds

        private fun finish(s: ZkPassportState) {
            finished = true
            state.value = s
        }

        suspend fun run() = coroutineScope {
            // A nearby holder needs no connection of this device, so the code can be shown at once, even offline.
            if (nearby != null) state.value = ZkPassportState.Waiting(url)
            val relayJob = relay?.let { r -> launch { runRelay(r) } }
            runBridge()
            // A holder answering over the relay, or one who may still come over it, keeps the session after the bridge gave up.
            if (via == VIA_BRIDGE || finished) relayJob?.cancel()
        }

        /** Fails the session once no way is left for a holder to answer. */
        private fun noWayLeft() {
            if (!finished && via == null && bridgeDown && relayDown && nearby == null) finish(ZkPassportState.Failed("connection"))
        }

        override suspend fun nearby(payload: ByteArray): ByteArray {
            val frames = ZkPassportNearbyPayload.decode(payload) ?: return ZkPassportNearbyPayload.reply("payload")
            if (nearby == null) return ZkPassportNearbyPayload.reply("unsupported")
            // The same answer delivered again (a reply lost on the way back) is acknowledged as before.
            if (via == VIA_NEARBY) return ZkPassportNearbyPayload.reply()
            if (finished || via != null) return ZkPassportNearbyPayload.reply("busy")
            val events = protocolLock.withLock {
                // Another connection may have taken the holder's handshake meanwhile.
                if (via != null) return ZkPassportNearbyPayload.reply("busy")
                val now = Clock.System.now().toEpochMilliseconds()
                val read = frames.flatMap { protocol.receive(it, now).second }
                if (read.none { it == ZkPassportBridgeProtocol.Event.Handshake }) return ZkPassportNearbyPayload.reply("handshake")
                via = VIA_NEARBY
                read
            }
            // Verifying takes a while; the holder's link only waits for the receipt.
            scope.launch(Dispatchers.IO) { for (event in events) if (!finished) handle(event) }
            return ZkPassportNearbyPayload.reply()
        }

        private suspend fun runBridge() {
            var attempts = 0
            while (!finished && (via == null || via == VIA_BRIDGE) && attempts <= MAX_RECONNECTS) {
                val ws = try {
                    withTimeout(CONNECT_MS) {
                        client.webSocketSession("$bridgeUrl?id=${protocol.bridgeId}&v=1") {
                            // The holder's app pins the bridge origin to the request's domain.
                            header(HttpHeaders.Origin, "https://$domain")
                        }
                    }
                } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
                    null
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (_: Exception) {
                    null
                }
                if (ws == null) {
                    attempts++
                    delay(1000L shl minOf(attempts, 4))
                    continue
                }
                if (state.value == ZkPassportState.Connecting) state.value = ZkPassportState.Waiting(url)
                if (via != null && via != VIA_BRIDGE) {
                    runCatching { ws.close() }
                    break
                }
                if (attempts > 0) protocol.replay()?.let { ws.send(Frame.Text(it)) }
                attempts = 0
                serve(ws)
                if (!finished) attempts++
            }
            bridgeDown = true
            if (!finished && via == VIA_BRIDGE) finish(ZkPassportState.Failed("connection")) else noWayLeft()
        }

        /**
         * The room on the user's relay (DIW extension): the same bridge messages as binary frames, without the
         * bridge's own control messages. A room holds two connections and is gone when one leaves, so it is opened
         * again: while no holder has come, and for [relayGraceMs] after a holder that came over it was lost. That
         * holder joins again as well and repeats its frames, which the protocol takes once each.
         */
        private suspend fun runRelay(r: ZkPassportDiwRelay) = coroutineScope {
            var failures = 0
            var lostAt = 0L
            while (!finished && (via == null || via == VIA_RELAY)) {
                val left = if (via == VIA_RELAY) lostAt + relayGraceMs - nowMs() else Long.MAX_VALUE
                if (left <= 0) return@coroutineScope finish(ZkPassportState.Failed("connection"))
                val ws = try {
                    withTimeout(CONNECT_MS) { client.webSocketSession(r.address) }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    if (e is kotlinx.coroutines.TimeoutCancellationException) null else throw e
                } catch (_: Exception) {
                    null
                }
                val opened = nowMs()
                var heard = false
                if (ws != null) {
                    if (state.value == ZkPassportState.Connecting) state.value = ZkPassportState.Waiting(url)
                    // A room the lost holder never comes back to is left once its time is up.
                    val watch = if (left == Long.MAX_VALUE) null else launch {
                        delay(left)
                        if (!heard) {
                            runCatching { ws.close() }
                            ws.cancel()
                        }
                    }
                    try {
                        for (frame in ws.incoming) {
                            if (frame !is Frame.Binary) continue
                            val (replies, events) = protocolLock.withLock {
                                protocol.receive(frame.data.decodeToString(), Clock.System.now().toEpochMilliseconds())
                            }
                            if (events.any { it == ZkPassportBridgeProtocol.Event.Handshake }) {
                                if (via != null && via != VIA_RELAY) continue
                                via = VIA_RELAY
                            }
                            if (replies.isNotEmpty() || events.isNotEmpty()) heard = true
                            replies.forEach { ws.send(Frame.Binary(true, it.encodeToByteArray())) }
                            for (event in events) handle(event)
                            if (finished) break
                        }
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        // A connection that was cancelled looks the same as this session being closed.
                        currentCoroutineContext().ensureActive()
                    } catch (_: Exception) {
                        // Opened again below.
                    } finally {
                        watch?.cancel()
                        runCatching { ws.close() }
                    }
                }
                if (finished) break
                if (heard) lostAt = nowMs()
                // A relay that refuses the room closes it at once, which counts as a failure too.
                if (ws != null && (heard || nowMs() - opened > MIN_ROOM_MS)) failures = 0 else failures++
                if (via == null && failures > MAX_RECONNECTS) {
                    // The bridge still serves zkPassport's app; the relay is tried again a few times only.
                    relayDown = true
                    return@coroutineScope noWayLeft()
                }
                if (failures > 0) delay(1000L shl minOf(failures - 1, 3))
            }
        }

        private suspend fun serve(ws: WebSocketSession) {
            val pinger = CoroutineScope(Dispatchers.IO).launch {
                while (isActive) {
                    delay(PING_MS)
                    runCatching { ws.send(Frame.Text(protocol.ping())) }
                }
            }
            try {
                for (frame in ws.incoming) {
                    if (frame !is Frame.Text) continue
                    val (replies, events) = protocolLock.withLock { protocol.receive(frame.readText(), Clock.System.now().toEpochMilliseconds()) }
                    if (events.any { it == ZkPassportBridgeProtocol.Event.Handshake }) {
                        if (via != null && via != VIA_BRIDGE) continue
                        via = VIA_BRIDGE
                    }
                    replies.forEach { ws.send(Frame.Text(it)) }
                    for (event in events) handle(event)
                    if (finished || (via != null && via != VIA_BRIDGE)) break
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // Reconnects below.
            } finally {
                pinger.cancel()
                runCatching { ws.close() }
            }
        }

        private suspend fun handle(event: ZkPassportBridgeProtocol.Event) {
            when (event) {
                ZkPassportBridgeProtocol.Event.Handshake -> state.value = ZkPassportState.Scanned(url)
                is ZkPassportBridgeProtocol.Event.Message -> when (event.method) {
                    "accept" -> state.value = ZkPassportState.Generating
                    "reject" -> finish(ZkPassportState.Rejected)
                    "proof" -> (event.params as? JsonObject)?.let { proof ->
                        if (proofs.size < MAX_PROOFS) proofs.add(proof)
                        total = (proof["total"] as? JsonPrimitive)?.intOrNull ?: total
                        state.value = ZkPassportState.Receiving(proofs.size, maxOf(total, proofs.size))
                        complete()
                    }
                    "done" -> {
                        queryResult = event.params
                        complete()
                    }
                    "error" -> {
                        val error = (event.params as? JsonObject)?.get("error")?.let { it as? JsonPrimitive }?.contentOrNull.orEmpty()
                        when {
                            error == "This ID is not supported yet" -> finish(ZkPassportState.Failed("unsupported_document"))
                            error.startsWith("Cannot generate proof") -> {
                                failedProofs++
                                complete()
                            }
                            else -> finish(ZkPassportState.Failed("holder_error", error.take(200)))
                        }
                    }
                }
            }
        }

        private suspend fun complete() {
            if (queryResult == null || total <= 0 || proofs.size + failedProofs < total) return
            if (failedProofs > 0) return finish(ZkPassportState.Failed("proof_failed"))
            state.value = ZkPassportState.Verifying
            finish(ZkPassportState.Done(verify(request, config, proofs.toList(), queryResult ?: JsonNull)))
        }
    }

    override suspend fun prepareOffline(devMode: Boolean, config: ZkPassportConfig): ZkPassportOfflineState = withContext(Dispatchers.IO) {
        if (!nativeReady()) throw ZkPassportAnswerFailure("native_unavailable")
        val chain = ZkPassport.chain(devMode)
        val rpc = if (chain == ZkPassport.MAINNET) config.mainnetRpc else config.sepoliaRpc
        val now = Clock.System.now().epochSeconds
        try {
            // The version holders prove with (the registry's latest they can prove) and the one built in, which
            // holders fall back to (docs/design/zkpassport.md 5.9).
            val newest = registry.latestCircuitVersion(chain, rpc) { zkpassportCircuitRoot(it) }?.takeIf { ZkPassport.provable(it) }
            for (version in listOfNotNull(newest, ZkPassport.CIRCUIT_VERSION).distinct()) {
                try {
                    val manifest = registry.manifest(chain, version)
                    val circuitRoot = try {
                        zkpassportCircuitRoot(manifest.toString())
                    } catch (e: ZkException) {
                        registry.forget(chain, version)
                        throw ZkPassportAnswerFailure("manifest_root")
                    }
                    val circuits = registry.rootStatus(chain, rpc, ZkPassportRegistry.CIRCUIT_REGISTRY, circuitRoot, now)
                    if (!circuits.value) throw ZkPassportAnswerFailure("circuit_root")
                    // Kept only once its root is valid, as after a verification.
                    registry.remember(chain, version, manifest, emptyMap(), emptyMap())
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // A newer version that cannot be prepared leaves the built-in one, which holders fall back to;
                    // only the built-in version's failure stops the preparation.
                    if (version == ZkPassport.CIRCUIT_VERSION || (e !is ZkPassportRegistry.Unreachable && e !is ZkPassportAnswerFailure)) throw e
                }
            }
            // FaceMatch from 0.23.0 commits to the attestation revocation root; record the registry for offline use.
            registry.latestRootOrNull(chain, rpc, ZkPassportRegistry.ATTESTATION_REVOCATION_REGISTRY)
            val latest = registry.latestRootStatus(chain, rpc, ZkPassportRegistry.CERTIFICATE_REGISTRY)
            if (!registry.rootStatus(chain, rpc, ZkPassportRegistry.CERTIFICATE_REGISTRY, latest.value, now).value) {
                throw ZkPassportAnswerFailure("certificate_root")
            }
            runCatching { registry.certificates(chain, latest.value) { zkpassportCertificates(it) } }
        } catch (e: ZkPassportRegistry.Unreachable) {
            throw ZkPassportAnswerFailure(e.code)
        }
        offlineState(devMode) ?: throw ZkPassportAnswerFailure("offline_record")
    }

    override fun offlineState(devMode: Boolean): ZkPassportOfflineState? {
        val r = registry.offlineRecord(ZkPassport.chain(devMode))
        if (r.latestRoot == null && r.manifests.isEmpty() && r.files == 0) return null
        return ZkPassportOfflineState(r.latestRoot, r.latestAt, r.certificates, r.manifests, r.files, r.bytes)
    }

    override fun clearOffline() = registry.clear()

    /** Checks [proofs] against [request]; never throws. */
    suspend fun verify(request: ZkPassportRequest, config: ZkPassportConfig, proofs: List<JsonObject>, queryResult: JsonElement): ZkPassportResult =
        withContext(Dispatchers.IO) {
            val dev = request.devMode
            // Without Barretenberg here, everything but the proofs is still checked here and they go to the checker.
            val elsewhere = if (nativeReady()) null else config.proofChecker?.takeIf { statementReady() }
                ?: return@withContext ZkPassport.failure("native_unavailable", dev)
            val chain = ZkPassport.chain(dev)
            val bundle = JsonArray(proofs).toString()
            try {
                val info = Json.parseToJsonElement(zkpassportInspect(bundle)).jsonObject
                val version = info["version"]!!.jsonPrimitive.content
                val timestamp = info["timestamp"]!!.jsonPrimitive.longOrNull!!
                val certificateRoot = info["certificateRoot"]!!.jsonPrimitive.content
                val names = info["names"]!!.jsonArray.map { it.jsonPrimitive.content }
                val manifest = registry.manifest(chain, version)
                val circuitRoot = try {
                    zkpassportCircuitRoot(manifest.toString())
                } catch (e: ZkException) {
                    registry.forget(chain, version)
                    return@withContext ZkPassport.failure("manifest_root", dev)
                }
                val rpc = if (chain == ZkPassport.MAINNET) config.mainnetRpc else config.sepoliaRpc
                // Offline, roots this device found valid before count, and the result says as of when.
                val certificateStatus = registry.rootStatus(chain, rpc, ZkPassportRegistry.CERTIFICATE_REGISTRY, certificateRoot, timestamp)
                val circuitStatus = registry.rootStatus(chain, rpc, ZkPassportRegistry.CIRCUIT_REGISTRY, circuitRoot, timestamp)
                val certificateValid = certificateStatus.value
                val circuitValid = circuitStatus.value
                // zkPassport's Android FaceMatch from 0.23.0: its attestation revocation root must be the registry's.
                val revocationRoot = (info["attestationRevocationRoot"] as? JsonPrimitive)?.contentOrNull?.lowercase()
                val revocationStatus = revocationRoot?.let { root ->
                    when {
                        root == ZkPassport.EMPTY_REVOCATION_ROOT -> registry.latestRootOrNullStatus(chain, rpc, ZkPassportRegistry.ATTESTATION_REVOCATION_REGISTRY)
                            .let { ZkPassportRegistry.Answer(it.value == null, it.asOf) }
                        root.removePrefix("0x").all { it == '0' } -> ZkPassportRegistry.Answer(false)
                        else -> registry.rootStatus(chain, rpc, ZkPassportRegistry.ATTESTATION_REVOCATION_REGISTRY, root, timestamp)
                    }
                }
                val asOf = listOfNotNull(certificateStatus.asOf, circuitStatus.asOf, revocationStatus?.asOf).minOrNull()
                val circuits = manifest["circuits"]?.jsonObject ?: JsonObject(emptyMap())
                val pinned = runCatching { Json.parseToJsonElement(zkpassportFacematchCircuits()).jsonObject["circuits"]?.jsonObject }.getOrNull()
                val hashes = names.associateWith { name ->
                    (if (name.startsWith(PROJECT_FACEMATCH)) pinned?.get(name) else circuits[name]?.jsonObject?.get("hash"))?.jsonPrimitive?.content
                        ?: return@withContext ZkPassport.failure("vkey:$name", dev)
                }
                // A proof may bring its key: this project's FaceMatch circuits are in no manifest, and another copy of this
                // wallet sends every key so a requester offline need not download them. The checker hashes each key
                // against the manifest's hash (the list built into the native library for FaceMatch) before using it.
                val carried = proofs.mapNotNull { p ->
                    val name = (p["name"] as? JsonPrimitive)?.contentOrNull
                    val key = (p["vkey"] as? JsonPrimitive)?.contentOrNull?.takeIf { it.length in 1..MAX_VKEY }
                    if (name != null && key != null) name to key else null
                }.toMap()
                val own = carried.filterKeys { it.startsWith(PROJECT_FACEMATCH) }
                val vkeys = hashes.mapValues { (name, hash) -> carried[name] ?: registry.vkey(chain, hash) }
                val requestJson = buildJsonObject {
                    put("proofs", JsonArray(proofs))
                    put("query", ZkPassport.query(request))
                    put("domain", ZkPassport.normalizeDomain(request.domain))
                    request.scope?.takeIf { it.isNotEmpty() }?.let { put("scope", it) }
                    put("devMode", dev)
                    put("validity", request.validitySeconds)
                    put("today", TimeZone.currentSystemDefault().let { zone -> Clock.System.todayIn(zone).atStartOfDayIn(zone).epochSeconds })
                    put("manifest", manifest)
                    putJsonObject("vkeys") { vkeys.forEach { (k, v) -> put(k, v) } }
                    put("certificateRoot", certificateRoot)
                    put("certificateRootValid", certificateValid)
                    put("circuitRoot", circuitRoot)
                    put("circuitRootValid", circuitValid)
                    revocationStatus?.let { put("attestationRevocationRootValid", it.value) }
                    config.oprfKeyHash?.let { put("oprfPublicKeyHash", it) }
                    request.faceMatch?.let { put("facematch", ZkPassport.faceMatchPolicy(it)) }
                }.toString()
                // Circuits before 0.22.0 were keyed by Barretenberg 5, which an optional component brings.
                val legacy = ZkPassport.legacyBackend(version) && (elsewhere != null || legacyReady())
                val result = when {
                    elsewhere != null -> checkedElsewhere(requestJson, version, elsewhere)
                    legacy -> ZkPassport.result(zkpassportVerifyLegacy(requestJson))
                    else -> ZkPassport.result(zkpassportVerify(requestJson, crsDirectory()?.let { ZkFiles.absolute(zkDirPath(it)) }))
                }
                if (result.errors.none { it.startsWith("vkey:") || it.startsWith("circuit_root") || it == "manifest_root" }) {
                    registry.remember(chain, version, manifest, vkeys - own.keys, hashes - own.keys)
                }
                // Only a Barretenberg rejection is worth a second opinion; every other failure is final.
                val decided = (
                    if (!result.verified && config.verifierApiAllowed() && result.errors.isNotEmpty() && result.errors.all { it.startsWith("proof:") }) {
                        // Its answer is kept with the errors, so a refusal or an outage is visible, not silent.
                        when (val answer = verifierApi(request, proofs, queryResult)) {
                            "verified" -> result.copy(verified = true, errors = emptyList(), viaVerifierApi = true)
                            else -> result.copy(errors = result.errors + "verifier_api:$answer")
                        }
                    } else result
                ).let {
                    // Without Barretenberg 5 such proofs cannot verify here at all; say so rather than calling them invalid.
                    if (!it.verified && !legacy && ZkPassport.legacyBackend(version) && it.errors.isNotEmpty() && it.errors.all { e -> e.startsWith("proof:") }) {
                        it.copy(errors = listOf("backend_legacy:$version") + it.errors)
                    } else it
                }
                (if (decided.verified && !dev) decided.copy(csca = csca(chain, certificateRoot, decided, config.cscaAnchors)) else decided)
                    .copy(registryAsOf = asOf, proofs = ZkPassport.browserProofs(proofs, vkeys, version))
            } catch (e: ZkPassportRegistry.Unreachable) {
                ZkPassport.failure(e.code, dev)
            } catch (e: ZkException) {
                ZkPassport.failure("bundle", dev)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                ZkPassport.failure("bundle", dev)
            }
        }

    /**
     * The result of [requestJson] with the proofs verified by [checker]: the native library checks everything else
     * first and lists the proofs only when all of it holds, so nothing is sent for an answer that fails anyway.
     */
    private suspend fun checkedElsewhere(requestJson: String, version: String, checker: ZkProofChecker): ZkPassportResult {
        val plan = Json.parseToJsonElement(zkpassportPlan(requestJson)).jsonObject
        val proven = ZkPassport.result(plan.getValue("whenProven").toString())
        val backend = if (ZkPassport.legacyBackend(version)) ZkBrowserProof.BB5 else ZkBrowserProof.BB6
        val proofs = plan.getValue("proofs").jsonArray.map { e ->
            val p = e.jsonObject
            fun bytes(key: String) = Base64.decode(p.getValue(key).jsonPrimitive.content)
            ZkBrowserProof(backend, p.getValue("name").jsonPrimitive.content, null, bytes("vk"), bytes("proof"), bytes("publicInputs"))
        }
        if (!proven.verified || proofs.isEmpty()) return proven.copy(verified = false, uniqueIdentifier = null)
        return when (val answer = checker.check(proofs)) {
            is ZkProofCheck.Verified -> proven.copy(checkedBy = answer.by)
            is ZkProofCheck.Rejected -> proven.copy(
                verified = false, uniqueIdentifier = null, errors = listOf("proof:${answer.label ?: "unknown"}:rejected"), checkedBy = answer.by,
            )
            is ZkProofCheck.Unchecked -> proven.copy(verified = false, uniqueIdentifier = null, errors = listOf("proof_unchecked:${answer.code}"))
        }
    }

    /**
     * The registry's CSCA keys of the issuing country against [anchors]: the disclosed issuing country, else the
     * countries the proofs limit it to; null when the proofs say nothing about it.
     */
    private suspend fun csca(chain: Long, root: String, result: ZkPassportResult, anchors: List<ByteArray>): ZkPassportCscaCheck? {
        val countries = result.disclosed?.issuingCountry?.takeIf { it.length == 3 }?.let(::listOf) ?: result.issuingCountryIn
        if (countries.isEmpty()) return null
        // Only the package of the proof's own root (fetched or cached under that root): another root may list other
        // CSCAs, so without it the comparison stays undecided.
        val summary = try {
            registry.certificates(chain, root) { zkpassportCertificates(it) }
        } catch (e: ZkPassportRegistry.Unreachable) {
            return ZkPassportCscaCheck(countries, 0, 0, e.code)
        }
        val entries = summary["certificates"]?.jsonArray.orEmpty().mapNotNull { it as? JsonObject }
            .filter { (it["country"] as? JsonPrimitive)?.contentOrNull in countries }
        // Expired CSCAs are left out on both sides: the anchors are the ones valid now.
        val now = Clock.System.now().epochSeconds
        val (valid, expired) = entries.partition { e -> (e["notAfter"] as? JsonPrimitive)?.contentOrNull?.toLongOrNull()?.let { it >= now } ?: true }
        val keys = valid.mapNotNull { (it["publicKey"] as? JsonPrimitive)?.contentOrNull }
        val anchorKeys = anchors.mapNotNull { ZkPassportCsca.publicKey(it) }
        return ZkPassportCscaCheck(countries, keys.size, keys.count { k -> anchorKeys.any { ZkPassportCsca.same(it, k) } }, expired = expired.size)
    }

    /** zkPassport's verifier service: verified, rejected, or unavailable with the HTTP status (0 without an answer). */
    private suspend fun verifierApi(request: ZkPassportRequest, proofs: List<JsonObject>, queryResult: JsonElement): String = runCatching {
        val body = buildJsonObject {
            put("proofs", JsonArray(proofs))
            put("originalQuery", ZkPassport.query(request))
            put("queryResult", queryResult)
            putJsonObject("serviceConfig") {
                put("domain", ZkPassport.normalizeDomain(request.domain))
                request.scope?.takeIf { it.isNotEmpty() }?.let { put("scope", it) }
                put("validityPeriodInSeconds", request.validitySeconds)
                put("devMode", request.devMode)
            }
        }
        val response = withTimeout(60_000) {
            client.post(ZkPassportRegistry.VERIFIER_API) { contentType(ContentType.Application.Json); setBody(body.toString()) }
        }
        val verified = runCatching { (Json.parseToJsonElement(response.bodyAsText()).jsonObject["verified"] as? JsonPrimitive)?.booleanOrNull }.getOrNull()
        when {
            response.status.value in 200..299 && verified == true -> "verified"
            response.status.value in 200..499 && verified == false -> "rejected"
            else -> "unavailable:${response.status.value}"
        }
    }.getOrElse { if (it is kotlinx.coroutines.CancellationException) throw it else "unavailable:0" }

    companion object {
        private const val CONNECT_MS = 20_000L
        private const val PING_MS = 30_000L
        private const val MAX_RECONNECTS = 5
        private const val MAX_PROOFS = 32
        private const val PROJECT_FACEMATCH = "diw_facematch_"
        private const val MAX_VKEY = 16 * 1024
        /** Longer than a relay needs to notice a connection that vanished, plus time for a phone to be back online. */
        private const val RELAY_GRACE_MS = 5 * 60_000L
        /** A room that lasted less was refused rather than left. */
        private const val MIN_ROOM_MS = 2_000L
        private const val VIA_BRIDGE = "bridge"
        private const val VIA_RELAY = "relay"
        private const val VIA_NEARBY = "nearby"
    }
}
