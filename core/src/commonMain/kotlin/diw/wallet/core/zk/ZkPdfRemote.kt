package diw.wallet.core.zk

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.zkpdf.ZkPdfTextRecord
import diw.wallet.core.jose.PlatformCrypto
import io.ktor.client.HttpClient
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url

/**
 * A zkPDF proof made somewhere else (p4-zkp.md section 8): on the desktop app from an exported request file, or on a
 * self-hosted prover. The request carries the public statement and the private windows only, never the whole PDF;
 * the response carries the segment proofs and their outputs. The requesting device trusts nothing in a response
 * until its own verifier accepts every segment against the statement it built itself.
 */
object ZkPdfRemote {
    /** Version 1 carries one statement; version 2 carries one part per proven page (multi-page templates). */
    const val VERSION = 2
    const val REQUEST_TYPE = "ZkPdfProveRequest"
    const val RESPONSE_TYPE = "ZkPdfProveResponse"
    /** File name extensions of an exported request and of the proof made for it. */
    const val REQUEST_EXTENSION = ".zkpdfreq"
    const val RESPONSE_EXTENSION = ".zkpdf"
    const val MEDIA_TYPE = "application/json"
    /** Upper bound of an encoded request or response; private windows stay within the phone circuit limits. */
    const val MAX_BYTES = 48 * 1024 * 1024
    private const val MAX_ITEMS = 64
    private const val MAX_PARTS = 4

    /** The statement and witness of one proven page. */
    class Part(val statement: ZkPdfStatement, val witness: ZkPdfWitness)

    class Request(val id: String, val parts: List<Part>) {
        constructor(id: String, statement: ZkPdfStatement, witness: ZkPdfWitness) : this(id, listOf(Part(statement, witness)))

        init {
            require(parts.isNotEmpty() && parts.size <= MAX_PARTS && parts.all { it.statement.composition == parts[0].statement.composition }) {
                "$PREFIX: parts"
            }
        }

        /** The composition every part is proved in. */
        val composition: String get() = parts.first().statement.composition
    }

    /** The proof of each part of the request, in the request's order. */
    class Response(val requestId: String, val outputs: List<ZkPdfProofOutput>) {
        constructor(requestId: String, output: ZkPdfProofOutput) : this(requestId, listOf(output))

        val output: ZkPdfProofOutput get() = outputs.first()
    }

    fun newId(): String = PlatformCrypto.randomBytes(16).toBase64Url()

    /**
     * Proves every part of [request] with [engine], one after another, and accepts each output only when [engine]
     * verifies it against its statement ([RemoteZkPdfEngine.accept]). [progress] counts the segments of all parts.
     */
    suspend fun proveAll(engine: ZkPdfEngine, request: Request, progress: (String, Int, Int) -> Unit): ZkResult<List<ZkPdfProofOutput>> {
        val outputs = ArrayList<ZkPdfProofOutput>()
        var done = 0
        for (part in request.parts) {
            val before = done
            val r = engine.prove(part.statement, part.witness) { kind, finished, total -> progress(kind, before + finished, before + total) }
            val output = when (r) {
                is ZkResult.Ok -> when (val a = RemoteZkPdfEngine.accept(part.statement, r.value, engine)) {
                    is ZkResult.Ok -> a.value
                    is ZkResult.Failed -> return a
                    ZkResult.Cancelled -> return ZkResult.Cancelled
                }
                is ZkResult.Failed -> return r
                ZkResult.Cancelled -> return ZkResult.Cancelled
            }
            done += output.segments.size
            outputs += output
        }
        return ZkResult.Ok(outputs)
    }

    /** A single-part request is written as version 1, which earlier versions of the wallet and the prover read. */
    fun encodeRequest(request: Request): JsonObject = buildJsonObject {
        put("v", if (request.parts.size == 1) 1 else VERSION)
        put("type", REQUEST_TYPE)
        put("id", request.id)
        if (request.parts.size == 1) {
            put("statement", statement(request.parts[0].statement))
            put("witness", witness(request.parts[0].witness))
        } else {
            putJsonArray("parts") {
                request.parts.forEach { p -> addJsonObject { put("statement", statement(p.statement)); put("witness", witness(p.witness)) } }
            }
        }
    }

    fun encodeResponse(response: Response): JsonObject = buildJsonObject {
        put("v", if (response.outputs.size == 1) 1 else VERSION)
        put("type", RESPONSE_TYPE)
        put("request", response.requestId)
        if (response.outputs.size == 1) output(response.outputs[0]).forEach { (k, v) -> put(k, v) }
        else putJsonArray("parts") { response.outputs.forEach { add(output(it)) } }
    }

    private fun witness(w: ZkPdfWitness): JsonObject = buildJsonObject {
        putJsonArray("private") { w.privateData.forEach { add(it.toBase64Url()) } }
        putJsonArray("salts") { w.salts.forEach { add(it.toBase64Url()) } }
    }

    private fun output(o: ZkPdfProofOutput): JsonObject = buildJsonObject {
        putJsonArray("segments") {
            o.segments.forEach { s ->
                addJsonObject {
                    put("kind", s.kind); put("index", s.index)
                    put("proof", s.proof.toBase64Url()); put("publicInputs", s.publicInputs.toBase64Url())
                }
            }
        }
        putJsonArray("midOuts") { o.midOuts.forEach { add(it.toBase64Url()) } }
        putJsonArray("claimRecords") { o.claimRecords.forEach { add(it.toBase64Url()) } }
        putJsonArray("claimDigests") { o.claimDigests.forEach { add(it.toBase64Url()) } }
        put("proveMs", o.proveMs)
    }

    private fun JsonObject.version(type: String): Int {
        val v = int("v")
        if (v !in 1..VERSION || text("type") != type) bad("version")
        return v
    }

    private fun JsonObject.parts(): List<JsonObject> = list("parts").also { if (it.isEmpty() || it.size > MAX_PARTS) bad("parts") }

    /** Parses a request of version 1 or 2; throws IllegalArgumentException on anything missing or malformed. */
    fun parseRequest(o: JsonObject): Request {
        val v = o.version(REQUEST_TYPE)
        fun part(p: JsonObject): Part {
            val witness = p.obj("witness")
            return Part(
                parseStatement(p.obj("statement")),
                ZkPdfWitness(witness.bytesList("private"), witness.bytesList("salts").onEach { if (it.size != 16) bad("salt") }),
            )
        }
        val id = o.text("id").takeIf { ID.matches(it) } ?: bad("id")
        val parts = if (v == 1) listOf(part(o)) else o.parts().map(::part)
        return runCatching { Request(id, parts) }.getOrElse { bad("parts") }
    }

    fun parseResponse(o: JsonObject): Response {
        val v = o.version(RESPONSE_TYPE)
        fun output(p: JsonObject): ZkPdfProofOutput {
            val segments = p.list("segments").map {
                ZkPdfSegment(it.text("kind"), it.int("index").takeIf { i -> i >= 0 } ?: bad("index"), it.bytes("proof"), it.bytes("publicInputs"))
            }
            if (segments.isEmpty()) bad("segments")
            return ZkPdfProofOutput(
                segments,
                p.bytesList("midOuts").onEach { if (it.size != 32) bad("midOuts") },
                p.bytesList("claimRecords"),
                p.bytesList("claimDigests").onEach { if (it.size != 32) bad("claimDigests") },
                (p["proveMs"] as? JsonPrimitive)?.longOrNull ?: 0L,
            )
        }
        return Response(
            requestId = o.text("request").takeIf { ID.matches(it) } ?: bad("request"),
            outputs = if (v == 1) listOf(output(o)) else o.parts().map(::output),
        )
    }

    fun parse(bytes: ByteArray): JsonObject {
        if (bytes.size > MAX_BYTES) bad("size")
        return runCatching { Json.parseToJsonElement(bytes.decodeToString()) as JsonObject }.getOrElse { bad("json") }
    }

    private fun statement(s: ZkPdfStatement): JsonObject = buildJsonObject {
        put("composition", s.composition)
        put("binding", s.binding.toBase64Url())
        putJsonArray("windows") {
            s.windows.forEach { w ->
                addJsonObject {
                    put("role", w.role); put("midIn", w.midIn.toBase64Url()); put("blocks", w.blocks)
                    put("head", w.head.toBase64Url()); put("tail", w.tail.toBase64Url())
                    w.keyStream?.let { put("keyStream", it.toBase64Url()) }
                }
            }
        }
        putJsonArray("anchors") {
            s.anchors.forEach { a -> addJsonObject { put("record", a.record.encoded().toBase64Url()); put("ordinal", a.ordinal); put("total", a.total) } }
        }
        putJsonArray("slots") {
            s.slots.forEach { slot -> addJsonObject { put("slot", slot.slot); put("before", slot.beforeAnchor); put("after", slot.afterAnchor) } }
        }
        putJsonArray("digitTables") {
            s.digitTables.forEach { t ->
                addJsonObject { put("font", t.font.toBase64Url()); put("width", t.width); putJsonArray("codes") { t.codes.forEach { add(it) } } }
            }
        }
        putJsonArray("predicates") {
            s.predicates.forEach { p ->
                addJsonObject { put("kind", p.kind); put("slot", p.slot); put("format", p.format); put("cutoff", p.cutoff) }
            }
        }
    }

    private fun parseStatement(o: JsonObject): ZkPdfStatement = runCatching {
        ZkPdfStatement(
            composition = o.text("composition"),
            binding = o.bytes("binding"),
            windows = o.list("windows").map {
                ZkPdfStatement.Window(it.text("role"), it.bytes("midIn"), it.int("blocks"), it.bytes("head"), it.bytes("tail"),
                    if (it.containsKey("keyStream")) it.bytes("keyStream") else null)
            },
            anchors = o.list("anchors").map {
                val record = runCatching { ZkPdfTextRecord.parseAll(it.bytes("record")).single() }.getOrElse { bad("record") }
                ZkPdfStatement.Anchor(record, it.int("ordinal"), it.int("total"))
            },
            slots = o.list("slots").map { ZkPdfStatement.Slot(it.int("slot"), it.int("before"), it.int("after")) },
            digitTables = o.list("digitTables").map {
                val codes = (it["codes"] as? JsonArray ?: bad("codes")).map { c -> (c as? JsonPrimitive)?.intOrNull ?: bad("codes") }
                ZkPdfStatement.DigitTable(it.bytes("font"), it.int("width"), codes.toIntArray())
            },
            predicates = o.list("predicates").map { ZkPdfStatement.Predicate(it.int("kind"), it.int("slot"), it.int("format"), it.int("cutoff")) },
        )
    }.getOrElse { e -> if (e is IllegalArgumentException && e.message?.startsWith(PREFIX) == true) throw e else bad("statement") }

    private val ID = Regex("[A-Za-z0-9_-]{16,64}")
    private const val PREFIX = "Invalid zkPDF proof request"

    private fun bad(what: String): Nothing = throw IllegalArgumentException("$PREFIX: $what")
    private fun JsonObject.text(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: bad(key)
    private fun JsonObject.int(key: String) = (this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull ?: bad(key)
    private fun JsonObject.obj(key: String) = this[key] as? JsonObject ?: bad(key)
    private fun JsonObject.bytes(key: String) = runCatching { text(key).fromBase64Url() }.getOrElse { bad(key) }
    private fun JsonObject.list(key: String) = (this[key] as? JsonArray ?: bad(key)).also { if (it.size > MAX_ITEMS) bad(key) }
        .map { it as? JsonObject ?: bad(key) }
    private fun JsonObject.bytesList(key: String) = (this[key] as? JsonArray ?: bad(key)).also { if (it.size > MAX_ITEMS) bad(key) }.map {
        (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content?.let { s -> runCatching { s.fromBase64Url() }.getOrNull() } ?: bad(key)
    }
}

/** A self-hosted prover the holder added in settings: its HTTPS (or private-network) address and access token. */
class ZkProverHost(val name: String, val url: String, val token: String) {
    companion object {
        /** The shortest access token the prover accepts (tools/zk-prover-server). */
        const val MIN_TOKEN = 24

        /**
         * Null when [url] is acceptable; otherwise why not. Plain HTTP is only allowed to private-network addresses, and
         * only where this build's HTTP stack permits clear text to that host ([cleartextPermitted]; Android release
         * builds refuse it, see network_security_config.xml), so a setting that cannot connect is never accepted.
         */
        fun problem(url: String, cleartextPermitted: (String) -> Boolean = { true }): String? {
            val parsed = runCatching { Url(url) }.getOrNull() ?: return ct("core_zkh_bad_url")
            if (parsed.host.isBlank() || parsed.user != null || parsed.password != null || parsed.fragment.isNotEmpty()) return ct("core_zkh_bad_url")
            return when (parsed.protocol) {
                URLProtocol.HTTPS -> null
                URLProtocol.HTTP -> when {
                    !privateHost(parsed.host) -> ct("core_zkh_public_https")
                    !cleartextPermitted(parsed.host) -> ct("core_zkh_https_only")
                    else -> null
                }
                else -> ct("core_zkh_https_only_short")
            }
        }

        private fun privateHost(host: String): Boolean {
            if (host == "localhost" || host.endsWith(".local")) return true
            val parts = host.split('.').mapNotNull { it.toIntOrNull() }
            if (parts.size != 4 || host.count { it == '.' } != 3 || parts.any { it !in 0..255 }) return false
            return parts[0] == 10 || parts[0] == 127 || (parts[0] == 172 && parts[1] in 16..31) || (parts[0] == 192 && parts[1] == 168)
        }
    }
}

/** One call to a prover on another computer: the status code and the JSON body (null when there is none); throws when it cannot be reached. */
fun interface ZkProverTransport {
    suspend fun call(method: String, path: String, body: JsonObject?): Pair<Int, JsonObject?>
}

/** The self-hosted [prover], reached with the app's HTTP client and its access token. */
class ZkProverHttp(private val http: HttpClient, private val prover: ZkProverHost) : ZkProverTransport {
    override suspend fun call(method: String, path: String, body: JsonObject?): Pair<Int, JsonObject?> {
        val response = http.request(prover.url.trimEnd('/') + path) {
            this.method = HttpMethod.parse(method)
            bearerAuth(prover.token)
            if (body != null) {
                contentType(ContentType.Application.Json)
                setBody(body.toString())
            }
        }
        return response.status.value to runCatching { Json.parseToJsonElement(response.bodyAsText()) as JsonObject }.getOrNull()
    }
}

/** A session with a temporary prover (diw-server prover), paired by its one-time QR code and kept in memory only. */
interface ZkPairedProver : ZkProverTransport {
    /** The prover's address, for the consent screens. */
    val url: String

    /** What it offers of [ZKPASSPORT], [ZKPDF] and [ZKTLS]. */
    val features: Set<String>

    /** Ends the session on the prover; failures are ignored. */
    suspend fun end()

    companion object {
        const val ZKPASSPORT = "zkpassport"
        const val ZKPDF = "zkpdf"
        const val ZKTLS = "zktls"
    }
}

/**
 * Proves on another computer of the holder (tools/zk-prover-server, diw-wallet-server's zkpdf or a paired
 * diw-server prover) and checks the result here: [local] verifies every segment against the statement this device
 * built, and the attested outputs must equal the returned ones. Checks and verification stay local, so only the
 * local verification keys are needed.
 */
class RemoteZkPdfEngine(
    private val prover: ZkProverTransport,
    private val local: ZkPdfEngine,
    private val pollMillis: Long = 2000,
) : ZkPdfEngine {
    constructor(prover: ZkProverHost, local: ZkPdfEngine, http: HttpClient, pollMillis: Long = 2000) : this(ZkProverHttp(http, prover), local, pollMillis)

    override fun ready(composition: String, prover: Boolean): Boolean = local.ready(composition, false)

    override suspend fun check(statement: ZkPdfStatement, witness: ZkPdfWitness): ZkResult<ZkPdfCost> = local.check(statement, witness)

    override suspend fun verify(statement: ZkPdfStatement, segments: List<ZkPdfSegment>): ZkResult<ZkPdfVerifiedOutput?> =
        local.verify(statement, segments)

    override suspend fun prove(
        statement: ZkPdfStatement,
        witness: ZkPdfWitness,
        progress: (String, Int, Int) -> Unit,
    ): ZkResult<ZkPdfProofOutput> {
        val request = ZkPdfRemote.Request(ZkPdfRemote.newId(), statement, witness)
        val (status, created) = call("POST", JOBS, ZkPdfRemote.encodeRequest(request)) ?: return UNREACHABLE
        when {
            status == 401 -> return denied()
            status == 429 -> return ZkResult.Failed(ct("core_zkh_busy"), true)
            status !in 200..299 -> return ZkResult.Failed(ct("core_zkh_refused", status), true)
        }
        val job = (created?.get("id") as? JsonPrimitive)?.content ?: return INVALID
        val output = try {
            poll("$JOBS/$job", progress)
        } catch (e: CancellationException) {
            withContext(NonCancellable) { call("DELETE", "$JOBS/$job") }
            throw e
        }
        val body = when (output) {
            is ZkResult.Ok -> output.value
            is ZkResult.Failed -> return output
            ZkResult.Cancelled -> return ZkResult.Cancelled
        }
        val response = runCatching { ZkPdfRemote.parseResponse(body) }.getOrNull() ?: return INVALID
        if (response.requestId != request.id || response.outputs.size != 1) return INVALID
        return accept(statement, response.output, local)
    }

    /** The compositions the prover has complete assets for (GET /v1/health), or why it cannot be reached. */
    suspend fun compositions(): ZkResult<List<String>> {
        val (status, o) = call("GET", "/v1/health") ?: return UNREACHABLE
        if (status == 401) return denied()
        if (status !in 200..299) return ZkResult.Failed(ct("core_zkh_http", status), true)
        val list = (o?.get("compositions") as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
            ?: return INVALID
        return ZkResult.Ok(list.filter { it in ZkPdfStatement.COMPOSITIONS })
    }

    /** A refused token, or for a paired prover a session that ended there. */
    private fun denied() = ZkResult.Failed(ct(if (prover is ZkPairedProver) "core_zkh_pairing_ended" else "core_zkh_denied"), false)

    /** Null when the prover could not be reached. */
    private suspend fun call(method: String, path: String, body: JsonObject? = null): Pair<Int, JsonObject?>? = try {
        prover.call(method, path, body)
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        null
    }

    private suspend fun poll(path: String, progress: (String, Int, Int) -> Unit): ZkResult<JsonObject> {
        var failures = 0
        while (true) {
            val reply = call("GET", path)
            if (reply?.first == 404) return ZkResult.Failed(ct("core_zkh_gone"), true)
            if (reply?.first == 401) return denied()
            val o = reply?.takeIf { it.first in 200..299 }?.second
            if (o == null) {
                // Brief network drops are tolerated; the job keeps running on the host.
                if (++failures > 15) return UNREACHABLE
                delay(pollMillis)
                continue
            }
            failures = 0
            when ((o["state"] as? JsonPrimitive)?.content) {
                "done" -> return ZkResult.Ok(o["result"] as? JsonObject ?: return INVALID)
                "failed" -> return ZkResult.Failed(ct("core_zkh_failed") +
                    ((o["reason"] as? JsonPrimitive)?.content?.take(80) ?: ct("core_reason_unknown")), (o["retryable"] as? JsonPrimitive)?.booleanOrNull ?: false)
                "cancelled" -> return ZkResult.Cancelled
                "running", "queued" -> {
                    val kind = (o["kind"] as? JsonPrimitive)?.content
                    val done = (o["done"] as? JsonPrimitive)?.intOrNull
                    val total = (o["total"] as? JsonPrimitive)?.intOrNull
                    if (kind != null && done != null && total != null) progress(kind, done, total)
                }
                else -> return INVALID
            }
            delay(pollMillis)
        }
    }

    companion object {
        private const val JOBS = "/v1/zkpdf/jobs"
        private val UNREACHABLE get() = ZkResult.Failed(ct("core_zkh_unreachable"), true)
        private val INVALID get() = ZkResult.Failed(ct("core_zkh_bad_answer"), false)
        private val REJECTED get() = ZkResult.Failed(ct("core_zkh_not_verified"), false)

        /**
         * Accepts a proof made elsewhere only when [local] verifies every segment against [statement] (built on this
         * device, with this device's credential key) and the attested window and field outputs equal the returned ones.
         */
        suspend fun accept(statement: ZkPdfStatement, output: ZkPdfProofOutput, local: ZkPdfEngine): ZkResult<ZkPdfProofOutput> {
            val verified = when (val r = local.verify(statement, output.segments)) {
                is ZkResult.Ok -> r.value ?: return REJECTED
                is ZkResult.Failed -> return r
                ZkResult.Cancelled -> return ZkResult.Cancelled
            }
            val same = verified.midOuts.size == output.midOuts.size &&
                verified.midOuts.indices.all { verified.midOuts[it].contentEquals(output.midOuts[it]) } &&
                verified.claimDigests.size == output.claimDigests.size &&
                verified.claimDigests.indices.all { verified.claimDigests[it].contentEquals(output.claimDigests[it]) } &&
                output.claimRecords.size == output.claimDigests.size
            return if (same) ZkResult.Ok(output) else REJECTED
        }
    }
}
