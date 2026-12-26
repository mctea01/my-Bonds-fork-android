package diw.wallet.core.zkpassport

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.readRawBytes
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.zk.native.ZkDir
import diw.wallet.core.zk.native.ZkFiles
import diw.wallet.core.zk.native.ZkNativeCalls
import diw.wallet.core.zk.native.zkDirPath
import io.ktor.http.Url
import kotlinx.io.IOException
import kotlin.time.Clock

/**
 * zkPassport's registries: circuit manifests and packaged circuits from its CDN, and root validity from the root
 * registry contract over Ethereum JSON-RPC. Manifests and verification keys are cached under [cache] so a version
 * seen once verifies offline; nothing fetched is trusted before the native checker hashed it against the registry.
 * For offline use (docs/design/zkpassport.md 5.8) the registry's answers are recorded too: a root found valid, and
 * the latest certificate root, with the time of the check. When the node cannot be reached, [rootStatus] and
 * [latestRoot] fall back to that record and say how old it is; a root never found valid is never taken from it.
 * Common code; [cacheDirectory] is a java.io.File on the JVM.
 */
class ZkPassportRegistry(private val http: HttpClient, cacheDirectory: ZkDir) {
    private val cache = zkDirPath(cacheDirectory)

    class Unreachable(val code: String) : IOException(code)

    private fun base(chain: Long) = if (chain == ZkPassport.MAINNET) MAINNET_CIRCUITS else TESTNET_CIRCUITS

    /** The packaged circuit of the manifest leaf (key hash) [hash], for [file]. */
    fun packagedCircuitUrl(chain: Long, hash: String): String = "${base(chain)}/by-hash/$hash.json"

    private suspend fun bytes(response: HttpResponse, code: String): ByteArray {
        if (!response.status.isSuccess()) throw Unreachable(code)
        val raw = response.readRawBytes()
        if (raw.size > MAX_DOWNLOAD) throw Unreachable(code)
        // The CDN stores gzip objects and sends them compressed whether or not the client asked for it.
        return if (raw.size > 2 && raw[0] == 0x1f.toByte() && raw[1] == 0x8b.toByte()) {
            try {
                ZkNativeCalls.zlibDecompress(raw, MAX_DOWNLOAD)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                throw Unreachable(code)
            }
        } else raw
    }

    /**
     * The CDN answers with Content-Encoding gzip whatever was asked. Asking for gzip ourselves keeps OkHttp (Android)
     * from decoding it transparently, which breaks the body on these responses; [bytes] inflates it instead.
     */
    private suspend fun fetch(url: String, code: String): ByteArray {
        // One retry: a mobile connection that drops once should not cost a whole check.
        repeat(2) { attempt ->
            try {
                return bytes(http.get(url) { header(HttpHeaders.AcceptEncoding, "gzip") }, code)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (attempt == 1) throw e as? Unreachable ?: Unreachable(code)
            }
        }
        throw Unreachable(code)
    }

    /** A file kept under the cache directory, by its path. */
    private class Cached(val path: String) {
        val isFile: Boolean get() = ZkFiles.isFile(path)

        fun readText(): String = ZkFiles.readText(path)

        fun writeText(text: String) = ZkFiles.writeText(path, text)

        fun delete() = ZkFiles.delete(path)
    }

    private fun cached(name: String): Cached = Cached(ZkFiles.path(cache, name)).also { ZkFiles.mkdirs(cache) }

    /** The manifest of circuit [version], reduced to the version, root and key hash of each circuit. */
    suspend fun manifest(chain: Long, version: String): JsonObject {
        require(Regex("[0-9A-Za-z.+-]{1,32}").matches(version))
        val file = cached("manifest-$chain-$version.json")
        if (file.isFile) runCatching { return Json.parseToJsonElement(file.readText()).jsonObject }
        val full = Json.parseToJsonElement(fetch("${base(chain)}/by-version/$version/manifest.json", "manifest_unavailable").decodeToString()).jsonObject
        val circuits = full["circuits"] as? JsonObject ?: throw Unreachable("manifest_unavailable")
        return buildJsonObject {
            put("version", full["version"] ?: JsonPrimitive(version))
            put("root", full["root"] ?: JsonPrimitive(""))
            putJsonObject("circuits") {
                for ((name, c) in circuits) {
                    val hash = (c as? JsonObject)?.get("hash")?.let { it as? JsonPrimitive }?.contentOrNull ?: continue
                    putJsonObject(name) { put("hash", hash) }
                }
            }
        }
    }

    /** The base64 verification key of the packaged circuit with key hash [hash]. */
    suspend fun vkey(chain: Long, hash: String): String {
        require(Regex("0x[0-9a-fA-F]{1,64}").matches(hash))
        val file = cached("vkey-$chain-${hash.lowercase()}.b64")
        if (file.isFile) return file.readText()
        val packaged = Json.parseToJsonElement(fetch("${base(chain)}/by-hash/$hash.json", "circuit_unavailable").decodeToString()).jsonObject
        return (packaged["vkey"] as? JsonPrimitive)?.contentOrNull ?: throw Unreachable("circuit_unavailable")
    }

    /** Keeps what a verification accepted, so the same version verifies without the CDN later. */
    fun remember(chain: Long, version: String, manifest: JsonObject, vkeys: Map<String, String>, hashes: Map<String, String>) {
        runCatching {
            cached("manifest-$chain-$version.json").writeText(manifest.toString())
            for ((name, vkey) in vkeys) hashes[name]?.let { cached("vkey-$chain-${it.lowercase()}.b64").writeText(vkey) }
        }
    }

    /** Drops cached data for [version] after it failed to hash to the registry. */
    fun forget(chain: Long, version: String) {
        runCatching { cached("manifest-$chain-$version.json").delete() }
    }

    /**
     * The CSCA keys of the certificate package for registry [root], once the native checker hashed the package to
     * that root ([check] returns its summary). Cached by root, so a root seen once needs no download.
     */
    suspend fun certificates(chain: Long, root: String, check: (String) -> String): JsonObject {
        require(Regex("0x[0-9a-f]{64}").matches(root))
        val file = cached("certificates-$chain-$root.json")
        if (file.isFile) runCatching { return Json.parseToJsonElement(file.readText()).jsonObject }
        val base = if (chain == ZkPassport.MAINNET) MAINNET_CERTIFICATES else TESTNET_CERTIFICATES
        val raw = fetch("$base/$root.json", "certificates_unavailable").decodeToString()
        val summary = Json.parseToJsonElement(runCatching { check(raw) }.getOrElse { throw Unreachable("certificates_root") }).jsonObject
        if ((summary["root"] as? JsonPrimitive)?.contentOrNull?.lowercase() != root) throw Unreachable("certificates_root")
        runCatching { file.writeText(summary.toString()) }
        return summary
    }

    /**
     * A registry file by [url], cached by its address: certificate packages are named by root, manifests by version
     * and packaged circuits by key hash, so a copy never goes stale. Only zkPassport's own HTTPS hosts are fetched.
     */
    suspend fun file(url: String, code: String): String {
        val host = runCatching { Url(url) }.getOrNull()?.takeIf { it.protocol.name == "https" && url.startsWith("https://", ignoreCase = true) }?.host.orEmpty()
        if (host != "zkpassport.id" && !host.endsWith(".zkpassport.id")) throw Unreachable(code)
        val file = fileFor(url)
        if (file.isFile) runCatching { return file.readText() }
        val text = fetch(url, code).decodeToString()
        runCatching { file.writeText(text) }
        return text
    }

    private fun fileFor(url: String): Cached = cached("file-" + CryptoChain.digest("SHA-256", url.encodeToByteArray()).toHexString())

    /**
     * A packaged FaceMatch circuit of this project by [name], from the project's release and cached by name. The
     * prover hashes its key against the list built into the native library before the circuit runs, so the file
     * needs no digest of its own.
     */
    suspend fun projectCircuit(name: String): String {
        if (!PROJECT_CIRCUIT.matches(name)) throw Unreachable("circuit_unavailable")
        val file = cached("$name.json")
        if (file.isFile) runCatching { return file.readText() }
        val text = fetch("$PROJECT_CIRCUITS/$name.json.gz", "circuit_unavailable").decodeToString()
        runCatching { file.writeText(text) }
        return text
    }

    /** Drops the cached copy of project circuit [name] after its key failed the check. */
    fun forgetProjectCircuit(name: String) {
        if (PROJECT_CIRCUIT.matches(name)) runCatching { cached("$name.json").delete() }
    }

    /** Drops the cached copy of [url] after its content failed a check. */
    fun forgetFile(url: String) {
        runCatching { fileFor(url).delete() }
    }

    /** A registry answer and, when it came from this device's record because the node could not be reached, its time. */
    data class Answer<T>(val value: T, val asOf: Long? = null)

    /**
     * `latestRoot(registryId)` on the root registry, as 0x and 64 hex digits. Offline, the latest root recorded
     * here, with the time it was read.
     */
    suspend fun latestRoot(chain: Long, rpc: String?, registry: Int): String = latestRootStatus(chain, rpc, registry).value

    suspend fun latestRootStatus(chain: Long, rpc: String?, registry: Int, nowSeconds: Long = now()): Answer<String> {
        val record = cached("latest-$chain-$registry.txt")
        val result = try {
            call(chain, rpc, LATEST_ROOT + word(registry.toString(16)))
        } catch (e: Unreachable) {
            return recorded(record)?.let { (root, at) -> Answer(root, at) } ?: throw e
        }
        val hex = result.removePrefix("0x").lowercase()
        if (hex.length != 64 || hex.any { it !in "0123456789abcdef" } || hex.all { it == '0' }) throw Unreachable("registry_unreachable")
        runCatching { record.writeText("0x$hex $nowSeconds") }
        return Answer("0x$hex")
    }

    /**
     * `latestRoot(registryId)` for a registry that may still be empty: null when its latest root is zero. Offline,
     * the root recorded here, as for [latestRootStatus]; an empty registry is recorded as zero.
     */
    suspend fun latestRootOrNull(chain: Long, rpc: String?, registry: Int, nowSeconds: Long = now()): String? =
        latestRootOrNullStatus(chain, rpc, registry, nowSeconds).value

    suspend fun latestRootOrNullStatus(chain: Long, rpc: String?, registry: Int, nowSeconds: Long = now()): Answer<String?> {
        val record = cached("latest-$chain-$registry.txt")
        val result = try {
            call(chain, rpc, LATEST_ROOT + word(registry.toString(16)))
        } catch (e: Unreachable) {
            val (root, at) = recorded(record) ?: throw e
            return Answer(root.takeIf { r -> r.removePrefix("0x").any { it != '0' } }, at)
        }
        val hex = result.removePrefix("0x").lowercase()
        if (hex.length != 64 || hex.any { it !in "0123456789abcdef" }) throw Unreachable("registry_unreachable")
        runCatching { record.writeText("0x$hex $nowSeconds") }
        return Answer("0x$hex".takeIf { hex.any { it != '0' } })
    }

    /**
     * The version of the circuit registry's latest root (docs/design/zkpassport.md 5.9): its manifest, fetched by
     * root, must hash to that root ([rootOf] is the native hash). Null when the registry or the manifest cannot be
     * read or does not check, so the caller falls back to the version it was built with.
     */
    suspend fun latestCircuitVersion(chain: Long, rpc: String?, rootOf: (String) -> String): String? {
        val root = runCatching { latestRoot(chain, rpc, CIRCUIT_REGISTRY) }.getOrNull() ?: return null
        val url = "${base(chain)}/by-root/$root/manifest.json"
        val text = runCatching { file(url, "manifest_unavailable") }.getOrNull() ?: return null
        if (runCatching { rootOf(text) }.getOrNull()?.lowercase() != root) {
            forgetFile(url)
            return null
        }
        val version = runCatching { (Json.parseToJsonElement(text).jsonObject["version"] as? JsonPrimitive)?.contentOrNull }.getOrNull()
        return version?.takeIf { VERSION.matches(it) }
    }

    private fun unsupportedFile(chain: Long) = cached("unsupported-$chain-${ZkPassport.CIRCUIT_VERSION}.txt")

    /**
     * Circuit versions this build failed to prove where [ZkPassport.CIRCUIT_VERSION] succeeded, so they are not tried
     * again. Kept per build version: an update of the app tries them afresh.
     */
    fun unsupported(chain: Long): Set<String> =
        runCatching { unsupportedFile(chain).takeIf { it.isFile }?.readText()?.lines()?.map { it.trim() }?.filter { VERSION.matches(it) }?.toSet() }
            .getOrNull().orEmpty()

    fun markUnsupported(chain: Long, version: String) {
        if (!VERSION.matches(version) || version in unsupported(chain)) return
        runCatching {
            val file = unsupportedFile(chain)
            file.writeText((if (file.isFile) file.readText() else "") + version + "\n")
        }
    }

    private fun word(hex: String) = hex.removePrefix("0x").lowercase().padStart(64, '0')

    /** `isRootValid(registryId, root, timestamp)` on the root registry. */
    suspend fun rootValid(chain: Long, rpc: String?, registry: Int, root: String, timestamp: Long): Boolean =
        rootStatus(chain, rpc, registry, root, timestamp).value

    /**
     * [rootValid], recording a valid answer. When the node cannot be reached, a root this device found valid before
     * counts as valid as of that check; any other root still fails as unreachable.
     */
    suspend fun rootStatus(chain: Long, rpc: String?, registry: Int, root: String, timestamp: Long, nowSeconds: Long = now()): Answer<Boolean> {
        val name = root.lowercase().removePrefix("0x").takeIf { r -> r.length in 1..64 && r.all { it in "0123456789abcdef" } }
        val record = name?.let { cached("valid-$chain-$registry-$it.txt") }
        val data = IS_ROOT_VALID + word(registry.toString(16)) + word(root) + word(timestamp.toString(16))
        val result = try {
            call(chain, rpc, data)
        } catch (e: Unreachable) {
            val at = record?.takeIf { it.isFile }?.let { runCatching { it.readText().trim().toLong() }.getOrNull() } ?: throw e
            return Answer(true, at)
        }
        val digits = result.removePrefix("0x")
        val valid = digits.isNotEmpty() && digits.all { it.digitToIntOrNull(16) != null } && digits.trimStart('0') == "1"
        if (record != null) runCatching { if (valid) record.writeText(nowSeconds.toString()) else record.delete() }
        return Answer(valid)
    }

    /** The recorded latest root and the time it was read. */
    private fun recorded(file: Cached): Pair<String, Long>? = runCatching {
        if (!file.isFile) return null
        val (root, at) = file.readText().trim().split(' ').takeIf { it.size == 2 } ?: return null
        if (!Regex("0x[0-9a-f]{64}").matches(root)) return null
        root to at.toLong()
    }.getOrNull()

    private fun now() = Clock.System.now().epochSeconds

    /**
     * What this device has recorded for offline use on [chain]: the latest certificate root and its time, whether
     * that root's certificate package is here, the manifest versions kept and the number of packaged circuits.
     */
    fun offlineRecord(chain: Long): OfflineRecord {
        val latest = recorded(cached("latest-$chain-$CERTIFICATE_REGISTRY.txt"))
        val files = ZkFiles.list(cache)
        val names = files.map(ZkFiles::name)
        return OfflineRecord(
            latestRoot = latest?.first,
            latestAt = latest?.second,
            certificates = latest?.first?.let { ZkFiles.isFile(ZkFiles.path(cache, "certificates-$chain-$it.json")) } == true,
            manifests = names.mapNotNull { n -> n.removePrefix("manifest-$chain-").takeIf { it != n }?.removeSuffix(".json") }.sorted(),
            files = names.count { it.startsWith("file-") },
            bytes = files.sumOf { ZkFiles.size(it) },
        )
    }

    data class OfflineRecord(
        val latestRoot: String?,
        val latestAt: Long?,
        val certificates: Boolean,
        val manifests: List<String>,
        /** Registry files kept by address: certificate packages, manifests and packaged circuits. */
        val files: Int,
        val bytes: Long,
    )

    /** Deletes everything kept here, the offline record included. */
    fun clear() {
        ZkFiles.list(cache).forEach { ZkFiles.delete(it) }
    }

    /** An `eth_call` to the root registry; the hex result. */
    private suspend fun call(chain: Long, rpc: String?, data: String): String {
        val body = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", 1)
            put("method", "eth_call")
            put("params", buildJsonArray {
                add(buildJsonObject { put("to", ROOT_REGISTRY); put("data", data) })
                add(JsonPrimitive("latest"))
            })
        }
        val url = rpc?.takeIf { it.isNotBlank() } ?: if (chain == ZkPassport.MAINNET) MAINNET_RPC else SEPOLIA_RPC
        val response = try {
            http.post(url) { contentType(ContentType.Application.Json); setBody(body.toString()) }
        } catch (e: Exception) {
            throw Unreachable("registry_unreachable")
        }
        val o = runCatching { Json.parseToJsonElement(bytes(response, "registry_unreachable").decodeToString()).jsonObject }
            .getOrElse { throw Unreachable("registry_unreachable") }
        return (o["result"] as? JsonPrimitive)?.contentOrNull ?: throw Unreachable("registry_unreachable")
    }

    companion object {
        const val ROOT_REGISTRY = "0x1D0000020038d6E40E1d98e09fA1bb3A7DAA8B70"
        const val IS_ROOT_VALID = "0x2aae4296"
        const val LATEST_ROOT = "0xc3bc16e8"
        const val CERTIFICATE_REGISTRY = 1
        const val CIRCUIT_REGISTRY = 2
        const val ATTESTATION_REVOCATION_REGISTRY = ZkPassport.ATTESTATION_REVOCATION_REGISTRY
        const val MAINNET_RPC = ZkPassport.MAINNET_RPC
        const val SEPOLIA_RPC = ZkPassport.SEPOLIA_RPC
        const val MAINNET_CIRCUITS = "https://circuits2.zkpassport.id/mainnet"
        const val TESTNET_CIRCUITS = "https://circuits2.zkpassport.id/testnet"
        const val VERIFIER_API = "https://verifier.zkpassport.id/verify"
        const val MAINNET_CERTIFICATES = "https://certificates.zkpassport.id/mainnet"
        const val TESTNET_CERTIFICATES = "https://certificates.zkpassport.id/testnet"
        /** The release holding this project's key attestation circuits (native/circuits-zkpassport). */
        const val PROJECT_CIRCUITS = "https://github.com/mctea01/my-Bonds-fork-android/releases/download/zkpassport-facematch-v1"
        private val PROJECT_CIRCUIT = Regex("^diw_facematch_keyattest_[a-z0-9_]{1,160}$")
        private const val MAX_DOWNLOAD = 32 * 1024 * 1024
        private val VERSION = Regex("^[0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4}$")
    }
}
