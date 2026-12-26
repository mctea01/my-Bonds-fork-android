package diw.wallet.core.zk.native

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.i18n.ct
import diw.wallet.core.zk.ZkAsset
import diw.wallet.core.zk.ZkAssetManifest
import diw.wallet.core.zk.ZkAssetStatus
import diw.wallet.core.zk.ZkAssetStore
import diw.wallet.core.zk.ZkResult
import io.ktor.client.HttpClient
import io.ktor.client.request.header
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLBuilder
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.http.takeFrom
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.IOException
import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.serialization.json.Json

/** The pinned asset list bundled with the app (a resource on the JVM, a generated constant on iOS); null when absent. */
internal expect fun bundledZkManifest(): ByteArray?

/**
 * The hash-pinned zero-knowledge assets in [directory]: resumable downloads, gzip installation checked against both
 * pins, and atomic replacement. The caller owns the HTTP client; this store owns only its redirect-disabled child.
 */
class FileZkAssetStore(
    root: ZkDir,
    client: HttpClient,
    val assets: List<ZkAsset>,
) : ZkAssetStore, AutoCloseable {
    private val directory = zkDirPath(root)
    private val http = client.config { followRedirects = false; expectSuccess = false }
    private val catalog = assets.associateBy { it.id }
    private val locks = catalog.keys.associateWith { Mutex() }

    init {
        require(catalog.size == assets.size) { "Duplicate asset identifier" }
        assets.forEach { asset ->
            require(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,95}").matches(asset.id)) { "Invalid asset identifier" }
            require(listOf(".gz.part", ".installing", ".sha256").none { asset.id.endsWith(it) }) { "Reserved asset identifier" }
            require(asset.gzipBytes > 0 && asset.installedBytes > 0) { "Invalid asset size" }
            require(listOf(asset.gzipSha256, asset.installedSha256).all { Regex("[a-f0-9]{64}").matches(it) }) {
                "Invalid asset hash"
            }
            require(asset.role.isNotEmpty() && asset.role.all { it in setOf("prover", "verifier") }) { "Invalid asset role" }
            require(asset.urls.isNotEmpty() && asset.urls.all(::httpsUrl)) { "Invalid asset URL" }
        }
        require(ZkFiles.isDirectory(directory) || ZkFiles.mkdirs(directory)) { "Asset directory unavailable" }
    }

    companion object {
        /** Production uses only the hash-pinned list; the constructor also supports synthetic test catalogs. */
        fun bundled(directory: ZkDir, client: HttpClient): FileZkAssetStore {
            val bytes = bundledZkManifest() ?: error("Asset manifest unavailable")
            require(DocCryptoUtil.hex(CryptoChain.digest("SHA-256", bytes)) == ZkAssetManifest.SHA256) {
                "Asset manifest integrity check failed"
            }
            return FileZkAssetStore(directory, client, Json.decodeFromString<List<ZkAsset>>(bytes.decodeToString()))
        }

        private fun httpsUrl(value: String): Boolean = runCatching {
            val url = Url(value)
            url.protocol == URLProtocol.HTTPS && url.host.isNotBlank() && url.user == null &&
                url.password == null && url.fragment.isEmpty()
        }.getOrDefault(false)
    }

    private fun asset(id: String) = catalog[id] ?: throw IllegalArgumentException("Unknown asset identifier")
    private fun installed(asset: ZkAsset) = ZkFiles.path(directory, asset.id)
    private fun partial(asset: ZkAsset) = ZkFiles.path(directory, asset.id + ".gz.part")
    private fun staging(asset: ZkAsset) = ZkFiles.path(directory, asset.id + ".installing")
    /** The installed pin, written after each install, so a file from an earlier pin reads as OUTDATED, not CORRUPT. */
    private fun pin(asset: ZkAsset) = ZkFiles.path(directory, asset.id + ".sha256")

    private fun matches(file: String, size: Long, hash: String): Boolean =
        ZkFiles.isFile(file) && ZkFiles.size(file) == size && ZkNativeCalls.sha256(file) == hash

    override suspend fun status(id: String): ZkAssetStatus = withContext(Dispatchers.IO) {
        val asset = asset(id)
        locks.getValue(id).withLock { state(asset) }
    }

    private fun state(asset: ZkAsset): ZkAssetStatus = when {
        ZkFiles.exists(installed(asset)) -> when {
            matches(installed(asset), asset.installedBytes, asset.installedSha256) -> ZkAssetStatus.READY
            stale(asset) -> ZkAssetStatus.OUTDATED
            else -> ZkAssetStatus.CORRUPT
        }
        ZkFiles.exists(partial(asset)) -> if (ZkFiles.size(partial(asset)) in 1..asset.gzipBytes)
            ZkAssetStatus.PARTIAL else ZkAssetStatus.CORRUPT
        else -> ZkAssetStatus.MISSING
    }

    /**
     * Installed under another pin: the recorded pin differs, or (installed before pins were recorded) the length is not
     * this pin's, as when the app moved to a new circuit release under the same name.
     */
    private fun stale(asset: ZkAsset): Boolean {
        val recorded = runCatching { ZkFiles.readText(pin(asset)).trim() }.getOrNull()
        return if (recorded != null) recorded != asset.installedSha256 else ZkFiles.size(installed(asset)) != asset.installedBytes
    }

    override fun path(id: String): String? {
        val asset = asset(id)
        return installed(asset).takeIf { matches(it, asset.installedBytes, asset.installedSha256) }?.let(ZkFiles::absolute)
    }

    /**
     * The absolute path of the installed file when its size is right, without hashing it: for callers whose native code
     * pins the hash itself.
     */
    fun installedPath(id: String): String? = catalog[id]
        ?.let { a -> installed(a).takeIf { ZkFiles.isFile(it) && ZkFiles.size(it) == a.installedBytes } }
        ?.let(ZkFiles::absolute)

    override suspend fun delete(id: String) = withContext(Dispatchers.IO) {
        val asset = asset(id)
        locks.getValue(id).withLock { erase(asset) }
    }

    private fun erase(asset: ZkAsset) {
        listOf(installed(asset), partial(asset), staging(asset), pin(asset)).forEach(ZkFiles::delete)
    }

    override suspend fun download(id: String, onProgress: (Long, Long) -> Unit): ZkResult<Unit> =
        withContext(Dispatchers.IO) {
            val asset = asset(id)
            locks.getValue(id).withLock {
                try {
                    if (state(asset) == ZkAssetStatus.READY) return@withLock ZkResult.Ok(Unit)
                    ZkFiles.delete(installed(asset))
                    ZkFiles.delete(pin(asset))
                    ZkFiles.delete(staging(asset))
                    if (ZkFiles.size(partial(asset)) > asset.gzipBytes) ZkFiles.delete(partial(asset))
                    var downloaded = ZkFiles.size(partial(asset)) == asset.gzipBytes
                    for (url in asset.urls) {
                        if (downloaded) break
                        try {
                            fetch(asset, url, onProgress)
                            downloaded = true
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: IOException) {
                            // A transport interruption retains a prefix for a later Range request.
                        }
                    }
                    if (!downloaded) return@withLock ZkResult.Failed(ct("core_asset_interrupted"), true)
                    if (!matches(partial(asset), asset.gzipBytes, asset.gzipSha256)) throw IntegrityFailure()
                    val (written, hash) = try {
                        ZkNativeCalls.gunzip(partial(asset), staging(asset), asset.installedBytes)
                    } catch (_: ZkFsTooLarge) {
                        throw IntegrityFailure()
                    }
                    if (written != asset.installedBytes || hash != asset.installedSha256) throw IntegrityFailure()
                    currentCoroutineContext().ensureActive()
                    // Same-filesystem atomic replacement prevents partially installed keys from being used.
                    if (!ZkFs.replace(staging(asset), installed(asset))) throw IntegrityFailure()
                    ZkFiles.writeText(pin(asset), asset.installedSha256)
                    ZkFiles.delete(partial(asset))
                    ZkResult.Ok(Unit)
                } catch (e: CancellationException) {
                    erase(asset)
                    throw e
                } catch (_: IntegrityFailure) {
                    erase(asset)
                    ZkResult.Failed(ct("core_asset_integrity"), true)
                } catch (_: Exception) {
                    erase(asset)
                    ZkResult.Failed(ct("core_asset_install_failed"), true)
                }
            }
        }

    private suspend fun fetch(asset: ZkAsset, initialUrl: String, progress: (Long, Long) -> Unit) {
        val part = partial(asset)
        var url = initialUrl
        repeat(6) { redirect ->
            var next: String? = null
            http.prepareGet(url) {
                header(HttpHeaders.AcceptEncoding, "identity")
                val have = ZkFiles.size(part)
                if (have > 0) header(HttpHeaders.Range, "bytes=$have-")
            }.execute { response ->
                if (response.status.value in setOf(301, 302, 303, 307, 308)) {
                    val location = response.headers[HttpHeaders.Location] ?: throw IntegrityFailure()
                    val resolved = runCatching { URLBuilder(url).takeFrom(location).buildString() }.getOrNull()
                    if (resolved == null || !httpsUrl(resolved) || redirect == 5) throw IntegrityFailure()
                    next = resolved
                    return@execute
                }
                if (response.headers[HttpHeaders.ContentEncoding]?.let { it != "identity" } == true) throw IntegrityFailure()
                var offset = ZkFiles.size(part)
                when (response.status) {
                    HttpStatusCode.OK -> offset = 0L
                    HttpStatusCode.PartialContent -> {
                        val range = response.headers[HttpHeaders.ContentRange]
                        if (range != "bytes $offset-${asset.gzipBytes - 1}/${asset.gzipBytes}") throw IntegrityFailure()
                    }
                    else -> throw IOException("Asset transport failure")
                }
                val length = response.headers[HttpHeaders.ContentLength]?.toLongOrNull()
                if (length != null && length != asset.gzipBytes - offset) throw IntegrityFailure()
                SystemFileSystem.sink(Path(part), append = offset > 0).buffered().use { output ->
                    progress(offset, asset.gzipBytes)
                    val channel = response.bodyAsChannel()
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val count = channel.readAvailable(buffer, 0, buffer.size)
                        if (count < 0) break
                        if (count.toLong() > asset.gzipBytes - offset) throw IntegrityFailure()
                        output.write(buffer, 0, count)
                        offset += count
                        progress(offset, asset.gzipBytes)
                    }
                }
                if (offset != asset.gzipBytes) throw IOException("Incomplete asset transfer")
            }
            val target = next ?: return
            url = target
        }
        throw IntegrityFailure()
    }

    override fun close() = http.close()
    private class IntegrityFailure : Exception()
}
