package diw.wallet.core.zk.native

import diw.wallet.core.zk.ZkAsset
import io.ktor.client.HttpClient
import java.io.File

internal actual fun bundledZkManifest(): ByteArray? =
    FileZkAssetStore::class.java.getResourceAsStream("/zk/assets.json")?.use { it.readBytes() }

/** For JVM callers that hold a [File]. */
fun FileZkAssetStore(directory: File, client: HttpClient, assets: List<ZkAsset>): FileZkAssetStore =
    FileZkAssetStore(directory.path, client, assets)

/** For JVM callers that hold a [File]. */
fun FileZkAssetStore.Companion.bundled(directory: File, client: HttpClient): FileZkAssetStore = bundled(directory.path, client)

/** The installed file when its size is right, without hashing it. */
internal fun FileZkAssetStore.installedFile(id: String): File? = installedPath(id)?.let(::File)

/** For JVM callers that hold a [File]. */
fun OpenAcAgeNativeProver(store: FileZkAssetStore, workDirectory: File, cacheDirectory: File): OpenAcAgeNativeProver =
    OpenAcAgeNativeProver(store, workDirectory.path, cacheDirectory.path)

/** For JVM callers that hold a [File]. */
fun OpenAcAgeNativeVerifier(store: FileZkAssetStore, workDirectory: File): OpenAcAgeNativeVerifier =
    OpenAcAgeNativeVerifier(store, workDirectory.path)
