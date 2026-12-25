package diw.wallet.core.zk.native

import java.io.File

internal actual fun bundledZkManifest(): ByteArray? =
    FileZkAssetStore::class.java.getResourceAsStream("/zk/assets.json")?.use { it.readBytes() }

/** The installed file when its size is right, without hashing it. */
internal fun FileZkAssetStore.installedFile(id: String): File? = installedPath(id)?.let(::File)
