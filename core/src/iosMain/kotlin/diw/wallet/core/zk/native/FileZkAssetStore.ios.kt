package diw.wallet.core.zk.native

internal actual fun bundledZkManifest(): ByteArray? = ZK_ASSETS_JSON.encodeToByteArray()
