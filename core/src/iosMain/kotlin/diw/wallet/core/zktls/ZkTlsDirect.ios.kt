package diw.wallet.core.zktls

import diw.wallet.core.ios.iosUnsupported

/** iOS: the Rust library's TLS client serves ZkTlsDirect; there is no second client to fall back to. */
actual object ZkTlsPlatformFetch {
    actual suspend fun fetch(profile: ZkTlsProfile, request: ByteArray, extraRoots: List<ByteArray>): ZkTlsFetched = iosUnsupported("zkTLS")
}
