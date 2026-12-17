package diw.wallet.core.zktls

import diw.wallet.core.ios.iosUnsupported

/** iOS: website proofs need the wallet's TLSNotary library, which is not built for iOS yet. */
actual object ZkTlsDirect {
    actual suspend fun fetch(profile: ZkTlsProfile, request: ByteArray, extraRoots: List<ByteArray>): ZkTlsFetched = iosUnsupported("zkTLS")
}
