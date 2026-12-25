package diw.wallet.core.zktls

import kotlinx.coroutines.runBlocking
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKeyOkp

/** CryptoKit through Multipaz; the call does not suspend on iOS, so blocking here costs nothing. */
internal actual fun zkTlsKeyPair(): Pair<ByteArray, ByteArray> {
    val key = runBlocking { Crypto.createEcPrivateKey(EcCurve.X25519) } as EcPrivateKeyOkp
    return key.d to key.x
}

internal actual fun platformZkException(e: Throwable): diw.wallet.core.zk.ffi.ZkException? = e as? diw.wallet.core.zk.ffi.ZkException
