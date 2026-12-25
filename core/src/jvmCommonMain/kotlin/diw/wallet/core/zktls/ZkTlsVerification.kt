package diw.wallet.core.zktls

import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.ffi.ZkFfi
import diw.wallet.core.zk.ffi.ZkTlsChannel
import diw.wallet.core.zk.native.JvmZkFfi
import diw.wallet.core.zk.native.toB
import diw.wallet.core.zk.native.toM
import diw.wallet.core.zk.native.bindings.ZkException
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import java.security.SecureRandom

internal actual fun zkTlsKeyPair(): Pair<ByteArray, ByteArray> {
    val key = X25519PrivateKeyParameters(SecureRandom())
    return key.encoded to key.generatePublicKey().encoded
}

/** The JVM bindings, unless a test or the app installed others; the library loads on the first call as before. */
internal fun ensureJvmZkFfi() {
    if (!ZkFfi.installed) JvmZkFfi.install()
}

/**
 * [ZkTlsVerifierCore] for JVM callers (diw-wallet-server, the test server) that catch the UniFFI bindings'
 * ZkException. Throws that ZkException on failure.
 */
object ZkTlsVerification {
    suspend fun verify(
        channel: ZkTlsChannel,
        jws: String,
        request: ZkTlsSessionRequest,
        profile: ZkTlsProfile,
        key: ZkTlsKey,
        extraRoots: List<ByteArray>,
        receipts: ZkTlsReceipts? = null,
    ): ZkResult<ZkTlsSeen> {
        ensureJvmZkFfi()
        return try {
            ZkTlsVerifierCore.verify(channel, jws, request, profile, key, extraRoots, receipts)
        } catch (e: diw.wallet.core.zk.ffi.ZkException) {
            throw e.toB()
        }
    }
}

/** A JVM caller's view of [NativeZkTlsEngine]: java.net sockets on the local network, Android's per-network sockets. */
fun NativeZkTlsEngine(
    http: io.ktor.client.HttpClient,
    addresses: () -> List<String>,
    preferred: (List<String>) -> List<String> = { it },
    socketFactoryFor: (String) -> javax.net.SocketFactory? = { null },
    ready: suspend () -> Boolean = { true },
): NativeZkTlsEngine {
    ensureJvmZkFfi()
    return NativeZkTlsEngine(http, addresses, preferred, SocketZkTlsLan(socketFactoryFor), ready)
}

internal actual fun platformZkException(e: Throwable): diw.wallet.core.zk.ffi.ZkException? = when (e) {
    is diw.wallet.core.zk.ffi.ZkException -> e
    is ZkException -> e.toM()
    else -> null
}
