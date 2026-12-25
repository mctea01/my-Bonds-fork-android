package diw.wallet.core.zktls

import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.ffi.ZkCancelToken
import diw.wallet.core.zk.ffi.ZkRange
import diw.wallet.core.zk.ffi.ZkTlsChannel
import diw.wallet.core.zk.ffi.ZkTlsReceiptIssuer
import diw.wallet.core.zk.ffi.ZkTlsVerified
import diw.wallet.core.zk.ffi.zktlsVerify
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking

/** A fresh X25519 key pair as (private, public), raw 32 bytes each: Bouncy Castle on the JVM, CryptoKit on iOS. */
internal expect fun zkTlsKeyPair(): Pair<ByteArray, ByteArray>

/** A verifier's X25519 key for one session; the public half goes in the request as `ck`. */
class ZkTlsKey {
    private val pair = zkTlsKeyPair()

    val publicKey: ByteArray = pair.second

    internal val privateKey: ByteArray get() = pair.first.copyOf()
}

/**
 * The verifier's side over a channel a holder already opened, through the common native interface: the app on every
 * platform, the test server and diw-wallet-server (through ZkTlsVerification on the JVM).
 */
object ZkTlsVerifierCore {
    /**
     * Runs TLSNotary as verifier for [jws] on [channel] and returns the transcript with only the revealed bytes. In
     * proxy mode this side connects to the profile's site itself. A holder that asks for a receipt gets what
     * [receipts] signs; a failure there only means no receipt. Throws ZkException on failure.
     */
    suspend fun verify(
        channel: ZkTlsChannel,
        jws: String,
        request: ZkTlsSessionRequest,
        profile: ZkTlsProfile,
        key: ZkTlsKey,
        extraRoots: List<ByteArray>,
        receipts: ZkTlsReceipts? = null,
    ): ZkResult<ZkTlsSeen> {
        // Runs on the native worker thread, which waits for the answer.
        val issuer = object : ZkTlsReceiptIssuer {
            override fun issue(verified: ZkTlsVerified, binding: ByteArray): ByteArray {
                val jwk = WebProofCredentials.bindingJwk(binding) ?: return ByteArray(0)
                val r = receipts ?: return ByteArray(0)
                return runCatching { runBlocking { r.issue(seen(verified), jwk) } }.getOrNull()
                    ?.encodeToByteArray()?.takeIf { it.size <= WebProofCredentials.MAX_RECEIPT } ?: ByteArray(0)
            }
        }
        val v = cancellable(channel) { token ->
            zktlsVerify(
                channel, profile.host, profile.port.toUShort(), profile.limits.maxSent.toUInt(), profile.limits.maxRecv.toUInt(),
                request.mode, token, ZkTlsSessionRequest.hash(jws), key.privateKey, extraRoots, issuer,
            )
        }
        return ZkResult.Ok(seen(v))
    }

    private fun seen(v: ZkTlsVerified): ZkTlsSeen {
        fun ranges(list: List<ZkRange>) = list.map { ZkTlsRange(it.start.toInt(), it.end.toInt()) }
        return ZkTlsSeen(v.serverName, v.certChainDer, v.time.toLong(), v.sent, v.received, ranges(v.sentMask), ranges(v.receivedMask))
    }
}

/**
 * Runs a blocking native call with a cancel token: cancelling the coroutine cancels the token and closes [channel],
 * which unblocks the native threads waiting on it.
 */
internal suspend fun <T> cancellable(channel: ZkTlsChannel, call: (ZkCancelToken) -> T): T = ZkCancelToken().use { token ->
    coroutineScope {
        val watcher = launch {
            try {
                awaitCancellation()
            } finally {
                token.cancel()
                channel.close()
            }
        }
        try {
            call(token)
        } finally {
            watcher.cancel()
        }
    }
}
