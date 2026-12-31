package diw.wallet.core.zktls

import diw.wallet.core.i18n.ct
import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.ZkTlsChannel
import io.ktor.client.plugins.websocket.ClientWebSocketSession
import io.ktor.websocket.DefaultWebSocketSession
import io.ktor.websocket.Frame
import io.ktor.websocket.WebSocketSession
import io.ktor.websocket.close
import io.ktor.websocket.readReason
import kotlinx.coroutines.cancel
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * Byte channels for the native TLSNotary code. The Noise layer frames its own records, so a channel only carries
 * chunks of one byte stream in order; an empty read or a closed connection ends the stream. Every call blocks (the
 * native side calls from its own threads), and [close] unblocks a pending send or receive. Errors carry codes only.
 */
internal object ZkTlsChannels {
    const val CHUNK = 16384
    const val SEND_FAILED = 910u
    const val RECEIVE_FAILED = 911u
    const val ENDED = 912u

    /** The largest WebSocket frame accepted; the engine sends chunks of [CHUNK]. */
    const val MAX_FRAME = 1 shl 20
}

/**
 * How a relay, the peer or a verifier host ended a WebSocket channel, from the close reason (diw-wallet-server Relay
 * and ZkTlsHost).
 */
enum class ZkTlsChannelEnd(val reason: String?, val message: String, val retry: Boolean) {
    PEER_LEFT("Peer left", ct("core_zkc_peer_left"), true),
    LIMIT("Room limit", ct("core_zkc_relay_quota"), false),
    EXPIRED("Room expired", ct("core_zkc_relay_time"), false),
    REFUSED("Room unavailable", ct("core_zkc_relay_full"), false),
    BUSY("Too many connections", ct("core_zkc_relay_busy"), true),
    HOST_UNKNOWN("No such session", ct("core_zkc_host_unknown"), false),
    HOST_BUSY("Busy, try again", ct("core_zkc_host_busy"), true),
    NO_REPLY(null, ct("core_zkc_no_answer"), false),
    ;

    companion object {
        fun of(reason: String?): ZkTlsChannelEnd? = entries.firstOrNull { it.reason != null && it.reason == reason }
    }
}

/** A channel that can tell how it ended, for a clearer message than a bare disconnect. */
interface EndAware {
    val end: ZkTlsChannelEnd?

    /** Whether any bytes came back: a channel that ended unanswered never reached the verifier. */
    val answered: Boolean
}

/**
 * A WebSocket (client or server side): each binary frame is one chunk; text and control frames are ignored. With
 * [firstReplyMs] the first chunk must arrive within that time: a holder alone in a relay room the verifier already
 * left would otherwise wait for the room's lifetime.
 */
@OptIn(ExperimentalAtomicApi::class)
class WebSocketChannel(private val session: WebSocketSession, private val firstReplyMs: Long? = null) : ZkTlsChannel, EndAware {
    private val closed = AtomicBoolean(false)
    private val received = AtomicBoolean(false)

    @Volatile
    override var end: ZkTlsChannelEnd? = null
        private set

    override val answered: Boolean get() = received.load()

    override fun send(data: ByteArray) {
        if (closed.load()) throw ZkException.Internal(ZkTlsChannels.SEND_FAILED)
        try {
            runBlocking { session.send(Frame.Binary(true, data)) }
        } catch (_: Exception) {
            throw ZkException.Internal(ZkTlsChannels.SEND_FAILED)
        }
    }

    override fun receive(): ByteArray = runBlocking { next() }

    private suspend fun next(): ByteArray {
        while (true) {
            val wait = firstReplyMs?.takeIf { !received.load() }
            val frame = try {
                if (wait == null) session.incoming.receive()
                else withTimeoutOrNull(wait) { session.incoming.receive() } ?: run {
                    end = ZkTlsChannelEnd.NO_REPLY
                    throw ZkException.Internal(ZkTlsChannels.ENDED)
                }
            } catch (e: ZkException) {
                throw e
            } catch (_: Exception) {
                ended(null)
            }
            if (frame is Frame.Binary && frame.data.size > ZkTlsChannels.MAX_FRAME) {
                close()
                throw ZkException.Internal(ZkTlsChannels.ENDED)
            }
            if (frame is Frame.Binary && frame.data.isNotEmpty()) {
                received.store(true)
                return frame.data
            }
            if (frame is Frame.Close) ended(frame.readReason()?.message)
        }
    }

    /** Notes the relay's close reason (a default session takes the Close frame itself) and ends the stream. */
    private suspend fun ended(reason: String?): Nothing {
        val text = reason ?: (session as? DefaultWebSocketSession)?.closeReason?.let { withTimeoutOrNull(1_000) { it.await() } }?.message
        if (end == null) end = ZkTlsChannelEnd.of(text)
        throw ZkException.Internal(ZkTlsChannels.ENDED)
    }

    /**
     * A Ktor client session drops the frames it has not written yet as soon as it is closed, among them the end of
     * stream its peer needs to accept a finished proof. So a client first gives the peer [LINGER_MS] to close.
     */
    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        if (session is ClientWebSocketSession) {
            runCatching { runBlocking { withTimeoutOrNull(LINGER_MS) { session.coroutineContext.job.join() } } }
        }
        runCatching { runBlocking { withTimeoutOrNull(2_000) { session.close() } } }
        runCatching { session.cancel() }
    }

    companion object {
        private const val LINGER_MS = 500L
    }
}

/** [inner] with [first] (a chunk already read to see that a holder arrived) put back in front of the stream. */
@OptIn(ExperimentalAtomicApi::class)
class PrimedChannel(first: ByteArray?, private val inner: ZkTlsChannel) : ZkTlsChannel, EndAware {
    private val first = AtomicReference(first)

    override val end: ZkTlsChannelEnd? get() = (inner as? EndAware)?.end

    // The first chunk was the holder's, so this side has heard from its peer.
    override val answered: Boolean get() = true

    override fun send(data: ByteArray) = inner.send(data)

    override fun receive(): ByteArray = first.exchange(null) ?: inner.receive()

    override fun close() = inner.close()
}

/**
 * Local network connections for zkTLS: TCP straight between the two devices. Android picks each address's network
 * (see SocketBondsLanLink); a platform without one leaves local addresses out and uses the relay or a verifier host.
 */
interface ZkTlsLan {
    /** A channel to a verifier listening at [host]:[port]; throws when it cannot connect within [connectMs]. */
    fun connect(host: String, port: Int, connectMs: Int, firstReplyMs: Int): ZkTlsChannel

    /** Listens on [address] at a free port; null when it cannot. */
    fun listen(address: String): ZkTlsLanListener?
}

/** A verifier's listening socket on one local address. */
interface ZkTlsLanListener {
    val port: Int

    /**
     * Blocks until a holder connects whose first bytes, read within [firstBytesMs], pass [accept], and returns its
     * channel with those bytes put back; connections that fail are closed. Null once [close] was called.
     */
    fun next(firstBytesMs: Int, accept: (ByteArray) -> Boolean): ZkTlsChannel?

    fun close()
}
