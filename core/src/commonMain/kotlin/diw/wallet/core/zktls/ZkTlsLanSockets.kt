package diw.wallet.core.zktls

import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.ZkTlsChannel
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.Volatile

/**
 * A TCP connection on the local network over ktor-network, carrying the stream as is, for platforms without
 * java.net (iOS). The native library calls [send] and [receive] from its own thread, so they block. With
 * [firstReplyMs] the first read waits only that long (another device can hold the same private address); later reads
 * wait [READ_TIMEOUT_MS].
 */
@OptIn(ExperimentalAtomicApi::class)
class KtorSocketChannel(private val socket: Socket, private val firstReplyMs: Int? = null) : ZkTlsChannel, EndAware {
    private val closed = AtomicBoolean(false)
    private val received = AtomicBoolean(false)
    private val input = socket.openReadChannel()
    private val output = socket.openWriteChannel(autoFlush = false)

    @Volatile
    override var end: ZkTlsChannelEnd? = null
        private set

    override val answered: Boolean get() = received.load()

    override fun send(data: ByteArray) {
        if (closed.load()) throw ZkException.Internal(ZkTlsChannels.SEND_FAILED)
        try {
            runBlocking {
                output.writeFully(data)
                output.flush()
            }
        } catch (_: Exception) {
            throw ZkException.Internal(ZkTlsChannels.SEND_FAILED)
        }
    }

    override fun receive(): ByteArray {
        val wait = if (received.load()) READ_TIMEOUT_MS else (firstReplyMs ?: READ_TIMEOUT_MS)
        val buffer = ByteArray(ZkTlsChannels.CHUNK)
        val n = try {
            runBlocking { withTimeoutOrNull(wait.toLong()) { input.readAvailable(buffer, 0, buffer.size) } }
        } catch (_: Exception) {
            -1
        }
        if (n == null && !received.load()) end = ZkTlsChannelEnd.NO_REPLY
        if (n == null || n <= 0) throw ZkException.Internal(ZkTlsChannels.ENDED)
        received.store(true)
        return buffer.copyOf(n)
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) runCatching { socket.close() }
    }

    companion object {
        const val READ_TIMEOUT_MS = 300_000
    }
}

/** [ZkTlsLan] over ktor-network sockets (iOS); the system picks the network from the address. */
class KtorZkTlsLan : ZkTlsLan {
    private val selector by lazy { SelectorManager(Dispatchers.IO) }

    override fun connect(host: String, port: Int, connectMs: Int, firstReplyMs: Int): ZkTlsChannel {
        val socket = runBlocking {
            withTimeout(connectMs.toLong()) { aSocket(selector).tcp().connect(host, port) { noDelay = true } }
        }
        return KtorSocketChannel(socket, firstReplyMs)
    }

    override fun listen(address: String): ZkTlsLanListener? = runCatching {
        Listener(runBlocking { aSocket(selector).tcp().bind(InetSocketAddress(address, 0)) { backlogSize = 4 } })
    }.getOrNull()

    private class Listener(private val server: ServerSocket) : ZkTlsLanListener {
        override val port: Int get() = (server.localAddress as InetSocketAddress).port

        override fun next(firstBytesMs: Int, accept: (ByteArray) -> Boolean): ZkTlsChannel? {
            while (true) {
                val socket = try { runBlocking { server.accept() } } catch (_: Exception) { return null }
                val channel = KtorSocketChannel(socket, firstBytesMs)
                val first = runCatching { channel.receive().takeIf(accept) }.getOrNull()
                if (first == null) {
                    channel.close()
                    continue
                }
                return PrimedChannel(first, channel)
            }
        }

        override fun close() {
            runCatching { server.close() }
        }
    }
}
