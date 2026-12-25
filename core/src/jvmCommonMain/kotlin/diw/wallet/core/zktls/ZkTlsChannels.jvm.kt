package diw.wallet.core.zktls

import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.ZkTlsChannel
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.SocketFactory

/**
 * A TCP connection on the local network, carrying the stream as is. With [firstReplyMs] the first read waits only
 * that long (another device can hold the same private address); later reads wait [READ_TIMEOUT_MS].
 */
class SocketChannel(private val socket: Socket, private val firstReplyMs: Int? = null) : ZkTlsChannel, EndAware {
    private val closed = AtomicBoolean(false)
    private val received = AtomicBoolean(false)

    @Volatile
    override var end: ZkTlsChannelEnd? = null
        private set

    override val answered: Boolean get() = received.get()

    init {
        socket.soTimeout = firstReplyMs ?: READ_TIMEOUT_MS
    }

    override fun send(data: ByteArray) {
        try {
            socket.getOutputStream().apply { write(data); flush() }
        } catch (_: IOException) {
            throw ZkException.Internal(ZkTlsChannels.SEND_FAILED)
        }
    }

    override fun receive(): ByteArray {
        val buffer = ByteArray(ZkTlsChannels.CHUNK)
        val n = try {
            socket.getInputStream().read(buffer)
        } catch (_: java.net.SocketTimeoutException) {
            if (!received.get()) end = ZkTlsChannelEnd.NO_REPLY
            -1
        } catch (_: IOException) {
            -1
        }
        if (n <= 0) throw ZkException.Internal(ZkTlsChannels.ENDED)
        if (received.compareAndSet(false, true) && firstReplyMs != null) socket.soTimeout = READ_TIMEOUT_MS
        return buffer.copyOf(n)
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) runCatching { socket.close() }
    }

    companion object {
        const val READ_TIMEOUT_MS = 300_000
    }
}

/** [ZkTlsLan] over java.net sockets; [socketFactoryFor] gives a local address its network (Android). */
class SocketZkTlsLan(private val socketFactoryFor: (String) -> SocketFactory? = { null }) : ZkTlsLan {
    override fun connect(host: String, port: Int, connectMs: Int, firstReplyMs: Int): ZkTlsChannel {
        val socket = (socketFactoryFor(host) ?: SocketFactory.getDefault()).createSocket()
        try {
            socket.connect(InetSocketAddress(host, port), connectMs)
            socket.tcpNoDelay = true
        } catch (e: IOException) {
            socket.close()
            throw e
        }
        return SocketChannel(socket, firstReplyMs)
    }

    override fun listen(address: String): ZkTlsLanListener? = runCatching {
        Listener(ServerSocket(0, 4, InetAddress.getByName(address)))
    }.getOrNull()

    private class Listener(private val server: ServerSocket) : ZkTlsLanListener {
        override val port: Int get() = server.localPort

        override fun next(firstBytesMs: Int, accept: (ByteArray) -> Boolean): ZkTlsChannel? {
            while (true) {
                val socket = try { server.accept() } catch (_: IOException) { return null }
                val first = runCatching {
                    socket.soTimeout = firstBytesMs
                    val buffer = ByteArray(ZkTlsChannels.CHUNK)
                    val n = socket.getInputStream().read(buffer)
                    buffer.copyOf(maxOf(n, 0)).takeIf(accept)
                }.getOrNull()
                if (first == null) {
                    runCatching { socket.close() }
                    continue
                }
                socket.tcpNoDelay = true
                return PrimedChannel(first, SocketChannel(socket))
            }
        }

        override fun close() {
            runCatching { server.close() }
        }
    }
}
