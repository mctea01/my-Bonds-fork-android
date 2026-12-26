package diw.wallet.core.profile.bonds

import diw.wallet.core.document.sign.FetchReply
import diw.wallet.core.document.sign.SocketCleartextHttp
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.time.Duration

/**
 * [BondsLanLink] over ktor-network sockets, for platforms without java.net (iOS): the same one-request-per-connection
 * HTTP server as the JVM's SocketBondsLanLink, with a bounded body, on every address it was given until one exchange
 * ends, and the clear-text client of [SocketCleartextHttp] (App Transport Security refuses http in NSURLSession).
 * [nics] lists the device's network cards.
 */
class PortableBondsLanLink(private val nics: () -> List<LanNic>) : BondsLanLink {
    override fun localInterfaces(): List<LanInterface> = LanNics.interfaces(nics())

    override fun preferred(urls: List<String>): List<String> = LanNics.preferred(nics(), urls)

    override suspend fun serve(
        addresses: List<String>,
        path: String,
        maxPayload: Int,
        onListening: (urls: List<String>) -> Unit,
        get: (suspend (target: String) -> Pair<String, ByteArray>?)?,
        answer: suspend (body: ByteArray) -> Pair<ByteArray, Boolean>,
    ): ByteArray {
        val selector = SelectorManager(Dispatchers.IO)
        val servers = addresses.distinct().mapNotNull { a ->
            runCatching { a to aSocket(selector).tcp().bind(InetSocketAddress(a, 0)) { backlogSize = 8 } }.getOrNull()
        }
        if (servers.isEmpty()) {
            selector.close()
            throw IOException("Cannot listen on ${addresses.joinToString()}")
        }
        return try {
            coroutineScope {
                onListening(servers.map { (a, s) -> "http://$a:${(s.localAddress as InetSocketAddress).port}$path" })
                val done = CompletableDeferred<ByteArray>()
                // One answer at a time, as with a single socket; a body arriving after the end is refused.
                val turn = Mutex()
                val ended: suspend (ByteArray) -> Pair<ByteArray, Boolean> = { body ->
                    turn.withLock { if (done.isCompleted) ERROR to false else answer(body) }
                }
                val loops = servers.map { (_, server) ->
                    launch {
                        while (!done.isCompleted) {
                            val socket = try { server.accept() } catch (e: Exception) { if (e is kotlinx.coroutines.CancellationException) throw e else break }
                            try {
                                handle(socket, path, maxPayload, ended, get)?.let { done.complete(it) }
                            } finally {
                                runCatching { socket.close() }
                            }
                        }
                    }
                }
                launch {
                    loops.joinAll()
                    done.completeExceptionally(IOException("Stopped listening"))
                }
                val body = done.await()
                coroutineContext.cancelChildren()
                body
            }
        } finally {
            servers.forEach { runCatching { it.second.close() } }
            selector.close()
        }
    }

    /** Answers one connection; returns the body when it ended the exchange. */
    private suspend fun handle(
        socket: Socket,
        path: String,
        maxPayload: Int,
        answer: suspend (ByteArray) -> Pair<ByteArray, Boolean>,
        get: (suspend (String) -> Pair<String, ByteArray>?)?,
    ): ByteArray? {
        val (method, target, body) = try {
            withTimeout(READ_TIMEOUT_MS) { read(socket.openReadChannel(), maxPayload) }
        } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
            respond(socket, 400, ERROR)
            return null
        } catch (e: IOException) {
            respond(socket, if (e is TooLarge) 413 else 400, ERROR)
            return null
        }
        if (method == "GET" && get != null) {
            val content = get(target)
            if (content == null) respond(socket, 404, ERROR) else respond(socket, 200, content.second, content.first)
            return null
        }
        if (method != "POST" || target != path) {
            respond(socket, 404, ERROR)
            return null
        }
        val (reply, done) = answer(body)
        respond(socket, 200, reply)
        return body.takeIf { done }
    }

    private class TooLarge : IOException("Body too large")

    private suspend fun read(input: ByteReadChannel, maxPayload: Int): Triple<String, String, ByteArray> {
        val request = line(input) ?: throw IOException("No request")
        val parts = request.split(' ')
        if (parts.size < 3) throw IOException("Malformed request line")
        var length = -1
        var headers = 0
        while (true) {
            val h = line(input) ?: throw IOException("Connection closed in the headers")
            if (h.isEmpty()) break
            if (++headers > MAX_HEADERS) throw IOException("Too many headers")
            val colon = h.indexOf(':')
            if (colon > 0 && h.substring(0, colon).trim().equals("content-length", ignoreCase = true)) {
                length = h.substring(colon + 1).trim().toIntOrNull()?.takeIf { it >= 0 } ?: throw IOException("Bad length")
            }
        }
        if (length < 0) return Triple(parts[0], parts[1], ByteArray(0))
        if (length > maxPayload) throw TooLarge()
        val body = ByteArray(length)
        try {
            input.readFully(body)
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            throw IOException("Connection closed in the body")
        }
        return Triple(parts[0], parts[1], body)
    }

    private suspend fun line(input: ByteReadChannel): String? {
        val out = StringBuilder()
        while (true) {
            if (input.isClosedForRead) return if (out.isEmpty()) null else out.toString()
            val c = try { input.readByte().toInt() and 0xff } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                return if (out.isEmpty()) null else out.toString()
            }
            if (c == '\n'.code) return out.toString().trimEnd('\r')
            if (out.length > MAX_LINE) throw IOException("Header line too long")
            out.append(c.toChar())
        }
    }

    private suspend fun respond(socket: Socket, status: Int, body: ByteArray, type: String = "application/json") {
        runCatching {
            val reason = when (status) { 200 -> "OK"; 404 -> "Not Found"; 413 -> "Payload Too Large"; else -> "Bad Request" }
            val out = socket.openWriteChannel(autoFlush = false)
            out.writeFully("HTTP/1.1 $status $reason\r\nContent-Type: $type\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n".encodeToByteArray())
            out.writeFully(body)
            out.flush()
            out.flushAndClose()
        }
    }

    override suspend fun post(url: String, body: ByteArray, timeout: Duration): Pair<Int, String> {
        val reply = SocketCleartextHttp(timeout.inWholeMilliseconds, REPLY_MAX).exchange(url, body, "application/json", "application/json")
        return reply.status to reply.body.decodeToString()
    }

    override suspend fun exchange(url: String, body: ByteArray?, contentType: String?, accept: String?, timeout: Duration): FetchReply =
        SocketCleartextHttp(timeout.inWholeMilliseconds, EXCHANGE_MAX).exchange(url, body, contentType, accept)

    private companion object {
        const val READ_TIMEOUT_MS = 30_000L
        const val MAX_LINE = 8192
        const val MAX_HEADERS = 100
        const val REPLY_MAX = 64 * 1024
        const val EXCHANGE_MAX = 1024 * 1024
        val ERROR = """{"status":"failed","accepted":false,"reason":"查驗請求不存在或格式不符"}""".encodeToByteArray()
    }
}
