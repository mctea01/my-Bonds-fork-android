package diw.wallet.core.document.sign

import io.ktor.http.Url
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import diw.wallet.core.util.ByteSink
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withTimeout

/**
 * A minimal HTTP/1.1 client over a plain TCP socket (ktor-network), for http:// URLs of [SignedDataHttp] only, on
 * platforms whose HTTP stack refuses clear text: iOS App Transport Security blocks http in NSURLSession, while
 * time-stamp authorities, OCSP responders, CRL distribution points and AIA links are published over http and every
 * reply is verified by its signature. One request per connection, no compression, replies up to [maxBytes].
 */
class SocketCleartextHttp(
    private val timeoutMillis: Long = 20_000,
    private val maxBytes: Int = 17 * 1024 * 1024,
) : SignedDataHttp {
    override suspend fun exchange(url: String, body: ByteArray?, contentType: String?, accept: String?): FetchReply = withTimeout(timeoutMillis) {
        val u = Url(url)
        if (u.protocol.name != "http") throw IllegalArgumentException("Only http URLs: $url")
        val host = u.host
        if (host.isEmpty()) throw IllegalArgumentException("No host in $url")
        val port = u.port
        val path = u.encodedPath.ifEmpty { "/" } + (u.encodedQuery.takeIf { it.isNotEmpty() }?.let { "?$it" } ?: "")
        val selector = SelectorManager(Dispatchers.Default)
        try {
            aSocket(selector).tcp().connect(host.removePrefix("[").removeSuffix("]"), port).use { socket ->
                val head = StringBuilder()
                    .append(if (body != null) "POST " else "GET ").append(path).append(" HTTP/1.1\r\n")
                    .append("Host: ").append(if (port == 80) host else "$host:$port").append("\r\n")
                    .append("Accept: ").append(accept ?: "*/*").append("\r\n")
                    .append("Connection: close\r\n")
                if (body != null) {
                    contentType?.let { head.append("Content-Type: ").append(it).append("\r\n") }
                    head.append("Content-Length: ").append(body.size).append("\r\n")
                }
                head.append("\r\n")
                val out = socket.openWriteChannel(autoFlush = false)
                out.writeFully(head.toString().encodeToByteArray())
                body?.let { out.writeFully(it) }
                out.flush()
                read(socket.openReadChannel())
            }
        } finally {
            selector.close()
        }
    }

    private suspend fun read(input: ByteReadChannel): FetchReply {
        while (true) {
            val statusLine = line(input) ?: throw IllegalStateException("Connection closed before a reply")
            val status = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: throw IllegalStateException("Not an HTTP reply: $statusLine")
            val headers = HashMap<String, String>()
            while (true) {
                val h = line(input) ?: throw IllegalStateException("Connection closed in the headers")
                if (h.isEmpty()) break
                val colon = h.indexOf(':')
                if (colon > 0) headers[h.substring(0, colon).trim().lowercase()] = h.substring(colon + 1).trim()
            }
            // An interim 1xx reply is followed by the real one.
            if (status in 100..199) continue
            val payload = when {
                headers["transfer-encoding"]?.lowercase()?.contains("chunked") == true -> chunked(input)
                headers["content-length"] != null -> {
                    val length = headers["content-length"]!!.toLongOrNull() ?: throw IllegalStateException("Bad Content-Length")
                    if (length < 0) throw IllegalStateException("Bad Content-Length")
                    if (length > maxBytes) throw IllegalStateException("Reply larger than $maxBytes bytes")
                    ByteArray(length.toInt()).also { input.readFully(it) }
                }
                else -> untilEnd(input)
            }
            return FetchReply(status, payload, headers["location"])
        }
    }

    private suspend fun chunked(input: ByteReadChannel): ByteArray {
        val out = ByteSink()
        while (true) {
            val sizeLine = line(input) ?: throw IllegalStateException("Connection closed in a chunk")
            // A size as Long and never negative, so a huge or signed chunk cannot pass the limit check by overflowing.
            val size = sizeLine.substringBefore(';').trim().takeIf { it.isNotEmpty() && it.all { c -> c.isDigit() || c.lowercaseChar() in 'a'..'f' } }
                ?.takeIf { it.length <= 15 }?.toLongOrNull(16) ?: throw IllegalStateException("Bad chunk size: $sizeLine")
            if (size == 0L) {
                // Trailers end with an empty line.
                do {
                    val trailer = line(input)
                } while (!trailer.isNullOrEmpty())
                return out.toByteArray()
            }
            if (size > maxBytes.toLong() - out.size()) throw IllegalStateException("Reply larger than $maxBytes bytes")
            out.write(ByteArray(size.toInt()).also { input.readFully(it) })
            line(input)
        }
    }

    private suspend fun untilEnd(input: ByteReadChannel): ByteArray {
        val out = ByteSink()
        val buffer = ByteArray(8192)
        while (true) {
            val n = input.readAvailable(buffer, 0, buffer.size)
            if (n < 0) return out.toByteArray()
            if (n > maxBytes.toLong() - out.size()) throw IllegalStateException("Reply larger than $maxBytes bytes")
            out.write(buffer, 0, n)
        }
    }

    /** One header line without its line ending, or null at the end of the stream. */
    private suspend fun line(input: ByteReadChannel): String? {
        val bytes = ByteSink()
        while (true) {
            if (input.isClosedForRead) return if (bytes.size() == 0) null else bytes.toByteArray().decodeToString()
            val b = try {
                input.readByte()
            } catch (_: Exception) {
                return if (bytes.size() == 0) null else bytes.toByteArray().decodeToString()
            }
            if (b == '\n'.code.toByte()) return bytes.toByteArray().decodeToString().removeSuffix("\r")
            if (bytes.size() >= 16 * 1024) throw IllegalStateException("Header line too long")
            bytes.write(b.toInt() and 0xFF)
        }
    }
}
