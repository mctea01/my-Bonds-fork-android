package diw.wallet.core.document.c2pa

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.IDN
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.cert.X509Certificate
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** The native library's retrieval where it is loaded and offers it (computers), otherwise [C2paSecureFetch]. */
actual fun secureExternalFetch(): C2paFetch = NativeC2paFetch(fallback = C2paSecureFetch())

/**
 * Retrieval of external data with the countermeasures of C2PA 2.5 14.10.5.3, over its own HTTP/1.1 client so that
 * each one is under its control: https only and no userinfo (14.10.5.3.1); no cookies, Authorization or client
 * certificates (14.10.5.3.2); every resolved address checked against the address policy, the connection made to an
 * address that passed and its peer compared before any request byte (14.10.5.3.3); at most [maxRedirects] redirects,
 * never to http, each target checked like the first (14.10.5.3.4); chunked transfer coding and gzip, deflate and br
 * content codings removed, at most two chained (14.10.5.3.5); encoded and decoded byte limits and one deadline for
 * the whole operation (14.10.5.3.6). No proxy is used, so the hostname goes to the system resolver.
 *
 * [allow] lets the operator permit addresses the policy refuses (an enterprise network); [resolve] and [ssl] are
 * for tests.
 */
class C2paSecureFetch(
    private val allow: (InetAddress) -> Boolean = { false },
    private val ssl: SSLSocketFactory = SSLContext.getDefault().socketFactory,
    private val deadlineMillis: Long = 30_000,
    private val maxRedirects: Int = 5,
    private val resolve: (String) -> List<InetAddress> = { InetAddress.getAllByName(it).toList() },
) : C2paFetch {

    override suspend fun fetch(url: String, maxBytes: Long): C2paFetched = withContext(Dispatchers.IO) {
        val end = System.currentTimeMillis() + deadlineMillis
        var target = checkUri(url)
        repeat(maxRedirects + 1) {
            val r = exchange(target, maxBytes, end)
            if (r.location == null) return@withContext C2paFetched(r.body, r.contentType)
            val next = runCatching { target.resolve(r.location) }.getOrElse { throw C2paFetchException("bad redirect: ${r.location}") }
            if (!next.scheme.equals("https", true)) throw C2paFetchException("redirect to ${next.scheme}")
            target = checkUri(next.toString())
        }
        throw C2paFetchException("more than $maxRedirects redirects")
    }

    private class Response(val body: ByteArray, val contentType: String?, val location: String?)

    private fun checkUri(url: String): URI {
        val u = runCatching { URI(url) }.getOrElse { throw C2paFetchException("not a URI") }
        if (!u.scheme.equals("https", true)) throw C2paFetchException("scheme ${u.scheme ?: "-"} is not https")
        if (u.rawUserInfo != null) throw C2paFetchException("userinfo in URI")
        if (u.host.isNullOrEmpty()) throw C2paFetchException("no host")
        return u
    }

    private fun remaining(end: Long): Int {
        val left = end - System.currentTimeMillis()
        if (left <= 0) throw C2paFetchException("deadline exceeded")
        return left.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    private fun exchange(u: URI, maxBytes: Long, end: Long): Response {
        val literal = u.host.startsWith("[")
        val host = if (literal) u.host.trim('[', ']') else IDN.toASCII(u.host).lowercase().trimEnd('.')
        val port = if (u.port == -1) 443 else u.port
        val candidates = runCatching { if (literal) listOf(InetAddress.getByName(host)) else resolve(host) }
            .getOrElse { throw C2paFetchException("cannot resolve $host") }
        val permitted = candidates.filter { isPublic(it) || allow(it) }
        if (permitted.isEmpty()) throw C2paFetchException("address not allowed: ${candidates.joinToString { it.hostAddress ?: "-" }}")
        var raw: Socket? = null
        var bound: InetAddress? = null
        for (a in permitted) {
            val s = Socket()
            try {
                s.connect(InetSocketAddress(a, port), minOf(remaining(end), 10_000))
                if (s.inetAddress != a) throw C2paFetchException("connected to another address")
                raw = s
                bound = a
                break
            } catch (e: C2paFetchException) {
                s.close()
                throw e
            } catch (e: Exception) {
                s.close()
            }
        }
        if (raw == null || bound == null) throw C2paFetchException("cannot connect to $host")
        raw.use { r ->
            val tls = ssl.createSocket(r, host, port, true) as SSLSocket
            tls.use { t ->
                t.soTimeout = remaining(end)
                val params: SSLParameters = t.getSSLParameters()
                params.setEndpointIdentificationAlgorithm("HTTPS")
                if (!literal) params.setServerNames(listOf(SNIHostName(host)))
                t.setSSLParameters(params)
                t.startHandshake()
                val leaf = t.session.peerCertificates.firstOrNull() as? X509Certificate ?: throw C2paFetchException("no server certificate")
                if (!hostMatches(host, literal, leaf)) throw C2paFetchException("certificate does not name $host")
                val path = (u.rawPath?.ifEmpty { null } ?: "/") + (u.rawQuery?.let { "?$it" } ?: "")
                val authority = (if (literal) "[$host]" else host) + (if (u.port == -1) "" else ":$port")
                val request = "GET $path HTTP/1.1\r\nHost: $authority\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate, br\r\n" +
                    "User-Agent: DIW-Wallet-C2PA\r\nConnection: close\r\n\r\n"
                t.outputStream.write(request.toByteArray(Charsets.US_ASCII))
                t.outputStream.flush()
                return read(t, t.inputStream.buffered(), maxBytes, end)
            }
        }
    }

    private fun read(socket: Socket, input: InputStream, maxBytes: Long, end: Long): Response {
        val encodedLimit = maxBytes + maxBytes / 8 + 65_536
        val status = line(input, end, socket) ?: throw C2paFetchException("no response")
        val code = status.split(' ').getOrNull(1)?.toIntOrNull() ?: throw C2paFetchException("bad status line")
        val headers = LinkedHashMap<String, String>()
        var size = 0
        while (true) {
            val h = line(input, end, socket) ?: throw C2paFetchException("truncated headers")
            if (h.isEmpty()) break
            size += h.length
            if (size > 65_536 || headers.size > 100) throw C2paFetchException("headers too large")
            val name = h.substringBefore(':').trim().lowercase()
            val value = h.substringAfter(':', "").trim()
            headers[name] = headers[name]?.let { "$it, $value" } ?: value
        }
        if (code in setOf(301, 302, 303, 307, 308)) return Response(ByteArray(0), null, headers["location"] ?: throw C2paFetchException("redirect without Location"))
        if (code !in 200..299 || code == 204 || code == 206) throw C2paFetchException("HTTP $code")
        val transfer = headers["transfer-encoding"]?.split(',')?.map { it.trim().lowercase() }?.filter { it.isNotEmpty() && it != "identity" }.orEmpty()
        val body = when {
            transfer == listOf("chunked") -> chunked(input, encodedLimit, maxBytes, end, socket)
            transfer.isNotEmpty() -> throw C2paFetchException("transfer coding ${transfer.joinToString()}")
            headers["content-length"] != null -> {
                val n = headers["content-length"]!!.split(',').map { it.trim() }.distinct().singleOrNull()?.toLongOrNull()
                    ?: throw C2paFetchException("bad Content-Length")
                if (n > encodedLimit) throw C2paFetchException("larger than $maxBytes bytes", tooLarge = true)
                exactly(input, n, end, socket)
            }
            else -> untilClose(input, encodedLimit, maxBytes, end, socket)
        }
        val codings = headers["content-encoding"]?.split(',')?.map { it.trim().lowercase() }?.filter { it.isNotEmpty() && it != "identity" }.orEmpty()
        if (codings.size > 2) throw C2paFetchException("more than two content codings")
        var data = body
        for (c in codings.reversed()) data = decode(c, data, maxBytes)
        if (data.size > maxBytes) throw C2paFetchException("larger than $maxBytes bytes", tooLarge = true)
        return Response(data, headers["content-type"], null)
    }

    private fun line(input: InputStream, end: Long, socket: Socket): String? {
        val b = ByteArrayOutputStream()
        while (true) {
            socket.soTimeout = remaining(end)
            val c = input.read()
            if (c == -1) return if (b.size() == 0) null else b.toString(Charsets.ISO_8859_1.name())
            if (c == '\n'.code) return b.toString(Charsets.ISO_8859_1.name()).trimEnd('\r')
            if (b.size() > 8192) throw C2paFetchException("header line too long")
            b.write(c)
        }
    }

    /** [n] bytes, buffered as they arrive: a declared length alone never reserves memory. */
    private fun exactly(input: InputStream, n: Long, end: Long, socket: Socket): ByteArray {
        val out = ByteArrayOutputStream(minOf(n, 65_536L).toInt())
        val buf = ByteArray(16_384)
        var left = n
        while (left > 0) {
            socket.soTimeout = remaining(end)
            val k = input.read(buf, 0, minOf(left, buf.size.toLong()).toInt())
            if (k < 0) throw C2paFetchException("truncated body")
            out.write(buf, 0, k)
            left -= k
        }
        return out.toByteArray()
    }

    private fun untilClose(input: InputStream, limit: Long, maxBytes: Long, end: Long, socket: Socket): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        while (true) {
            socket.soTimeout = remaining(end)
            val k = input.read(buf)
            if (k < 0) return out.toByteArray()
            out.write(buf, 0, k)
            if (out.size() > limit) throw C2paFetchException("larger than $maxBytes bytes", tooLarge = true)
        }
    }

    private fun chunked(input: InputStream, limit: Long, maxBytes: Long, end: Long, socket: Socket): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val head = line(input, end, socket) ?: throw C2paFetchException("truncated chunk")
            val n = head.substringBefore(';').trim().toLongOrNull(16) ?: throw C2paFetchException("bad chunk size")
            if (n == 0L) {
                while (!line(input, end, socket).isNullOrEmpty()) { /* trailer fields are ignored */ }
                return out.toByteArray()
            }
            if (out.size() + n > limit) throw C2paFetchException("larger than $maxBytes bytes", tooLarge = true)
            out.write(exactly(input, n, end, socket))
            line(input, end, socket)
        }
    }

    /** Removes one content coding, reading at most [maxBytes] + 1 bytes of its output. */
    private fun decode(coding: String, data: ByteArray, maxBytes: Long): ByteArray = when (coding) {
        "gzip", "x-gzip" -> bounded(GZIPInputStream(ByteArrayInputStream(data)), maxBytes)
        "deflate" -> runCatching { bounded(InflaterInputStream(ByteArrayInputStream(data), Inflater()), maxBytes) }.getOrElse { e ->
            if (e is C2paFetchException) throw e
            bounded(InflaterInputStream(ByteArrayInputStream(data), Inflater(true)), maxBytes)
        }
        "br" -> try {
            diw.wallet.core.util.brotli.Brotli.decode(data, minOf(maxBytes, Int.MAX_VALUE - 9L).toInt())
        } catch (e: diw.wallet.core.util.brotli.BrotliTooLargeException) {
            throw C2paFetchException("larger than $maxBytes bytes", tooLarge = true)
        } catch (e: IllegalArgumentException) {
            throw C2paFetchException("invalid Brotli content")
        }
        else -> throw C2paFetchException("content coding $coding")
    }

    private fun bounded(input: InputStream, maxBytes: Long): ByteArray = input.use { s ->
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        var k = s.read(buf)
        while (k >= 0) {
            out.write(buf, 0, k)
            if (out.size() > maxBytes) throw C2paFetchException("larger than $maxBytes bytes", tooLarge = true)
            k = s.read(buf)
        }
        out.toByteArray()
    }

    companion object {
        /**
         * True for an address routable on the public internet: not loopback, link-local, private-use, unique-local,
         * shared (100.64.0.0/10), documentation, benchmarking, multicast or reserved, nor such an IPv4 address inside
         * an IPv4-mapped, NAT64 (64:ff9b::/96) or 6to4 IPv6 address.
         */
        fun isPublic(a: InetAddress): Boolean = when (a) {
            is Inet4Address -> v4Public(a.address)
            is Inet6Address -> v6Public(a.address)
            else -> false
        }

        private fun v4Public(b: ByteArray): Boolean {
            val x = b.map { it.toInt() and 0xFF }
            return when {
                x[0] == 0 || x[0] == 10 || x[0] == 127 || x[0] >= 224 -> false
                x[0] == 100 && x[1] in 64..127 -> false
                x[0] == 169 && x[1] == 254 -> false
                x[0] == 172 && x[1] in 16..31 -> false
                x[0] == 192 && x[1] == 168 -> false
                x[0] == 192 && x[1] == 0 && (x[2] == 0 || x[2] == 2) -> false
                x[0] == 192 && x[1] == 88 && x[2] == 99 -> false
                x[0] == 198 && (x[1] == 18 || x[1] == 19) -> false
                x[0] == 198 && x[1] == 51 && x[2] == 100 -> false
                x[0] == 203 && x[1] == 0 && x[2] == 113 -> false
                else -> true
            }
        }

        private fun v6Public(b: ByteArray): Boolean {
            val x = b.map { it.toInt() and 0xFF }
            fun zero(from: Int, to: Int) = (from until to).all { x[it] == 0 }
            return when {
                zero(0, 10) && x[10] == 0xFF && x[11] == 0xFF -> v4Public(b.copyOfRange(12, 16))
                zero(0, 12) -> false
                x[0] == 0x00 && x[1] == 0x64 && x[2] == 0xFF && x[3] == 0x9B && zero(4, 12) -> v4Public(b.copyOfRange(12, 16))
                x[0] == 0x00 && x[1] == 0x64 && x[2] == 0xFF && x[3] == 0x9B -> false
                x[0] == 0x01 && x[1] == 0x00 && zero(2, 8) -> false
                x[0] == 0x20 && x[1] == 0x01 && x[2] == 0x00 && x[3] < 0x02 -> false
                x[0] == 0x20 && x[1] == 0x01 && x[2] == 0x0D && x[3] == 0xB8 -> false
                x[0] == 0x20 && x[1] == 0x02 -> v4Public(b.copyOfRange(2, 6))
                x[0] == 0x3F && x[1] == 0xFF && x[2] < 0x10 -> false
                x[0] and 0xFE == 0xFC -> false
                x[0] == 0xFE && x[1] and 0xC0 == 0x80 -> false
                x[0] == 0xFE && x[1] and 0xC0 == 0xC0 -> false
                x[0] == 0xFF -> false
                else -> true
            }
        }

        /** RFC 6125: a dNSName (one leading wildcard label at most) or iPAddress of the certificate names [host]. */
        fun hostMatches(host: String, literal: Boolean, cert: X509Certificate): Boolean {
            val sans = cert.subjectAlternativeNames.orEmpty()
            if (literal) {
                val want = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return false
                return sans.any { it[0] == 7 && runCatching { InetAddress.getByName(it[1] as String) }.getOrNull() == want }
            }
            val h = host.lowercase().trimEnd('.')
            return sans.filter { it[0] == 2 }.map { (it[1] as String).lowercase().trimEnd('.') }.any { n ->
                n == h || (n.startsWith("*.") && n.count { it == '.' } >= 2 && h.indexOf('.') > 0 && h.substringAfter('.') == n.substring(2))
            }
        }
    }
}
