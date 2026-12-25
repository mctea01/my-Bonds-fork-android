package diw.testservers

import com.sun.net.httpserver.HttpServer
import diw.wallet.core.document.sign.SignedDataRoutes
import diw.wallet.core.document.sign.SocketCleartextHttp
import kotlinx.coroutines.runBlocking
import java.net.InetSocketAddress
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails

/** The socket client iOS uses for http time stamps, OCSP, CRLs and AIA certificates (ATS refuses them in NSURLSession). */
class SocketCleartextHttpTest {
    @Test
    fun getPostChunkedAndRedirect() = runBlocking {
        val big = Random(7).nextBytes(300_000)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/fixed") { ex ->
            ex.sendResponseHeaders(200, big.size.toLong()); ex.responseBody.use { it.write(big) }
        }
        server.createContext("/chunked") { ex ->
            ex.sendResponseHeaders(200, 0); ex.responseBody.use { it.write(big) }
        }
        server.createContext("/echo") { ex ->
            val body = ex.requestBody.readBytes()
            val type = ex.requestHeaders.getFirst("Content-Type").toByteArray()
            ex.sendResponseHeaders(201, (type.size + body.size).toLong()); ex.responseBody.use { it.write(type + body) }
        }
        server.createContext("/moved") { ex ->
            ex.responseHeaders.add("Location", "/fixed"); ex.sendResponseHeaders(302, -1); ex.close()
        }
        server.start()
        try {
            val base = "http://127.0.0.1:${server.address.port}"
            val http = SocketCleartextHttp()
            val fixed = http.exchange("$base/fixed", null, null, null)
            assertEquals(200, fixed.status)
            assertContentEquals(big, fixed.body)
            assertContentEquals(big, http.exchange("$base/chunked", null, null, null).body)
            val echo = http.exchange("$base/echo?a=1", byteArrayOf(1, 2, 3), "application/timestamp-query", "application/timestamp-reply")
            assertEquals(201, echo.status)
            assertContentEquals("application/timestamp-query".toByteArray() + byteArrayOf(1, 2, 3), echo.body)
            val routed = SignedDataRoutes(http, http).exchange("$base/moved", null, null, null)
            assertContentEquals(big, routed.body)
        } finally {
            server.stop(0)
        }
    }

    /** A chunk size that would overflow the running total, a negative one and an oversized one fail before any allocation. */
    @Test
    fun refusesOversizedAndSignedChunks() = runBlocking {
        for (sizes in listOf(listOf("1", "7fffffff"), listOf("-1"), listOf("ffffffffffffffff"), listOf("2000000"))) {
            java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { socket ->
                val server = Thread {
                    runCatching {
                        socket.accept().use { client ->
                            val input = client.getInputStream().bufferedReader()
                            while (input.readLine()?.isNotEmpty() == true) Unit
                            val body = sizes.joinToString("") { size -> "$size\r\n" + (if (size == "1") "x\r\n" else "") }
                            client.getOutputStream().apply {
                                write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n$body".toByteArray())
                                flush()
                            }
                            Thread.sleep(500)
                        }
                    }
                }.apply { start() }
                assertFails { SocketCleartextHttp(maxBytes = 1024 * 1024).exchange("http://127.0.0.1:${socket.localPort}/c", null, null, null) }
                server.join()
            }
        }
    }
}
