package diw.testservers.zktls

import diw.wallet.core.util.ProtocolException
import diw.wallet.core.zk.ffi.ZkFfi
import diw.wallet.core.zk.ffi.ZkFfiApi
import diw.wallet.core.zk.native.JvmZkFfi
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zktls.ZkTlsDirect
import diw.wallet.core.zktls.ZkTlsDirectRead
import diw.wallet.core.zktls.ZkTlsPlanner
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The holder's own query over this device's TLS: read with the page's rules, inputs and the rest of the page left out. */
class ZkTlsDirectTest {
    private val record = ZkTlsRecordPage

    /**
     * Runs [block] with the platform's TLS client (JSSE) and, when the Rust library is wanted (CI builds it; locally
     * DIW_ZK_NATIVE_LIBRARY can name one), with the library's rustls client, which goes first wherever it is loaded.
     */
    private fun bothClients(block: suspend () -> Unit) = runBlocking<Unit> {
        val wanted = System.getProperty("diw.zkNative") == "require" || System.getenv("DIW_ZK_NATIVE_LIBRARY") != null ||
            ZkNative::class.java.getResource("/zk/native") != null
        val saved = ZkFfi.api
        val apis = mutableListOf<ZkFfiApi?>(null)
        if (wanted) {
            assertTrue(ZkNative.ensureLoaded(), "the Rust library does not load: ${ZkNative.loadFailure}")
            apis += JvmZkFfi
        }
        try {
            for (api in apis) {
                ZkFfi.api = api
                block()
            }
        } finally {
            ZkFfi.api = saved
        }
    }

    @Test
    fun foundRecordIsRead() = bothClients {
        for (chunked in listOf(false, true)) {
            ZkTlsTarget(chunked = chunked, responder = record::respond).use { target ->
                val profile = record.profile(target.port)
                val request = ZkTlsPlanner.request(profile, mapOf("serial" to record.SERIAL, "code" to record.CODE))
                val fetched = ZkTlsDirect.fetch(profile, request, listOf(target.caDer))
                assertEquals(2, fetched.certChainDer.size)
                // The library's client itself, so a silent fall back to JSSE would not pass for it.
                if (ZkFfi.installed) {
                    val direct = diw.wallet.core.zk.ffi.tlsFetch(profile.host, profile.port.toUShort(), request,
                        profile.limits.maxRecv.toULong(), listOf(target.caDer), 30_000u)
                    assertEquals(fetched.certChainDer.map { it.toList() }, direct.certChain.map { it.toList() })
                    assertTrue(direct.cipherSuite.orEmpty().startsWith("TLS_"), direct.cipherSuite)
                }
                assertTrue(fetched.time > 0)
                val outcome = ZkTlsDirectRead.outcome(profile, request, fetched, "test")
                assertTrue(outcome.passed, outcome.toString())
                assertEquals(mapOf("name" to record.NAME, "date" to record.DATE), outcome.fields)
                assertEquals("localhost", outcome.serverName)
                assertFalse(record.SERIAL in outcome.toString() || record.HIDDEN in outcome.toString() || record.CODE in outcome.toString())
            }
        }
    }

    @Test
    fun missingRecordIsNotFound() = bothClients {
        ZkTlsTarget(responder = record::respond).use { target ->
            val profile = record.profile(target.port)
            val request = ZkTlsPlanner.request(profile, mapOf("serial" to "A123456789", "code" to record.CODE))
            val outcome = ZkTlsDirectRead.outcome(profile, request, ZkTlsDirect.fetch(profile, request, listOf(target.caDer)), "test")
            assertFalse(outcome.found)
            assertFalse(outcome.passed)
        }
    }

    /** Without the test CA the site's certificate is not trusted and nothing is sent. */
    @Test
    fun untrustedSiteIsRefused() = bothClients {
        ZkTlsTarget(responder = record::respond).use { target ->
            val profile = record.profile(target.port)
            val request = ZkTlsPlanner.request(profile, mapOf("serial" to record.SERIAL, "code" to record.CODE))
            assertFailsWith<Exception> { ZkTlsDirect.fetch(profile, request, emptyList()) }
            assertTrue(target.requests.isEmpty())
        }
    }

    /** A certificate that chains to a trusted root but names another host is refused, with the extra roots too. */
    @Test
    fun certificateForAnotherHostIsRefused() = bothClients {
        ZkTlsTarget(responder = record::respond).use { target ->
            val profile = record.profile(target.port, host = "127.0.0.1")
            val request = ZkTlsPlanner.request(profile, mapOf("serial" to record.SERIAL, "code" to record.CODE))
            val e = assertFailsWith<ProtocolException> { ZkTlsDirect.fetch(profile, request, listOf(target.caDer)) }
            assertEquals("untrusted_server", e.code)
            assertTrue(target.requests.isEmpty())
        }
    }

    /** A response larger than the page allows is refused rather than read. */
    @Test
    fun oversizedResponseIsRefused() = bothClients {
        ZkTlsTarget(bodySize = 8192).use { target ->
            val profile = record.profile(target.port)
            val request = ZkTlsPlanner.request(profile, mapOf("serial" to record.SERIAL, "code" to record.CODE))
            val e = runCatching { ZkTlsDirectRead.outcome(profile, request, ZkTlsDirect.fetch(profile, request, listOf(target.caDer)), "test") }.exceptionOrNull()
            assertTrue(e is ProtocolException, e.toString())
        }
    }
}
