package diw.testservers

import diw.wallet.core.document.CryptoSelfCheck
import diw.wallet.core.holder.KeyAlgorithm
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The runtime check a server runs (and its native executable must pass) passes on the JVM for every algorithm. */
class CryptoSelfCheckTest {
    @Test
    fun everySignatureAlgorithmAndTheTimeStampVerify() = runBlocking {
        val results = CryptoSelfCheck.run()
        assertEquals(7 + KeyAlgorithm.entries.size, results.size)
        results.forEach { assertTrue(it.passed, "${it.name}: ${it.detail}") }
    }
}
