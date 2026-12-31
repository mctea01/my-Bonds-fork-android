package diw.testservers.zk

import com.sun.jna.NativeLibrary
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zk.native.bindings.*
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import java.nio.file.Files
import kotlin.test.*

class ZkNativeTest {
    @Test fun loadsPackagedRuntime() = runBlocking<Unit> {
        // Without Rust the build leaves the library out (diw.zkNative=auto); CI sets require so it is always tested there.
        val packaged = ZkNative::class.java.getResource("/zk/native") != null
        assumeTrue(packaged || System.getProperty("diw.zkNative") == "require", "ZK native library not built")
        val directory = Files.createTempDirectory("diw-zk-native").toFile()
        try {
            assertIs<ZkResult.Ok<*>>(ZkNative.load(directory))
            assertEquals("0.1.0", nativeInfo().crateVersion)
            val info = nativeInfo()
            // A requested backend must not silently fall back to the runtime-only library.
            // bb5 is its own library (ZkPassportLegacyTest), not a feature of this one.
            val requested = System.getProperty("diw.zkFeatures").orEmpty().split(',').filter { it.isNotEmpty() && it != "bb5" }
            requested.forEach { assertTrue(it in info.features, "$it requested but not built") }
            assertTrue(selfTest())
            ZkCancelToken().use { it.cancel() }
            assertEquals(listOf("runtime", "bbs") + listOf("openac", "tlsn", "zkpdf", "zkcheck", "oprf").filter { it in info.features }, info.features)
            if ("zkpdf" in info.features) assertTrue("zkcheck" in info.features, "what verifies the proofs also checks their statements")
            if ("zkpdf" in info.features) assertTrue("oprf" in info.features, "zkPassport proving needs the OPRF")
            if ("openac" in info.features) {
                assertEquals("df6b190aaa23d204017aba84a433fc1f8986802b", info.zkid)
            } else {
                // The OpenAC exports stay in every build and report a left-out backend as unsupported.
                assertNull(info.zkid)
                ZkCancelToken().use { token ->
                    assertFailsWith<ZkException.Unsupported> { proveJwt(directory.path, token) }
                }
            }
            // A camera that is not there fails as an error, never a crash (CI machines have none).
            val cameras = cameraList()
            if (cameras.none { it.index == 4096u }) assertFails { cameraOpen(4096u, 640u, 480u).use { it.stop() } }
            if ("tlsn" in info.features) {
                assertEquals("47aee45b53e06648c1b2ad3689b367b8c923fdec", info.tlsn)
            } else {
                assertNull(info.tlsn)
                ZkCancelToken().use { token ->
                    assertFailsWith<ZkException.Unsupported> {
                        zktlsVerify(ClosedChannel, "example.com", 443u, 4096u, 1024u, "proxy", token, ByteArray(32), ByteArray(32), emptyList(),
                            object : diw.wallet.core.zk.native.bindings.ZkTlsReceiptIssuer { override fun issue(verified: diw.wallet.core.zk.native.bindings.ZkTlsVerified, binding: ByteArray) = ByteArray(0) })
                    }
                }
            }
        } finally { directory.deleteRecursively() }
    }

    /** The "-v3" library (AVX2, BMI2) is chosen exactly on the CPUs that have what it needs. */
    @Test fun picksTheLibraryForThisCpu() {
        fun packaged(platform: String, file: String) = ZkNative::class.java.getResource("/zk/native/$platform/$file.sha256") != null
        val system = System.getProperty("os.name")
        val windows = system.startsWith("Windows")
        assumeTrue((windows || system == "Linux") && System.getProperty("os.arch") == "amd64", "Linux and Windows x86_64 only")
        val baseline = if (windows) "windows-x86_64" else "linux-x86_64"
        fun file(base: String) = if (windows) "$base.dll" else "lib$base.so"
        assumeTrue(packaged("$baseline-v3", file("diw_zk")), "built without the v3 library")
        val v3 = if (windows) {
            // PF_AVX2_INSTRUCTIONS_AVAILABLE: Intel and AMD CPUs with AVX2 have the rest of x86-64-v3 too.
            NativeLibrary.getInstance("kernel32").getFunction("IsProcessorFeaturePresent").invokeInt(arrayOf(40)) != 0
        } else {
            val flags = File("/proc/cpuinfo").readLines().first { it.startsWith("flags") }.substringAfter(':').trim().split(' ').toSet()
            flags.containsAll(listOf("avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe"))
        }
        val directory = Files.createTempDirectory("diw-zk-variant").toFile()
        try {
            assertIs<ZkResult.Ok<*>>(ZkNative.load(directory))
            assertEquals(if (v3) "$baseline-v3" else baseline, ZkNative.variant)
            // The library's own CPU test, which Windows relies on, agrees.
            val library = NativeLibrary.getInstance(requireNotNull(ZkNative.unpack(directory, "diw_zk")).absolutePath)
            assertEquals(if (v3) 1 else 0, library.getFunction("diw_zk_cpu_v3").invokeInt(emptyArray()))
            // Barretenberg 5 is shared with the baseline.
            if (packaged(baseline, file("diw_bb5"))) assertNotNull(ZkNative.unpack(directory, "diw_bb5"))
        } finally { directory.deleteRecursively() }
    }

    private object ClosedChannel : ZkTlsChannel {
        override fun send(data: ByteArray) = throw ZkException.Internal(999u)
        override fun receive(): ByteArray = throw ZkException.Internal(999u)
        override fun close() {}
    }
}
