package diw.testservers

import diw.wallet.core.document.c2pa.BrotliEncoder
import diw.wallet.core.util.brotli.Brotli
import diw.wallet.core.util.brotli.BrotliTooLargeException
import diw.wallet.core.zk.native.NativeBrotli
import diw.wallet.core.zk.native.ZkNative
import org.brotli.dec.BrotliInputStream
import java.io.ByteArrayInputStream
import java.io.File
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The Brotli decoders against org.brotli:dec (the JVM decoder the wallet used before): the google/brotli test streams
 * in resources/brotli, damaged copies of them, and streams the wallet's own encoder writes must decode to the same
 * bytes, or fail in both. Each test runs on the common Kotlin decoder and, when the Rust library is built (CI builds
 * it; locally DIW_ZK_NATIVE_LIBRARY can name one), on the native one (brotli-decompressor), which must also agree with
 * the Kotlin decoder. With DIW_BROTLI_TESTDATA pointing at google/brotli tests/testdata, every stream there must also
 * decode to its original file.
 */
class PortableBrotliTest {
    private val maxSize = 64 shl 20

    private val nativeWanted = System.getProperty("diw.zkNative") == "require" || System.getenv("DIW_ZK_NATIVE_LIBRARY") != null ||
        ZkNative::class.java.getResource("/zk/native") != null

    private val decoders: List<Pair<String, (ByteArray, Int) -> ByteArray>> by lazy {
        val kotlin = "Kotlin" to { d: ByteArray, l: Int -> Brotli.decodeInKotlin(d, l) }
        if (!nativeWanted) return@lazy listOf(kotlin)
        assertTrue(ZkNative.ensureLoaded(), "the Rust library does not load: ${ZkNative.loadFailure}")
        listOf(kotlin, "Rust" to { d: ByteArray, l: Int -> assertNotNull(NativeBrotli.decode(d, l)) })
    }

    private fun onEachDecoder(block: (String, (ByteArray, Int) -> ByteArray) -> Unit) {
        for ((name, decode) in decoders) {
            try {
                block(name, decode)
            } catch (t: Throwable) {
                throw AssertionError("decoder $name: ${t.message}", t)
            }
        }
    }

    private fun reference(data: ByteArray): Result<ByteArray> =
        runCatching { BrotliInputStream(ByteArrayInputStream(data)).use { it.readBytes() } }


    private fun streams(): List<File> {
        val dir = File(javaClass.getResource("/brotli/README.md")!!.toURI()).parentFile
        return dir.listFiles()!!.filter { ".compressed" in it.name }.sortedBy { it.name }
    }

    @Test
    fun googleStreamsMatchTheReference() = onEachDecoder { _, decode ->
        val files = streams()
        assertTrue(files.size >= 30, "test streams missing")
        for (f in files) {
            val data = f.readBytes()
            val want = reference(data).getOrThrow()
            assertContentEquals(want, decode(data, maxSize), f.name)
        }
    }

    @Test
    fun damagedStreamsAgreeWithTheReference() = onEachDecoder { name, decode ->
        val rnd = Random(7932)
        var checked = 0
        for (f in streams()) {
            val data = f.readBytes()
            for (cut in data.indices) assertSame(name, decode, data.copyOf(cut), "${f.name} cut at $cut")
            repeat(40) {
                val bad = data.copyOf()
                val at = rnd.nextInt(bad.size)
                bad[at] = (bad[at].toInt() xor (1 shl rnd.nextInt(8))).toByte()
                assertSame(name, decode, bad, "${f.name} bit flip at $at")
                checked++
            }
        }
        assertTrue(checked > 1000)
    }

    /**
     * Same result in both, except one check org.brotli:dec 0.1.2 lacks: a simple prefix code symbol at or past the
     * alphabet size (RFC 7932 section 3.4), which the current google/brotli decoders reject as code -15. The native
     * decoder must give the Kotlin decoder's result, except that, like google/brotli's C decoder, it also refuses
     * padding bits that are not zero (RFC 7932 sections 9.2 and 9.3), which the Kotlin decoder lets pass.
     */
    private fun assertSame(name: String, decode: (ByteArray, Int) -> ByteArray, data: ByteArray, label: String) {
        val got = runCatching { decode(data, maxSize) }
        if (name != "Kotlin") {
            val kotlin = runCatching { Brotli.decodeInKotlin(data, maxSize) }
            if (kotlin.isSuccess && "PADDING" in got.exceptionOrNull()?.message.orEmpty()) return
            assertEquals(kotlin.isSuccess, got.isSuccess, "$label: Kotlin ${kotlin.exceptionOrNull()}, $name ${got.exceptionOrNull()}")
            if (kotlin.isSuccess) assertContentEquals(kotlin.getOrThrow(), got.getOrThrow(), label)
            return
        }
        val want = reference(data)
        if (want.isSuccess && got.isFailure && "Error code: -15" in got.exceptionOrNull()!!.message.orEmpty()) return
        assertEquals(want.isSuccess, got.isSuccess, "$label: reference ${want.exceptionOrNull()}, common ${got.exceptionOrNull()}")
        if (want.isSuccess) assertContentEquals(want.getOrThrow(), got.getOrThrow(), label)
    }

    @Test
    fun walletEncoderOutputDecodes() = onEachDecoder { _, decode ->
        val rnd = Random(11)
        val samples = listOf(
            ByteArray(0),
            "C2PA manifest ".repeat(5000).encodeToByteArray(),
            rnd.nextBytes(200_000),
            ByteArray(300_000) { (it % 251).toByte() },
            "繁體中文的資料與 ASCII text mixed. ".repeat(2000).encodeToByteArray(),
        )
        for (s in samples) {
            val packed = BrotliEncoder.encode(s)
            assertContentEquals(s, decode(packed, maxSize))
            assertContentEquals(reference(packed).getOrThrow(), decode(packed, maxSize))
        }
    }

    @Test
    fun limitIsEnforced() = onEachDecoder { _, decode ->
        val packed = BrotliEncoder.encode(ByteArray(100_000))
        assertEquals(100_000, decode(packed, 100_000).size)
        assertFailsWith<BrotliTooLargeException> { decode(packed, 99_999) }
    }

    @Test
    fun theNativeDecoderIsUsedOnceLoaded() {
        if (decoders.size < 2) return
        assertTrue(Brotli.native === NativeBrotli)
        assertContentEquals("abc".encodeToByteArray(), Brotli.decode(BrotliEncoder.encode("abc".encodeToByteArray()), 10))
    }

    @Test
    fun fullGoogleTestData() = onEachDecoder { name, decode ->
        val dir = System.getenv("DIW_BROTLI_TESTDATA")?.let(::File) ?: return@onEachDecoder
        var n = 0
        for (f in dir.listFiles()!!.filter { ".compressed" in it.name }.sortedBy { it.name }) {
            val original = File(dir, f.name.substringBefore(".compressed"))
            val got = decode(f.readBytes(), maxSize)
            if (original.isFile) assertContentEquals(original.readBytes(), got, f.name)
            else assertContentEquals(reference(f.readBytes()).getOrThrow(), got, f.name)
            n++
        }
        println("Brotli test data ($name): $n streams decoded")
    }
}
