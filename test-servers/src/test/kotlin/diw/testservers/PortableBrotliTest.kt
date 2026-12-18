package diw.testservers

import diw.wallet.core.document.c2pa.BrotliEncoder
import diw.wallet.core.util.brotli.Brotli
import diw.wallet.core.util.brotli.BrotliTooLargeException
import org.brotli.dec.BrotliInputStream
import java.io.ByteArrayInputStream
import java.io.File
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The common Brotli decoder against org.brotli:dec (the JVM decoder the wallet used before): the google/brotli test
 * streams in resources/brotli, damaged copies of them, and streams the wallet's own encoder writes must decode to the
 * same bytes, or fail in both. With DIW_BROTLI_TESTDATA pointing at google/brotli tests/testdata, every stream there
 * must also decode to its original file.
 */
class PortableBrotliTest {
    private val maxSize = 64 shl 20

    private fun reference(data: ByteArray): Result<ByteArray> =
        runCatching { BrotliInputStream(ByteArrayInputStream(data)).use { it.readBytes() } }

    private fun common(data: ByteArray): Result<ByteArray> = runCatching { Brotli.decode(data, maxSize) }

    private fun streams(): List<File> {
        val dir = File(javaClass.getResource("/brotli/README.md")!!.toURI()).parentFile
        return dir.listFiles()!!.filter { ".compressed" in it.name }.sortedBy { it.name }
    }

    @Test
    fun googleStreamsMatchTheReference() {
        val files = streams()
        assertTrue(files.size >= 30, "test streams missing")
        for (f in files) {
            val data = f.readBytes()
            val want = reference(data).getOrThrow()
            assertContentEquals(want, common(data).getOrThrow(), f.name)
        }
    }

    @Test
    fun damagedStreamsAgreeWithTheReference() {
        val rnd = Random(7932)
        var checked = 0
        for (f in streams()) {
            val data = f.readBytes()
            for (cut in data.indices) assertSame(data.copyOf(cut), "${f.name} cut at $cut")
            repeat(40) {
                val bad = data.copyOf()
                val at = rnd.nextInt(bad.size)
                bad[at] = (bad[at].toInt() xor (1 shl rnd.nextInt(8))).toByte()
                assertSame(bad, "${f.name} bit flip at $at")
                checked++
            }
        }
        assertTrue(checked > 1000)
    }

    /**
     * Same result in both, except one check org.brotli:dec 0.1.2 lacks: a simple prefix code symbol at or past the
     * alphabet size (RFC 7932 section 3.4), which the current google/brotli decoders reject as code -15.
     */
    private fun assertSame(data: ByteArray, label: String) {
        val want = reference(data)
        val got = common(data)
        if (want.isSuccess && got.isFailure && "Error code: -15" in got.exceptionOrNull()!!.message.orEmpty()) return
        assertEquals(want.isSuccess, got.isSuccess, "$label: reference ${want.exceptionOrNull()}, common ${got.exceptionOrNull()}")
        if (want.isSuccess) assertContentEquals(want.getOrThrow(), got.getOrThrow(), label)
    }

    @Test
    fun walletEncoderOutputDecodes() {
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
            assertContentEquals(s, Brotli.decode(packed, maxSize))
            assertContentEquals(reference(packed).getOrThrow(), Brotli.decode(packed, maxSize))
        }
    }

    @Test
    fun limitIsEnforced() {
        val packed = BrotliEncoder.encode(ByteArray(100_000))
        assertEquals(100_000, Brotli.decode(packed, 100_000).size)
        assertFailsWith<BrotliTooLargeException> { Brotli.decode(packed, 99_999) }
    }

    @Test
    fun fullGoogleTestData() {
        val dir = System.getenv("DIW_BROTLI_TESTDATA")?.let(::File) ?: return
        var n = 0
        for (f in dir.listFiles()!!.filter { ".compressed" in it.name }.sortedBy { it.name }) {
            val original = File(dir, f.name.substringBefore(".compressed"))
            val got = Brotli.decode(f.readBytes(), maxSize)
            if (original.isFile) assertContentEquals(original.readBytes(), got, f.name)
            else assertContentEquals(reference(f.readBytes()).getOrThrow(), got, f.name)
            n++
        }
        println("Brotli test data: $n streams decoded")
    }
}
