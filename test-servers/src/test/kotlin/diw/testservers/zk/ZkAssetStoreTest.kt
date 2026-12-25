package diw.testservers.zk

import diw.wallet.core.zk.*
import diw.wallet.core.zk.native.FileZkAssetStore
import diw.wallet.core.zk.native.bundled
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.*
import io.ktor.http.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.zip.GZIPOutputStream
import kotlin.test.*

/** Every fixture is generated locally and contains no credential or document data. */
class ZkAssetStoreTest {
    private val plain = ByteArray(1024) { (it * 37).toByte() }
    private val compressed = ByteArrayOutputStream().also { buffer ->
        GZIPOutputStream(buffer).use { it.write(plain) }
    }.toByteArray()
    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 255) }
    private val asset = ZkAsset("synthetic.key", ZkBackend.OPENAC_SPARTAN2, setOf("prover"),
        listOf("https://assets.example.test/key.gz"), hash(compressed), compressed.size.toLong(),
        hash(plain), plain.size.toLong(), "Apache-2.0")

    private suspend fun fixture(
        entry: ZkAsset = asset,
        handler: MockRequestHandler = { respond(compressed) },
        test: suspend (FileZkAssetStore, File) -> Unit,
    ) {
        val directory = Files.createTempDirectory("diw-zk-assets").toFile()
        val client = HttpClient(MockEngine(handler))
        try { FileZkAssetStore(directory, client, listOf(entry)).use { test(it, directory) } }
        finally { client.close(); directory.deleteRecursively() }
    }

    /** A verifier with only the Bonds keys asks for v1 proofs; with the zkID 6.0.0 keys too, for v2. */
    @Test fun verifierOffersTheNewestInstalledProfile() = runBlocking<Unit> {
        val keys = listOf("prepare_verifying.key", "show_verifying.key").flatMap { name ->
            OpenAcProfile.entries.map { it.assetId(name) }
        }.map { asset.copy(id = it, installedBytes = 4) }
        val directory = Files.createTempDirectory("diw-zk-assets").toFile()
        val client = HttpClient(MockEngine { respond(compressed) })
        try {
            FileZkAssetStore(directory, client, keys).use { store ->
                val verifier = diw.wallet.core.zk.native.OpenAcAgeNativeVerifier(store, File(directory, "work"))
                assertEquals(OpenAcProfile.DEFAULT.packageVersion, verifier.maxPackageVersion)
                keys.filter { !it.id.startsWith("age-v2.") }.forEach { File(directory, it.id).writeBytes(ByteArray(4)) }
                assertEquals(1, verifier.maxPackageVersion)
                keys.forEach { File(directory, it.id).writeBytes(ByteArray(4)) }
                assertEquals(2, verifier.maxPackageVersion)
            }
        } finally { client.close(); directory.deleteRecursively() }
    }

    /**
     * Hashing and gzip go through the Rust library when it is loaded (CI builds it; locally DIW_ZK_NATIVE_LIBRARY can
     * name one) and through java.util.zip otherwise: both install the same bytes and refuse an oversized stream.
     */
    @Test fun installsThroughNativeAndPlatform() = runBlocking<Unit> {
        val wanted = System.getProperty("diw.zkNative") == "require" || System.getenv("DIW_ZK_NATIVE_LIBRARY") != null ||
            diw.wallet.core.zk.native.ZkNative::class.java.getResource("/zk/native") != null
        val saved = diw.wallet.core.zk.ffi.ZkFfi.api
        val apis = mutableListOf<diw.wallet.core.zk.ffi.ZkFfiApi?>(null)
        if (wanted) {
            assertTrue(diw.wallet.core.zk.native.ZkNative.ensureLoaded(), "the Rust library does not load: ${diw.wallet.core.zk.native.ZkNative.loadFailure}")
            apis += diw.wallet.core.zk.native.JvmZkFfi
        }
        try {
            for (api in apis) {
                diw.wallet.core.zk.ffi.ZkFfi.api = api
                fixture { store, _ ->
                    assertIs<ZkResult.Ok<Unit>>(store.download(asset.id) { _, _ -> })
                    assertContentEquals(plain, File(assertNotNull(store.path(asset.id))).readBytes())
                }
                // The pin says one byte less than the stream holds.
                val short = asset.copy(installedBytes = plain.size - 1L)
                fixture(entry = short) { store, directory ->
                    assertIs<ZkResult.Failed>(store.download(short.id) { _, _ -> })
                    assertTrue(directory.listFiles()!!.isEmpty())
                }
            }
        } finally {
            diw.wallet.core.zk.ffi.ZkFfi.api = saved
        }
    }

    @Test fun installVerifyTamperAndDelete() = runBlocking<Unit> {
        fixture { store, directory ->
            assertEquals(ZkAssetStatus.MISSING, store.status(asset.id))
            assertNull(store.path(asset.id))
            var progress = 0L
            assertIs<ZkResult.Ok<Unit>>(store.download(asset.id) { done, total ->
                assertEquals(asset.gzipBytes, total); assertTrue(done >= progress); progress = done
            })
            assertEquals(asset.gzipBytes, progress)
            assertEquals(ZkAssetStatus.READY, store.status(asset.id))
            val installed = File(assertNotNull(store.path(asset.id)))
            assertContentEquals(plain, installed.readBytes())
            installed.writeBytes(ByteArray(plain.size))
            assertEquals(ZkAssetStatus.CORRUPT, store.status(asset.id))
            assertNull(store.path(asset.id))
            store.delete(asset.id)
            assertTrue(directory.listFiles()!!.isEmpty())
        }
    }

    /** A file installed under an earlier pin reads as an update, not as damage, and the download replaces it. */
    @Test fun earlierPinIsOutdated() = runBlocking<Unit> {
        fixture { store, directory ->
            val file = File(directory, asset.id)
            // Recorded pin from an earlier catalog.
            file.writeBytes(ByteArray(plain.size))
            File(directory, asset.id + ".sha256").writeText("0".repeat(64))
            assertEquals(ZkAssetStatus.OUTDATED, store.status(asset.id))
            // Installed before pins were recorded: a different length means another release under the same name.
            File(directory, asset.id + ".sha256").delete()
            file.writeBytes(ByteArray(plain.size + 1))
            assertEquals(ZkAssetStatus.OUTDATED, store.status(asset.id))
            file.writeBytes(ByteArray(plain.size))
            assertEquals(ZkAssetStatus.CORRUPT, store.status(asset.id))
            assertIs<ZkResult.Ok<Unit>>(store.download(asset.id) { _, _ -> })
            assertEquals(ZkAssetStatus.READY, store.status(asset.id))
            assertEquals(asset.installedSha256, File(directory, asset.id + ".sha256").readText())
            // Damage after a recorded install of this pin is still damage.
            file.writeBytes(ByteArray(plain.size))
            assertEquals(ZkAssetStatus.CORRUPT, store.status(asset.id))
        }
    }

    @Test fun resumesAtVerifiedRangeBoundary() = runBlocking<Unit> {
        val prefix = compressed.size / 2
        fixture(handler = { request ->
            assertEquals("bytes=$prefix-", request.headers[HttpHeaders.Range])
            respond(compressed.copyOfRange(prefix, compressed.size), HttpStatusCode.PartialContent,
                headersOf(HttpHeaders.ContentRange, "bytes $prefix-${compressed.size - 1}/${compressed.size}"))
        }) { store, directory ->
            File(directory, asset.id + ".gz.part").writeBytes(compressed.copyOf(prefix))
            assertEquals(ZkAssetStatus.PARTIAL, store.status(asset.id))
            assertIs<ZkResult.Ok<Unit>>(store.download(asset.id) { _, _ -> })
            assertContentEquals(plain, File(assertNotNull(store.path(asset.id))).readBytes())
        }
    }

    @Test fun ignoredRangeRestartsDownload() = runBlocking<Unit> {
        fixture { store, directory ->
            File(directory, asset.id + ".gz.part").writeBytes(compressed.copyOf(12))
            assertIs<ZkResult.Ok<Unit>>(store.download(asset.id) { _, _ -> })
            assertEquals(ZkAssetStatus.READY, store.status(asset.id))
        }
    }

    @Test fun interruptedTransferCanResume() = runBlocking<Unit> {
        var requests = 0
        val prefix = 23
        fixture(handler = { request ->
            if (requests++ == 0) respond(compressed.copyOf(prefix))
            else {
                assertEquals("bytes=$prefix-", request.headers[HttpHeaders.Range])
                respond(compressed.copyOfRange(prefix, compressed.size), HttpStatusCode.PartialContent,
                    headersOf(HttpHeaders.ContentRange, "bytes $prefix-${compressed.size - 1}/${compressed.size}"))
            }
        }) { store, _ ->
            assertIs<ZkResult.Failed>(store.download(asset.id) { _, _ -> })
            assertEquals(ZkAssetStatus.PARTIAL, store.status(asset.id))
            assertNull(store.path(asset.id))
            assertIs<ZkResult.Ok<Unit>>(store.download(asset.id) { _, _ -> })
            assertEquals(2, requests)
            assertEquals(ZkAssetStatus.READY, store.status(asset.id))
        }
    }

    @Test fun rejectsRedirectToCleartext() = runBlocking<Unit> {
        fixture(handler = { respond("", HttpStatusCode.Found,
            headersOf(HttpHeaders.Location, "http://assets.example.test/key.gz")) }) { store, directory ->
            assertIs<ZkResult.Failed>(store.download(asset.id) { _, _ -> })
            assertTrue(directory.listFiles()!!.isEmpty())
        }
    }

    @Test fun rejectsBothHashesAndDeletesInvalidData() = runBlocking<Unit> {
        for (entry in listOf(asset.copy(gzipSha256 = "0".repeat(64)), asset.copy(installedSha256 = "0".repeat(64)),
            asset.copy(installedBytes = 10))) {
            fixture(entry) { store, directory ->
                assertIs<ZkResult.Failed>(store.download(entry.id) { _, _ -> })
                assertNull(store.path(entry.id))
                assertTrue(directory.listFiles()!!.isEmpty())
            }
        }
    }

    @Test fun rejectsWrongResumeRange() = runBlocking<Unit> {
        fixture(handler = { respond(compressed, HttpStatusCode.PartialContent,
            headersOf(HttpHeaders.ContentRange, "bytes 0-${compressed.size - 1}/${compressed.size}")) }) { store, directory ->
            File(directory, asset.id + ".gz.part").writeBytes(compressed.copyOf(12))
            assertIs<ZkResult.Failed>(store.download(asset.id) { _, _ -> })
            assertTrue(directory.listFiles()!!.isEmpty())
        }
    }

    @Test fun cancellationRemovesAllTemporaryData() = runBlocking<Unit> {
        fixture { store, directory ->
            assertFailsWith<CancellationException> {
                store.download(asset.id) { done, _ -> if (done > 0) throw CancellationException() }
            }
            assertTrue(directory.listFiles()!!.isEmpty())
            assertNull(store.path(asset.id))
        }
    }

    @Test fun bundledManifestIsPinned() = runBlocking<Unit> {
        val directory = Files.createTempDirectory("diw-zk-catalog").toFile()
        val client = HttpClient(MockEngine { error("No network expected") })
        try {
            FileZkAssetStore.bundled(directory, client).use { store ->
                assertEquals(ZkAssetStatus.MISSING, store.status("jwt_2k.r1cs"))
                assertFailsWith<IllegalArgumentException> { store.path("../unlisted") }
            }
        } finally { client.close(); directory.deleteRecursively() }
    }
}
