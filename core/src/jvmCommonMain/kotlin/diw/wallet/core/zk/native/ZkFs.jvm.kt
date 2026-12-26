package diw.wallet.core.zk.native

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.FileTime
import java.security.MessageDigest
import java.util.zip.GZIPInputStream

actual typealias ZkDir = File

internal actual fun zkDirPath(dir: ZkDir): String = dir.path

actual fun zkDir(path: String): ZkDir = File(path)

/** java.nio: the fallback when the Rust library is not loaded, and the links, renames and times. */
internal actual object ZkFs {
    actual fun sha256(path: String): String? = runCatching {
        val digest = MessageDigest.getInstance("SHA-256")
        File(path).inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        hex(digest.digest())
    }.getOrNull()

    actual fun gunzip(source: String, target: String, limit: Long, check: () -> Unit): Pair<Long, String> {
        var written = 0L
        val digest = MessageDigest.getInstance("SHA-256")
        GZIPInputStream(File(source).inputStream().buffered()).use { input ->
            File(target).outputStream().buffered().use { output ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    check()
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count.toLong() > limit - written) throw ZkFsTooLarge()
                    output.write(buffer, 0, count)
                    digest.update(buffer, 0, count)
                    written += count
                }
            }
        }
        return written to hex(digest.digest())
    }

    actual fun link(source: String, target: String) {
        val from = Paths.get(source)
        val to = Paths.get(target)
        try {
            Files.createSymbolicLink(to, from)
        } catch (_: Exception) {
            try {
                Files.createLink(to, from)
            } catch (_: Exception) {
                Files.copy(from, to, StandardCopyOption.REPLACE_EXISTING)
            }
        }
    }

    actual fun replace(source: String, target: String): Boolean = runCatching {
        Files.move(Paths.get(source), Paths.get(target), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }.isSuccess

    actual fun deleteRecursively(path: String) {
        val p = Paths.get(path)
        if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) Files.list(p).use { entries -> entries.toList() }.forEach { deleteRecursively(it.toString()) }
        Files.deleteIfExists(p)
    }

    actual fun modified(path: String): Long = runCatching { Files.getLastModifiedTime(Paths.get(path)).toMillis() }.getOrDefault(0L)

    actual fun touch(path: String) {
        runCatching { Files.setLastModifiedTime(Paths.get(path), FileTime.fromMillis(System.currentTimeMillis())) }
    }

    actual fun zlib(data: ByteArray, compress: Boolean, limit: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        if (compress) {
            val d = java.util.zip.Deflater()
            try {
                d.setInput(data)
                d.finish()
                while (!d.finished()) out.write(buffer, 0, d.deflate(buffer))
            } finally {
                d.end()
            }
            return out.toByteArray()
        }
        if (data.size > 2 && data[0] == 0x1f.toByte() && data[1] == 0x8b.toByte()) {
            try {
                java.util.zip.GZIPInputStream(data.inputStream()).use { input ->
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        out.write(buffer, 0, n)
                        if (out.size() > limit) throw IllegalArgumentException("too_large")
                    }
                }
            } catch (e: java.io.IOException) {
                throw IllegalArgumentException("truncated", e)
            }
            return out.toByteArray()
        }
        val i = java.util.zip.Inflater()
        try {
            i.setInput(data)
            while (!i.finished()) {
                val n = i.inflate(buffer)
                if (n == 0 && (i.needsInput() || i.needsDictionary())) throw IllegalArgumentException("truncated")
                out.write(buffer, 0, n)
                if (out.size() > limit) throw IllegalArgumentException("too_large")
            }
        } catch (e: java.util.zip.DataFormatException) {
            throw IllegalArgumentException("truncated", e)
        } finally {
            i.end()
        }
        return out.toByteArray()
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
}

internal actual fun isLinkageError(e: Throwable): Boolean = e is LinkageError

internal actual fun ensurePlatformZkFfi() = diw.wallet.core.zktls.ensureJvmZkFfi()
