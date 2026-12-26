package diw.wallet.core.zk.native

import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.io.readByteArray
import kotlinx.io.readString
import kotlinx.io.writeString

/**
 * The file operations the zero-knowledge assets and scratch trees need beyond kotlinx-io: links, recursive deletion,
 * atomic replacement, modification times and streaming SHA-256 and gzip, from the platform (java.nio on the JVM,
 * Foundation, CommonCrypto and the system zlib on iOS). Paths are plain strings.
 */
internal expect object ZkFs {
    /** Hex SHA-256 of the file, read in chunks; null when it cannot be read. */
    fun sha256(path: String): String?

    /**
     * Decompresses the gzip file [source] into [target] (replaced), failing once more than [limit] bytes come out;
     * [check] runs between chunks (cancellation). Returns the bytes written and their hex SHA-256.
     */
    fun gunzip(source: String, target: String, limit: Long, check: () -> Unit): Pair<Long, String>

    /** A symbolic link where the platform allows one, else a hard link, else a copy. */
    fun link(source: String, target: String)

    /** Renames [source] to [target] in one step, replacing it; false when the platform refuses. */
    fun replace(source: String, target: String): Boolean

    /** Deletes [path] and, for a directory, everything under it; links are removed, never followed. */
    fun deleteRecursively(path: String)

    /** The modification time in milliseconds since the epoch; 0 when unknown. */
    fun modified(path: String): Long

    /** Sets the modification time to now. */
    fun touch(path: String)

    /**
     * zlib (RFC 1950) compression, or decompression of a zlib or gzip stream of at most [limit] bytes (more, or a
     * damaged stream, throws).
     */
    fun zlib(data: ByteArray, compress: Boolean, limit: Int): ByteArray
}

/**
 * A directory as the platform names one: java.io.File on the JVM and Android (so existing callers, the server among
 * them, pass their File unchanged), a path on iOS.
 */
expect class ZkDir

/** The path of [dir]. */
internal expect fun zkDirPath(dir: ZkDir): String

/** Puts the platform's bindings behind the common native interface when nothing else did (the JVM's UniFFI ones). */
internal expect fun ensurePlatformZkFfi()

/** A [ZkDir] for [path]. */
expect fun zkDir(path: String): ZkDir

/** kotlinx-io for the rest, so the store and the provers read the same on every platform. */
internal object ZkFiles {
    fun path(parent: String, child: String): String = Path(parent, child).toString()

    fun exists(path: String): Boolean = SystemFileSystem.exists(Path(path))

    fun isFile(path: String): Boolean = SystemFileSystem.metadataOrNull(Path(path))?.isRegularFile == true

    fun isDirectory(path: String): Boolean = SystemFileSystem.metadataOrNull(Path(path))?.isDirectory == true

    /** The size of a regular file, 0 when missing. */
    fun size(path: String): Long = SystemFileSystem.metadataOrNull(Path(path))?.takeIf { it.isRegularFile }?.size ?: 0L

    fun parent(path: String): String? = Path(path).parent?.toString()

    fun name(path: String): String = Path(path).name

    fun absolute(path: String): String = SystemFileSystem.resolve(Path(path)).toString()

    fun mkdirs(path: String): Boolean = runCatching { SystemFileSystem.createDirectories(Path(path)) }.isSuccess && isDirectory(path)

    /** Full paths of the entries of [dir]; empty when it is not a directory. */
    fun list(dir: String): List<String> =
        if (!isDirectory(dir)) emptyList() else runCatching { SystemFileSystem.list(Path(dir)).map { it.toString() } }.getOrDefault(emptyList())

    fun delete(path: String) {
        runCatching { SystemFileSystem.delete(Path(path), mustExist = false) }
    }

    fun readBytes(path: String): ByteArray = SystemFileSystem.source(Path(path)).buffered().use { it.readByteArray() }

    fun readText(path: String): String = SystemFileSystem.source(Path(path)).buffered().use { it.readString() }

    fun writeBytes(path: String, bytes: ByteArray) {
        SystemFileSystem.sink(Path(path)).buffered().use { it.write(bytes) }
    }

    fun writeText(path: String, text: String) {
        SystemFileSystem.sink(Path(path)).buffered().use { it.writeString(text) }
    }

    fun copy(source: String, target: String) {
        SystemFileSystem.source(Path(source)).buffered().use { input ->
            SystemFileSystem.sink(Path(target)).buffered().use { it.transferFrom(input) }
        }
    }
}
