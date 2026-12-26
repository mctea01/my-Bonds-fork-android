package diw.wallet.core.util

/** A growable byte buffer for common code, with the calls of java.io.ByteArrayOutputStream that the decoders use. */
class ByteSink(initial: Int = 64) {
    private var buf = ByteArray(initial.coerceAtLeast(16))
    private var count = 0

    private fun ensure(extra: Int) {
        val need = count + extra
        if (need < 0) throw IllegalStateException("buffer too large")
        if (need > buf.size) buf = buf.copyOf(maxOf(need, if (buf.size > Int.MAX_VALUE / 2) Int.MAX_VALUE - 8 else buf.size * 2))
    }

    /** Writes the low 8 bits of [b]. */
    fun write(b: Int) {
        ensure(1)
        buf[count++] = b.toByte()
    }

    fun write(b: ByteArray, off: Int = 0, len: Int = b.size - off) {
        require(off >= 0 && len >= 0 && off + len <= b.size) { "range out of bounds" }
        ensure(len)
        b.copyInto(buf, count, off, off + len)
        count += len
    }

    /** Big-endian 32-bit value. */
    fun writeInt(v: Int) {
        write(v ushr 24)
        write(v ushr 16)
        write(v ushr 8)
        write(v)
    }

    fun size(): Int = count

    fun toByteArray(): ByteArray = buf.copyOf(count)
}
