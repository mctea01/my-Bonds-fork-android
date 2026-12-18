package diw.wallet.core.util

import java.util.zip.DataFormatException
import java.util.zip.Inflater

actual object Inflate {
    actual fun lenient(data: ByteArray, raw: Boolean, maxBytes: Int): ByteArray {
        val inf = Inflater(raw)
        inf.setInput(data)
        val out = ByteSink(minOf(maxBytes, 1 shl 20).coerceAtLeast(16))
        val buf = ByteArray(64 * 1024)
        try {
            while (!inf.finished()) {
                val n = try { inf.inflate(buf) } catch (_: DataFormatException) { break }
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break
                out.write(buf, 0, n)
                if (out.size() > maxBytes) break
            }
        } finally {
            inf.end()
        }
        return out.toByteArray()
    }
}
