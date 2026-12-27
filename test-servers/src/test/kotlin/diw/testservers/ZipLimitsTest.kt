package diw.testservers

import diw.wallet.core.document.Zip
import java.io.ByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertTrue

class ZipLimitsTest {
    private fun ByteArrayOutputStream.u16(v: Int) { write(v and 0xFF); write((v ushr 8) and 0xFF) }
    private fun ByteArrayOutputStream.u32(v: Long) { u16((v and 0xFFFF).toInt()); u16(((v ushr 16) and 0xFFFF).toInt()) }

    private fun ByteArrayOutputStream.u64(v: Long) { u32(v and 0xFFFFFFFFL); u32(v ushr 32) }

    /**
     * One stored entry of [data] and [copies] central directory entries that all point at it, each declaring size 0,
     * or with [zip64] both sizes in a ZIP64 extra field as that value.
     */
    private fun sharedStoredData(data: ByteArray, copies: Int, zip64: Long? = null): ByteArray {
        val out = ByteArrayOutputStream()
        val local = "a".encodeToByteArray()
        out.u32(0x04034b50L); out.u16(10); out.u16(0); out.u16(0); out.u16(0); out.u16(0)
        out.u32(0); out.u32(data.size.toLong()); out.u32(0); out.u16(local.size); out.u16(0)
        out.write(local); out.write(data)
        val cdStart = out.size()
        for (i in 0 until copies) {
            val name = "f$i".encodeToByteArray()
            out.u32(0x02014b50L); out.u16(20); out.u16(10); out.u16(0); out.u16(0); out.u16(0); out.u16(0)
            if (zip64 == null) {
                out.u32(0); out.u32(data.size.toLong()); out.u32(0); out.u16(name.size)
                out.u16(0); out.u16(0); out.u16(0); out.u16(0); out.u32(0); out.u32(0)
                out.write(name)
            } else {
                out.u32(0); out.u32(0xFFFFFFFFL); out.u32(0xFFFFFFFFL); out.u16(name.size)
                out.u16(20); out.u16(0); out.u16(0); out.u16(0); out.u32(0); out.u32(0)
                out.write(name)
                out.u16(0x0001); out.u16(16); out.u64(zip64); out.u64(zip64)
            }
        }
        val cdSize = out.size() - cdStart
        out.u32(0x06054b50L); out.u16(0); out.u16(0); out.u16(copies); out.u16(copies)
        out.u32(cdSize.toLong()); out.u32(cdStart.toLong()); out.u16(0)
        return out.toByteArray()
    }

    @Test
    fun storedEntriesCannotReuseDataPastTheSizeLimit() {
        val data = ByteArray(64 * 1024) { it.toByte() }
        val zip = sharedStoredData(data, 200)
        // Each copy would be a separate 64 KB array although every entry declares 0 bytes.
        val read = runCatching { Zip.read(zip) }.getOrNull().orEmpty()
        val total = read.values.sumOf { it.size.toLong() }
        assertTrue(total <= data.size, "read $total bytes from ${read.size} entries")
    }

    @Test
    fun negativeZip64SizesAreRejected() {
        val data = ByteArray(64 * 1024) { it.toByte() }
        // Read as a signed Long this is negative, so it would lower the total, while toInt() gives 64 KB.
        val zip = sharedStoredData(data, 200, zip64 = (0xFFFFFFFFL shl 32) or data.size.toLong())
        val read = runCatching { Zip.read(zip) }.getOrNull().orEmpty()
        val total = read.values.sumOf { it.size.toLong() }
        assertTrue(total <= data.size, "read $total bytes from ${read.size} entries")
    }
}