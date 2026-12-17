package diw.wallet.core.document.image

actual object ImagePages {
    actual fun tiffPages(bytes: ByteArray, maxPages: Int, maxWidth: Int): List<ByteArray> = ImageConversion.tiffPages(bytes, maxPages, maxWidth)

    actual fun tiffPageCount(bytes: ByteArray): Int = TiffDecoder.pageCount(bytes)

    actual fun jbig2(bytes: ByteArray, maxWidth: Int): ByteArray? = ImageConversion.jbig2(bytes, maxWidth)
}
