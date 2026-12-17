package diw.wallet.core.document.image

/** Page images of formats the platform's image decoder cannot show, converted to PNG. */
expect object ImagePages {
    /** The first [maxPages] pages of a TIFF as PNG, at most [maxWidth] pixels wide. */
    fun tiffPages(bytes: ByteArray, maxPages: Int, maxWidth: Int): List<ByteArray>

    /** How many pages a TIFF has. */
    fun tiffPageCount(bytes: ByteArray): Int

    /** A JBIG2 page as PNG, or null when it cannot be converted here. */
    fun jbig2(bytes: ByteArray, maxWidth: Int): ByteArray?
}
