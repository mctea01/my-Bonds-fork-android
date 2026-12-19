package diw.wallet.core.util

/** zlib inflation that keeps what decodes, as the image decoders need for damaged or padded strips. */
expect object Inflate {
    /**
     * Inflates the zlib stream in [data] ([raw] for a stream without the zlib header) as far as it decodes: stops at
     * the end of the stream, where the input runs out or turns invalid, or once more than [maxBytes] came out, and
     * returns the bytes produced so far instead of failing.
     */
    fun lenient(data: ByteArray, raw: Boolean, maxBytes: Int): ByteArray
}
