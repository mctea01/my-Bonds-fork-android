package diw.wallet.core.util

import diw.wallet.core.ios.Zlib

actual object Inflate {
    actual fun lenient(data: ByteArray, raw: Boolean, maxBytes: Int): ByteArray =
        Zlib.inflate(data, if (raw) Zlib.RAW else Zlib.ZLIB, maxBytes.toLong(), lenient = true).data
}
