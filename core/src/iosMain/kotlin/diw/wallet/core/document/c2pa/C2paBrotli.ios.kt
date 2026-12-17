package diw.wallet.core.document.c2pa

import diw.wallet.core.ios.iosUnsupported

/** iOS: the system's Brotli decoder (libcompression) is not reachable from Kotlin yet, so brob boxes are not opened. */
internal actual object C2paBrotli {
    actual fun decode(data: ByteArray, limit: Int): ByteArray = iosUnsupported("C2PA brob (Brotli)")
}
