package diw.wallet.core.document.c2pa

/**
 * iOS: retrieval of external data with the countermeasures of C2PA 14.10.5.3 by the wallet's native library, which the
 * app hands over at start (zk-native-ios IosZkNative.install); without it every retrieval is reported as inaccessible.
 */
actual fun secureExternalFetch(): C2paFetch = NativeC2paFetch(fallback = null)
