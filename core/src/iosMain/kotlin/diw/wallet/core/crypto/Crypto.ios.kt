package diw.wallet.core.crypto

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.apple.Apple
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreCrypto.CCCrypt
import platform.CoreCrypto.CC_MD5
import platform.CoreCrypto.CC_SHA1
import platform.CoreCrypto.CC_SHA224
import platform.CoreCrypto.CC_SHA256
import platform.CoreCrypto.CC_SHA384
import platform.CoreCrypto.CC_SHA512
import platform.CoreCrypto.kCCAlgorithm3DES
import platform.CoreCrypto.kCCAlgorithmAES
import platform.CoreCrypto.kCCDecrypt
import platform.CoreCrypto.kCCEncrypt
import platform.CoreCrypto.kCCOptionECBMode
import platform.CoreCrypto.kCCSuccess

/** iOS: after the Rust library and cryptography-kotlin, the system's CommonCrypto (digests, AES, triple DES). */
internal actual fun platformCryptoBackend(): CryptoBackend? = CommonCrypto

internal actual fun libraryProvider(): CryptographyProvider = CryptographyProvider.Apple

@OptIn(ExperimentalForeignApi::class)
internal object CommonCrypto : CryptoBackend {
    override val name: String = "CommonCrypto"

    override fun digest(algorithm: String, data: ByteArray): ByteArray? {
        val (size, fn) = when (algorithm) {
            "MD5" -> 16 to ::CC_MD5
            "SHA-1" -> 20 to ::CC_SHA1
            "SHA-224" -> 28 to ::CC_SHA224
            "SHA-256" -> 32 to ::CC_SHA256
            "SHA-384" -> 48 to ::CC_SHA384
            "SHA-512" -> 64 to ::CC_SHA512
            else -> return null
        }
        val out = ByteArray(size)
        val input = if (data.isEmpty()) ByteArray(1) else data
        input.usePinned { inp -> out.usePinned { o -> fn(inp.addressOf(0), data.size.toUInt(), o.addressOf(0).reinterpret()) } }
        return out
    }

    override fun blockCipher(cipher: String, mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray? {
        val (algorithm, block, k) = when (cipher.uppercase()) {
            "AES" -> Triple(kCCAlgorithmAES, 16, key)
            // A two-key 3DES key (K1 K2) is used as K1 K2 K1.
            "DESEDE" -> Triple(kCCAlgorithm3DES, 8, if (key.size == 16) key + key.copyOfRange(0, 8) else key)
            else -> return null
        }
        val options = when (mode.uppercase()) {
            "CBC" -> if (iv == null) return null else 0u
            "ECB" -> kCCOptionECBMode
            else -> return null
        }
        require(data.size % block == 0) { "data is not a whole number of blocks" }
        val out = ByteArray(data.size + block)
        val input = if (data.isEmpty()) ByteArray(1) else data
        memScoped {
            val moved = alloc<ULongVar>()
            val op = if (encrypt) kCCEncrypt else kCCDecrypt
            val status = k.usePinned { kp ->
                input.usePinned { d ->
                    out.usePinned { o ->
                        if (options == 0u && iv != null) iv.usePinned { v ->
                            CCCrypt(op, algorithm, options, kp.addressOf(0), k.size.toULong(), v.addressOf(0),
                                d.addressOf(0), data.size.toULong(), o.addressOf(0), out.size.toULong(), moved.ptr)
                        } else {
                            CCCrypt(op, algorithm, options, kp.addressOf(0), k.size.toULong(), null,
                                d.addressOf(0), data.size.toULong(), o.addressOf(0), out.size.toULong(), moved.ptr)
                        }
                    }
                }
            }
            check(status == kCCSuccess) { "CCCrypt failed: $status" }
            return out.copyOf(moved.value.toInt())
        }
    }
}
