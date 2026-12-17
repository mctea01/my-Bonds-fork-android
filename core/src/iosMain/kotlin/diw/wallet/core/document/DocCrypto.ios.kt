package diw.wallet.core.document

import diw.wallet.core.crypto.Hashes
import diw.wallet.core.crypto.Secp256k1
import diw.wallet.core.ios.secureRandomBytes
import diw.wallet.core.x509.Der
import diw.wallet.core.x509.X509Details
import diw.wallet.core.x509.X509Names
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
import kotlin.io.encoding.Base64

/** iOS: CommonCrypto for digests and block ciphers; Keccak, SHA-3 and SM3 in pure Kotlin ([Hashes]). */
@OptIn(ExperimentalForeignApi::class)
actual object DocCrypto {
    actual fun digest(algorithm: String, data: ByteArray): ByteArray {
        when (algorithm.uppercase().replace("-", "")) {
            "SM3" -> return Hashes.sm3(data)
            "SHA3224" -> return Hashes.sha3(224, data)
            "SHA3256" -> return Hashes.sha3(256, data)
            "SHA3384" -> return Hashes.sha3(384, data)
            "SHA3512" -> return Hashes.sha3(512, data)
        }
        val (size, fn) = when (algorithm.uppercase().replace("-", "")) {
            "MD5" -> 16 to ::CC_MD5
            "SHA1", "SHA" -> 20 to ::CC_SHA1
            "SHA224" -> 28 to ::CC_SHA224
            "SHA256" -> 32 to ::CC_SHA256
            "SHA384" -> 48 to ::CC_SHA384
            "SHA512" -> 64 to ::CC_SHA512
            else -> throw IllegalArgumentException("$algorithm MessageDigest not available")
        }
        val out = ByteArray(size)
        val input = if (data.isEmpty()) ByteArray(1) else data
        input.usePinned { inp -> out.usePinned { o -> fn(inp.addressOf(0), data.size.toUInt(), o.addressOf(0).reinterpret()) } }
        return out
    }

    private fun crypt(encrypt: Boolean, algorithm: UInt, options: UInt, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray {
        require(data.size % (if (algorithm == kCCAlgorithmAES) 16 else 8) == 0) { "data is not a whole number of blocks" }
        val out = ByteArray(data.size + 16)
        val input = if (data.isEmpty()) ByteArray(1) else data
        memScoped {
            val moved = alloc<ULongVar>()
            val status = key.usePinned { k ->
                input.usePinned { d ->
                    out.usePinned { o ->
                        if (iv != null) iv.usePinned { v ->
                            CCCrypt(if (encrypt) kCCEncrypt else kCCDecrypt, algorithm, options, k.addressOf(0), key.size.toULong(), v.addressOf(0),
                                d.addressOf(0), data.size.toULong(), o.addressOf(0), out.size.toULong(), moved.ptr)
                        } else {
                            CCCrypt(if (encrypt) kCCEncrypt else kCCDecrypt, algorithm, options, k.addressOf(0), key.size.toULong(), null,
                                d.addressOf(0), data.size.toULong(), o.addressOf(0), out.size.toULong(), moved.ptr)
                        }
                    }
                }
            }
            check(status == kCCSuccess) { "CCCrypt failed: $status" }
            return out.copyOf(moved.value.toInt())
        }
    }

    actual fun aesCbc(encrypt: Boolean, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        crypt(encrypt, kCCAlgorithmAES, 0u, key, iv, data)

    actual fun aesEcb(encrypt: Boolean, key: ByteArray, block: ByteArray): ByteArray =
        crypt(encrypt, kCCAlgorithmAES, kCCOptionECBMode, key, null, block)

    actual fun desEdeCbc(encrypt: Boolean, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        // A two-key 3DES key (K1 K2) is used as K1 K2 K1.
        val k = if (key.size == 16) key + key.copyOfRange(0, 8) else key
        return crypt(encrypt, kCCAlgorithm3DES, 0u, k, iv, data)
    }

    actual fun randomBytes(size: Int): ByteArray = secureRandomBytes(size)

    actual fun keccak256(data: ByteArray): ByteArray = Hashes.keccak256(data)

    actual fun ecRecoverAddress(hash: ByteArray, signature: ByteArray): ByteArray? =
        runCatching { Secp256k1.recoverAddress(hash, signature) }.getOrNull()

    actual fun certificatesIn(data: ByteArray): List<ByteArray> {
        val text = runCatching { data.decodeToString() }.getOrNull()
        if (text != null && "-----BEGIN CERTIFICATE-----" in text) {
            return Regex("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+)-----END CERTIFICATE-----").findAll(text)
                .mapNotNull { m -> runCatching { Base64.Mime.decode(m.groupValues[1].filterNot { it.isWhitespace() }) }.getOrNull() }.toList()
        }
        if (runCatching { X509Details.parse(data) }.isSuccess) return listOf(data)
        // PKCS #7 / CMS SignedData: ContentInfo { contentType, [0] SignedData { ..., [0] certificates } }.
        return runCatching {
            val signedData = Der.parse(data).children()[1].children().first()
            signedData.children().firstOrNull { it.isContext(0) && it.constructed }?.children()?.map { it.encoded }.orEmpty()
        }.getOrDefault(emptyList())
    }

    actual fun caIssuerUrls(der: ByteArray): List<String> = runCatching {
        val ext = X509Details.parse(der).extension(X509Names.AUTHORITY_INFO_ACCESS) ?: return emptyList()
        Der.parse(ext.value).children().mapNotNull { d ->
            val (method, location) = d.children().let { it[0].oid() to it[1] }
            // id-ad-caIssuers with a uniformResourceIdentifier ([6] IA5String).
            if (method == "1.3.6.1.5.5.7.48.2" && location.isContext(6)) location.content.decodeToString() else null
        }.filter { it.startsWith("http://") || it.startsWith("https://") }
    }.getOrDefault(emptyList())

    actual fun certificatePolicies(der: ByteArray): List<String> =
        runCatching { X509Details.parse(der).policies.orEmpty() }.getOrDefault(emptyList())
}
