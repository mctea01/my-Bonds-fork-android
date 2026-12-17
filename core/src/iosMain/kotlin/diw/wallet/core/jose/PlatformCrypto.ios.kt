package diw.wallet.core.jose

import diw.wallet.core.crypto.BigNat
import diw.wallet.core.crypto.WeierstrassCurve
import diw.wallet.core.ios.Zlib
import diw.wallet.core.ios.secureRandomBytes
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.RsaSignature
import org.multipaz.crypto.X509Cert

/**
 * iOS: hashes and RSA through Multipaz (CryptoKit and the Security framework), compression through the system zlib,
 * and the curves the platform does not offer (secp256k1, compressed points) through [WeierstrassCurve].
 */
actual object PlatformCrypto {
    actual fun rsaPublicKeyFromCertificate(der: ByteArray): VerificationKey.Rsa? {
        val key = runCatching { X509Cert(ByteString(der)).publicKey }.getOrNull() as? RsaPublicKey ?: return null
        return VerificationKey.Rsa(key.modulus.stripZero(), key.publicExponent.stripZero())
    }

    actual fun verifyRsa(alg: String, key: VerificationKey.Rsa, data: ByteArray, signature: ByteArray): Boolean {
        val algorithm = when (alg) {
            "RS256" -> Algorithm.RS256
            "RS384" -> Algorithm.RS384
            "RS512" -> Algorithm.RS512
            "PS256" -> Algorithm.PS256
            "PS384" -> Algorithm.PS384
            "PS512" -> Algorithm.PS512
            else -> return false
        }
        return runCatching {
            runBlocking { Crypto.checkSignature(RsaPublicKey(key.modulus, key.exponent), data, algorithm, RsaSignature(signature)) }
        }.isSuccess
    }

    actual fun sha256(data: ByteArray): ByteArray = runBlocking { Crypto.digest(Algorithm.SHA256, data) }

    actual fun randomBytes(size: Int): ByteArray = secureRandomBytes(size)

    actual fun decompressEcPoint(curveName: String, compressed: ByteArray): ByteArray {
        val curve = WeierstrassCurve.named(curveName) ?: throw IllegalArgumentException("Unknown curve $curveName")
        val point = curve.decode(compressed) ?: throw IllegalArgumentException("Invalid point on $curveName")
        return curve.encodeUncompressed(point)
    }

    actual fun verifyEcdsaRaw(curveName: String, x: ByteArray, y: ByteArray, data: ByteArray, signature: ByteArray): Boolean = try {
        val curve = WeierstrassCurve.named(curveName) ?: throw IllegalArgumentException("Unknown curve $curveName")
        curve.verify(WeierstrassCurve.Point(BigNat.of(x), BigNat.of(y)), sha256(data), signature)
    } catch (_: Exception) {
        false
    }

    actual fun gzip(data: ByteArray): ByteArray = Zlib.deflate(data, Zlib.GZIP)

    actual fun gunzip(data: ByteArray, maxBytes: Int): ByteArray = Zlib.inflate(data, Zlib.GZIP, maxBytes.toLong()).data

    actual fun deflate(data: ByteArray, raw: Boolean): ByteArray = Zlib.deflate(data, if (raw) Zlib.RAW else Zlib.ZLIB)

    actual fun inflate(data: ByteArray, raw: Boolean, maxBytes: Int): ByteArray =
        Zlib.inflate(data, if (raw) Zlib.RAW else Zlib.ZLIB, maxBytes.toLong()).data

    actual fun certificateSignedBy(childDer: ByteArray, issuerDer: ByteArray): Boolean = runCatching {
        val issuer = X509Cert(ByteString(issuerDer))
        runBlocking { X509Cert(ByteString(childDer)).verify(issuer.publicKey) }
    }.isSuccess

    actual fun certificateSubjectCn(der: ByteArray): String? =
        runCatching { X509Cert(ByteString(der)).subject.commonName }.getOrNull()

    private fun ByteArray.stripZero(): ByteArray = if (size > 1 && this[0] == 0.toByte()) copyOfRange(1, size) else this
}
