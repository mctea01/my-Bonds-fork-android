package diw.wallet.core.jose

import diw.wallet.core.ios.Zlib
import diw.wallet.core.ios.secureRandomBytes
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.X509Cert

/** iOS: signatures and hashes through the crypto chain, compression through the system zlib, certificates through Multipaz. */
actual object PlatformCrypto {
    actual fun rsaPublicKeyFromCertificate(der: ByteArray): VerificationKey.Rsa? {
        val key = runCatching { X509Cert(ByteString(der)).publicKey }.getOrNull() as? RsaPublicKey ?: return null
        return VerificationKey.Rsa(key.modulus.stripZero(), key.publicExponent.stripZero())
    }

    actual fun verifyRsa(alg: String, key: VerificationKey.Rsa, data: ByteArray, signature: ByteArray): Boolean =
        JoseChain.verifyRsa(alg, key, data, signature)

    actual fun sha256(data: ByteArray): ByteArray = JoseChain.sha256(data)

    actual fun randomBytes(size: Int): ByteArray = secureRandomBytes(size)

    actual fun decompressEcPoint(curveName: String, compressed: ByteArray): ByteArray = JoseChain.decompressEcPoint(curveName, compressed)

    actual fun verifyEcdsaRaw(curveName: String, x: ByteArray, y: ByteArray, data: ByteArray, signature: ByteArray): Boolean =
        JoseChain.verifyEcdsaRaw(curveName, x, y, data, signature)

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
