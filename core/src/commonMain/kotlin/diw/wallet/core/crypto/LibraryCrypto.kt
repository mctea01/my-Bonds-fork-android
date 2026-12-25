package diw.wallet.core.crypto

import diw.wallet.core.pki.DerWriter
import dev.whyoleg.cryptography.BinarySize.Companion.bytes
import dev.whyoleg.cryptography.CryptographyAlgorithmId
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.DelicateCryptographyApi
import dev.whyoleg.cryptography.algorithms.AES
import dev.whyoleg.cryptography.algorithms.Digest
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.EdDSA
import dev.whyoleg.cryptography.algorithms.HKDF
import dev.whyoleg.cryptography.algorithms.MD5
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA1
import dev.whyoleg.cryptography.algorithms.SHA224
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA384
import dev.whyoleg.cryptography.algorithms.SHA512
import dev.whyoleg.cryptography.algorithms.SHA3_224
import dev.whyoleg.cryptography.algorithms.SHA3_256
import dev.whyoleg.cryptography.algorithms.SHA3_384
import dev.whyoleg.cryptography.algorithms.SHA3_512
import org.kotlincrypto.hash.sha3.Keccak256
import org.kotlincrypto.hash.sha3.SHA3_224 as KcSha3224
import org.kotlincrypto.hash.sha3.SHA3_256 as KcSha3256
import org.kotlincrypto.hash.sha3.SHA3_384 as KcSha3384
import org.kotlincrypto.hash.sha3.SHA3_512 as KcSha3512

/**
 * The maintained Kotlin libraries: cryptography-kotlin (whyoleg) on the platform's provider (the JDK providers on
 * the JVM and Android, CommonCrypto and the Security framework on iOS) and KotlinCrypto's SHA-3 and Keccak in pure
 * Kotlin. RSA here needs the signed message (the providers hash it themselves); SM2, DESede and key recovery are not
 * offered. MD5, SHA-1 and ECB are needed to check existing documents (marked delicate by the library).
 */
@OptIn(DelicateCryptographyApi::class)
object LibraryCrypto : CryptoBackend {
    override val name: String = "cryptography-kotlin"

    private val provider: CryptographyProvider? by lazy { runCatching { libraryProvider() }.getOrNull() }

    private fun digestId(name: String): CryptographyAlgorithmId<Digest>? = when (name) {
        "MD5" -> MD5
        "SHA-1" -> SHA1
        "SHA-224" -> SHA224
        "SHA-256" -> SHA256
        "SHA-384" -> SHA384
        "SHA-512" -> SHA512
        "SHA3-224" -> SHA3_224
        "SHA3-256" -> SHA3_256
        "SHA3-384" -> SHA3_384
        "SHA3-512" -> SHA3_512
        else -> null
    }

    private fun curve(oid: String): EC.Curve? = when (oid) {
        CurveOids.P256 -> EC.Curve.P256
        CurveOids.P384 -> EC.Curve.P384
        CurveOids.P521 -> EC.Curve.P521
        CurveOids.SECP256K1 -> EC.Curve.secp256k1
        CurveOids.BRAINPOOL_P256R1 -> EC.Curve.brainpoolP256r1
        CurveOids.BRAINPOOL_P384R1 -> EC.Curve.brainpoolP384r1
        CurveOids.BRAINPOOL_P512R1 -> EC.Curve.brainpoolP512r1
        else -> null
    }

    override fun digest(algorithm: String, data: ByteArray): ByteArray? = when (algorithm) {
        "SHA3-224" -> KcSha3224().digest(data)
        "SHA3-256" -> KcSha3256().digest(data)
        "SHA3-384" -> KcSha3384().digest(data)
        "SHA3-512" -> KcSha3512().digest(data)
        "KECCAK-256" -> Keccak256().digest(data)
        else -> {
            val id = digestId(algorithm)
            val p = provider
            if (id == null || p == null) null else p.getOrNull(id)?.hasher()?.hashBlocking(data)
        }
    }

    /** PKCS #1 RSAPublicKey: SEQUENCE { modulus INTEGER, publicExponent INTEGER }. */
    private fun rsaPublicKey(modulus: ByteArray, exponent: ByteArray): ByteArray =
        DerWriter.sequence(DerWriter.integer(modulus), DerWriter.integer(exponent))

    override fun rsaPkcs1Verify(modulus: ByteArray, exponent: ByteArray, digest: String, message: ByteArray?, hash: ByteArray, signature: ByteArray): Boolean? {
        if (message == null) return null
        val id = digestId(digest) ?: return null
        val rsa = provider?.getOrNull(RSA.PKCS1) ?: return null
        val key = rsa.publicKeyDecoder(id).decodeFromByteArrayBlocking(RSA.PublicKey.Format.DER.PKCS1, rsaPublicKey(modulus, exponent))
        return key.signatureVerifier().tryVerifySignatureBlocking(message, signature)
    }

    override fun rsaPssVerify(
        modulus: ByteArray, exponent: ByteArray, digest: String, mgfDigest: String, saltLength: Int,
        message: ByteArray?, hash: ByteArray, signature: ByteArray,
    ): Boolean? {
        if (message == null || digest != mgfDigest) return null
        val id = digestId(digest) ?: return null
        val rsa = provider?.getOrNull(RSA.PSS) ?: return null
        val key = rsa.publicKeyDecoder(id).decodeFromByteArrayBlocking(RSA.PublicKey.Format.DER.PKCS1, rsaPublicKey(modulus, exponent))
        return key.signatureVerifier(saltLength.bytes).tryVerifySignatureBlocking(message, signature)
    }

    override fun ecdsaVerify(curve: String, point: ByteArray, hash: ByteArray, signature: ByteArray): Boolean? {
        val c = curve(curve) ?: return null
        val ecdsa = provider?.getOrNull(ECDSA) ?: return null
        val format = if (point.firstOrNull()?.toInt() == 4) EC.PublicKey.Format.RAW else EC.PublicKey.Format.RAW.Compressed
        val key = ecdsa.publicKeyDecoder(c).decodeFromByteArrayBlocking(format, point)
        return key.signatureVerifier(null, ECDSA.SignatureFormat.RAW).tryVerifySignatureBlocking(hash, signature)
    }

    override fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? {
        val eddsa = provider?.getOrNull(EdDSA) ?: return null
        if (publicKey.size != 32 || signature.size != 64) return false
        val key = eddsa.publicKeyDecoder(EdDSA.Curve.Ed25519).decodeFromByteArrayBlocking(EdDSA.PublicKey.Format.RAW, publicKey)
        return key.signatureVerifier().tryVerifySignatureBlocking(message, signature)
    }

    override fun ecUncompress(curve: String, point: ByteArray): ByteArray? {
        val c = curve(curve) ?: return null
        val ecdsa = provider?.getOrNull(ECDSA) ?: return null
        return ecdsa.publicKeyDecoder(c).decodeFromByteArrayBlocking(EC.PublicKey.Format.RAW.Compressed, point)
            .encodeToByteArrayBlocking(EC.PublicKey.Format.RAW)
    }

    override fun ecdsaSign(curve: String, scalar: ByteArray, digest: String, message: ByteArray): ByteArray? {
        val c = curve(curve) ?: return null
        val id = digestId(digest) ?: return null
        val ecdsa = provider?.getOrNull(ECDSA) ?: return null
        val key = ecdsa.privateKeyDecoder(c).decodeFromByteArrayBlocking(EC.PrivateKey.Format.RAW, scalar)
        return key.signatureGenerator(id, ECDSA.SignatureFormat.RAW).generateSignatureBlocking(message)
    }

    override fun rsaSign(privateKey: ByteArray, digest: String, pss: Boolean, message: ByteArray): ByteArray? {
        val id = digestId(digest) ?: return null
        val p = provider ?: return null
        return if (pss) {
            val size = BinarySizes.digest(digest) ?: return null
            p.getOrNull(RSA.PSS)?.privateKeyDecoder(id)?.decodeFromByteArrayBlocking(RSA.PrivateKey.Format.DER.PKCS1, privateKey)
                ?.signatureGenerator(size.bytes)?.generateSignatureBlocking(message)
        } else {
            p.getOrNull(RSA.PKCS1)?.privateKeyDecoder(id)?.decodeFromByteArrayBlocking(RSA.PrivateKey.Format.DER.PKCS1, privateKey)
                ?.signatureGenerator()?.generateSignatureBlocking(message)
        }
    }

    /** Output sizes of the digests RSASSA-PSS salts follow. */
    private object BinarySizes {
        fun digest(name: String): Int? = when (name) {
            "SHA-1" -> 20; "SHA-224" -> 28; "SHA-256" -> 32; "SHA-384" -> 48; "SHA-512" -> 64
            "SHA3-224" -> 28; "SHA3-256" -> 32; "SHA3-384" -> 48; "SHA3-512" -> 64
            else -> null
        }
    }

    override fun blockCipher(cipher: String, mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray? {
        if (cipher.uppercase() != "AES") return null
        val p = provider ?: return null
        return when (mode.uppercase()) {
            "CBC" -> {
                val c = p.getOrNull(AES.CBC)?.keyDecoder()?.decodeFromByteArrayBlocking(AES.Key.Format.RAW, key)?.cipher(padding = false) ?: return null
                if (iv == null) return null
                if (encrypt) c.encryptWithIvBlocking(iv, data) else c.decryptWithIvBlocking(iv, data)
            }
            "ECB" -> {
                val c = p.getOrNull(AES.ECB)?.keyDecoder()?.decodeFromByteArrayBlocking(AES.Key.Format.RAW, key)?.cipher(padding = false) ?: return null
                if (encrypt) c.encryptBlocking(data) else c.decryptBlocking(data)
            }
            else -> null
        }
    }

    // The JDK providers have AES-GCM; the Apple provider (CommonCrypto) has none, so iOS takes it from the Rust library.
    override fun aesGcm(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray? {
        val c = provider?.getOrNull(AES.GCM)?.keyDecoder()?.decodeFromByteArrayBlocking(AES.Key.Format.RAW, key)?.cipher() ?: return null
        return if (encrypt) c.encryptWithIvBlocking(nonce, data, aad) else c.decryptWithIvBlocking(nonce, data, aad)
    }

    override fun hkdf(digest: String, ikm: ByteArray, salt: ByteArray, info: ByteArray, size: Int): ByteArray? {
        val id = digestId(digest) ?: return null
        return provider?.getOrNull(HKDF)?.secretDerivation(id, size.bytes, salt, info)?.deriveSecretToByteArrayBlocking(ikm)
    }
}

/** The cryptography-kotlin provider of this platform. */
internal expect fun libraryProvider(): CryptographyProvider
