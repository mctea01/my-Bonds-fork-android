package diw.wallet.core.crypto

import kotlin.concurrent.Volatile

/**
 * One implementation of the primitives the wallet checks documents and keys with. Every function answers null when
 * this backend cannot (an unknown algorithm or curve, a key it will not build, an input form it does not take) and
 * [CryptoChain] then asks the next backend; any other answer is final. ECDSA and SM2 signatures are raw r || s,
 * curves are named-curve OIDs and points are SEC 1 encodings.
 *
 * Digest names: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SM3,
 * KECCAK-256.
 */
interface CryptoBackend {
    val name: String

    fun digest(algorithm: String, data: ByteArray): ByteArray? = null

    /** RSASSA-PKCS1-v1_5 of [hash] made with [digest]; [message] is the signed data when the caller has it. */
    fun rsaPkcs1Verify(modulus: ByteArray, exponent: ByteArray, digest: String, message: ByteArray?, hash: ByteArray, signature: ByteArray): Boolean? = null

    /** RSASSA-PSS (trailer field 1) of [hash] made with [digest]; [message] as in [rsaPkcs1Verify]. */
    fun rsaPssVerify(
        modulus: ByteArray, exponent: ByteArray, digest: String, mgfDigest: String, saltLength: Int,
        message: ByteArray?, hash: ByteArray, signature: ByteArray,
    ): Boolean? = null

    /** ECDSA of an already computed [hash]. */
    fun ecdsaVerify(curve: String, point: ByteArray, hash: ByteArray, signature: ByteArray): Boolean? = null

    /** SM2 (GB/T 32918.2) of [message] with the signer's distinguishing identifier [id]. */
    fun sm2Verify(point: ByteArray, id: ByteArray, message: ByteArray, signature: ByteArray): Boolean? = null

    /** Ed25519 (RFC 8032). */
    fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? = null

    /** ML-DSA (FIPS 204), pure with an empty context; [level] is the parameter set, 44, 65 or 87. */
    fun mlDsaVerify(level: Int, publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? = null

    /** The uncompressed SEC 1 form of [point]. */
    fun ecUncompress(curve: String, point: ByteArray): ByteArray? = null

    /**
     * ECDSA signature (raw r || s) of [message] hashed with [digest], with the private scalar [scalar] (big-endian, the
     * curve's size) on [curve] (P-256, P-384, P-521). Private key material: a backend keeps nothing.
     */
    fun ecdsaSign(curve: String, scalar: ByteArray, digest: String, message: ByteArray): ByteArray? = null

    /** SM2 signature (raw r || s) of [message] with the private scalar [scalar] and the signer's identifier [id]. */
    fun sm2Sign(scalar: ByteArray, id: ByteArray, message: ByteArray): ByteArray? = null

    /** The uncompressed SEC 1 public point of the private scalar [scalar] on [curve] (P-256, P-384, P-521, SM2). */
    fun ecPublicKey(curve: String, scalar: ByteArray): ByteArray? = null

    /**
     * RSASSA-PKCS1-v1_5, or RSASSA-PSS when [pss] (MGF1 with the same digest, salt as long as the hash), of [message]
     * with [digest] and the PKCS #1 RSAPrivateKey [privateKey]. Private key material: a backend keeps nothing.
     */
    fun rsaSign(privateKey: ByteArray, digest: String, pss: Boolean, message: ByteArray): ByteArray? = null

    /** The uncompressed secp256k1 key that made [signature] (r, s, v) over [hash]; an empty array when none does. */
    fun secp256k1Recover(hash: ByteArray, signature: ByteArray): ByteArray? = null

    /**
     * [cipher] AES or DESede, [mode] CBC (with [iv]) or ECB, without padding; or AES with [mode] KW, AES Key Wrap
     * (RFC 3394), where [encrypt] wraps and an unwrap whose integrity check fails throws or answers null.
     */
    fun blockCipher(cipher: String, mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray? = null

    /** The uncompressed point [scalar] times the SEC 1 [point] on [curve] (P-256, P-384, secp256k1); ECDH keeps its X. */
    fun ecMultiply(curve: String, scalar: ByteArray, point: ByteArray): ByteArray? = null

    /** AES-GCM with a 16-byte tag after the ciphertext; a tag that does not check throws. */
    fun aesGcm(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray? = null

    /** HKDF (RFC 5869) over [digest] (SHA-256, SHA-384, SHA-512): [size] bytes. */
    fun hkdf(digest: String, ikm: ByteArray, salt: ByteArray, info: ByteArray, size: Int): ByteArray? = null

    /**
     * ML-DSA (FIPS 204, pure, empty context, deterministic) for parameter set [level] 44, 65 or 87 with the key's
     * 32-byte [seed]: the signature of [message], or with [sign] false the encoded public key.
     */
    fun mlDsaSign(level: Int, seed: ByteArray, message: ByteArray, sign: Boolean): ByteArray? = null
}

/**
 * The crypto chain: the Rust library (maintained RustCrypto crates) when it is loaded, then the maintained Kotlin
 * libraries ([LibraryCrypto]: cryptography-kotlin on the platform's provider, KotlinCrypto), then the JVM providers
 * (JCA and Bouncy Castle; none on iOS). The first answer that is not null is used.
 */
object CryptoChain {
    /** Set when the Rust library is loaded (JVM and Android: ZkNative; iOS: IosZkNative.install). */
    @Volatile
    var native: CryptoBackend? = null

    val library: CryptoBackend get() = LibraryCrypto

    /** JCA and Bouncy Castle on the JVM and Android; null on iOS. */
    val platform: CryptoBackend? = platformCryptoBackend()

    @Volatile
    private var only: CryptoBackend? = null

    /** The backends in the order they are asked. */
    val backends: List<CryptoBackend> get() = only?.let { listOf(it) } ?: listOfNotNull(native, LibraryCrypto, platform)

    /** Runs [block] with [backend] alone; tests use it to compare the backends. Not for concurrent use. */
    fun <T> withOnly(backend: CryptoBackend, block: () -> T): T {
        val before = only
        only = backend
        try {
            return block()
        } finally {
            only = before
        }
    }

    /** The first answer of the backends, a failing backend counting as no answer. */
    fun <T : Any> first(op: (CryptoBackend) -> T?): T? {
        for (backend in backends) {
            val answer = try {
                op(backend)
            } catch (e: Exception) {
                if (e is kotlin.coroutines.cancellation.CancellationException) throw e
                null
            }
            if (answer != null) return answer
        }
        return null
    }

    /** Normalized digest name, see [CryptoBackend]; null for one this chain does not know. */
    fun digestName(algorithm: String): String? = when (algorithm.uppercase().replace("-", "").replace("_", "")) {
        "MD5" -> "MD5"
        "SHA1", "SHA" -> "SHA-1"
        "SHA224" -> "SHA-224"
        "SHA256" -> "SHA-256"
        "SHA384" -> "SHA-384"
        "SHA512" -> "SHA-512"
        "SHA3224" -> "SHA3-224"
        "SHA3256" -> "SHA3-256"
        "SHA3384" -> "SHA3-384"
        "SHA3512" -> "SHA3-512"
        "SM3" -> "SM3"
        "KECCAK256" -> "KECCAK-256"
        else -> null
    }

    fun digestOrNull(algorithm: String, data: ByteArray): ByteArray? {
        val name = digestName(algorithm) ?: return null
        return first { it.digest(name, data) }
    }

    fun digest(algorithm: String, data: ByteArray): ByteArray =
        digestOrNull(algorithm, data) ?: throw IllegalArgumentException("$algorithm MessageDigest not available")

    fun rsaPkcs1Verify(modulus: ByteArray, exponent: ByteArray, digest: String, message: ByteArray?, hash: ByteArray, signature: ByteArray): Boolean? {
        val name = digestName(digest) ?: return null
        return first { it.rsaPkcs1Verify(modulus, exponent, name, message, hash, signature) }
    }

    fun rsaPssVerify(
        modulus: ByteArray, exponent: ByteArray, digest: String, mgfDigest: String, saltLength: Int,
        message: ByteArray?, hash: ByteArray, signature: ByteArray,
    ): Boolean? {
        val name = digestName(digest) ?: return null
        val mgf = digestName(mgfDigest) ?: return null
        return first { it.rsaPssVerify(modulus, exponent, name, mgf, saltLength, message, hash, signature) }
    }

    fun ecdsaVerify(curve: String, point: ByteArray, hash: ByteArray, signature: ByteArray): Boolean? =
        first { it.ecdsaVerify(curve, point, hash, signature) }

    fun sm2Verify(point: ByteArray, id: ByteArray, message: ByteArray, signature: ByteArray): Boolean? =
        first { it.sm2Verify(point, id, message, signature) }

    fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? =
        first { it.ed25519Verify(publicKey, message, signature) }

    fun mlDsaVerify(level: Int, publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? =
        if (level !in setOf(44, 65, 87)) null else first { it.mlDsaVerify(level, publicKey, message, signature) }

    fun ecUncompress(curve: String, point: ByteArray): ByteArray? =
        if (point.firstOrNull()?.toInt() == 4) point else first { it.ecUncompress(curve, point) }

    fun ecdsaSign(curve: String, scalar: ByteArray, digest: String, message: ByteArray): ByteArray? {
        val name = digestName(digest) ?: return null
        return first { it.ecdsaSign(curve, scalar, name, message) }
    }

    fun sm2Sign(scalar: ByteArray, id: ByteArray, message: ByteArray): ByteArray? = first { it.sm2Sign(scalar, id, message) }

    fun ecPublicKey(curve: String, scalar: ByteArray): ByteArray? = first { it.ecPublicKey(curve, scalar) }

    fun rsaSign(privateKey: ByteArray, digest: String, pss: Boolean, message: ByteArray): ByteArray? {
        val name = digestName(digest) ?: return null
        return first { it.rsaSign(privateKey, name, pss, message) }
    }

    /** The uncompressed key that made [signature]; null when none recovers or no backend can recover. */
    fun secp256k1Recover(hash: ByteArray, signature: ByteArray): ByteArray? =
        first { it.secp256k1Recover(hash, signature) }?.takeIf { it.isNotEmpty() }

    fun blockCipher(cipher: String, mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray =
        first { it.blockCipher(cipher, mode, encrypt, key, iv, data) }
            ?: throw IllegalArgumentException("$cipher/$mode not available")

    fun ecMultiply(curve: String, scalar: ByteArray, point: ByteArray): ByteArray =
        first { it.ecMultiply(curve, scalar, point) } ?: throw IllegalArgumentException("EC point multiplication on $curve not available")

    /** Throws when no backend offers AES-GCM and when the tag does not check. */
    fun aesGcm(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray =
        first { it.aesGcm(encrypt, key, nonce, aad, data) } ?: throw IllegalArgumentException(if (encrypt) "AES-GCM not available" else "gcm_tag")

    fun mlDsaSign(level: Int, seed: ByteArray, message: ByteArray, sign: Boolean): ByteArray? = first { it.mlDsaSign(level, seed, message, sign) }

    fun hkdf(digest: String, ikm: ByteArray, salt: ByteArray, info: ByteArray, size: Int): ByteArray =
        first { it.hkdf(digest, ikm, salt, info, size) } ?: throw IllegalArgumentException("HKDF-$digest not available")
}

/** Named-curve OIDs the chain understands. */
object CurveOids {
    const val P256 = "1.2.840.10045.3.1.7"
    const val P384 = "1.3.132.0.34"
    const val P521 = "1.3.132.0.35"
    const val SECP256K1 = "1.3.132.0.10"
    const val BRAINPOOL_P256R1 = "1.3.36.3.3.2.8.1.1.7"
    const val BRAINPOOL_P384R1 = "1.3.36.3.3.2.8.1.1.11"
    const val BRAINPOOL_P512R1 = "1.3.36.3.3.2.8.1.1.13"
    const val SM2 = "1.2.156.10197.1.301"

    /** Field size in bytes. */
    fun size(oid: String): Int? = when (oid) {
        P256, SECP256K1, BRAINPOOL_P256R1, SM2 -> 32
        P384, BRAINPOOL_P384R1 -> 48
        P521 -> 66
        BRAINPOOL_P512R1 -> 64
        else -> null
    }

    /** The OID of a curve by its common names (secp256r1, P-256, prime256v1, ...). */
    fun byName(name: String): String? = when (name.lowercase().replace("-", "").replace("_", "")) {
        "secp256r1", "p256", "prime256v1" -> P256
        "secp384r1", "p384" -> P384
        "secp521r1", "p521" -> P521
        "secp256k1" -> SECP256K1
        "brainpoolp256r1" -> BRAINPOOL_P256R1
        "brainpoolp384r1" -> BRAINPOOL_P384R1
        "brainpoolp512r1" -> BRAINPOOL_P512R1
        "sm2", "sm2p256v1" -> SM2
        else -> null
    }
}

/** The JVM providers backend (JCA and Bouncy Castle); null where there is none (iOS). */
internal expect fun platformCryptoBackend(): CryptoBackend?
