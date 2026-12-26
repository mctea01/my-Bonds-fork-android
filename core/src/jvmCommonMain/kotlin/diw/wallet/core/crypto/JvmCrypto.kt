package diw.wallet.core.crypto

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.jdk.JDK
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.DigestInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ECParameters
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.KeccakDigest
import org.bouncycastle.crypto.digests.MD5Digest
import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.digests.SM3Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithID
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.crypto.signers.PSSSigner
import org.bouncycastle.crypto.signers.PlainDSAEncoding
import org.bouncycastle.crypto.signers.SM2Signer
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.math.ec.ECAlgorithms
import java.math.BigInteger
import java.security.KeyFactory
import java.security.Provider
import java.security.Signature
import java.security.spec.RSAPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

internal actual fun platformCryptoBackend(): CryptoBackend? = JvmCrypto

/** The JDK's own providers (no service loader, so GraalVM native images need no extra configuration). */
internal actual fun libraryProvider(): CryptographyProvider = CryptographyProvider.JDK()

/**
 * The JVM providers, last in the chain: Bouncy Castle (lightweight API where a pre-computed hash is verified) and
 * the JCA for block ciphers. It covers every algorithm the chain names, so on the JVM and Android nothing is left
 * unanswered.
 */
object JvmCrypto : CryptoBackend {
    override val name: String = "Bouncy Castle"

    private val bc: Provider by lazy { BouncyCastleProvider() }

    private fun bcDigest(name: String): Digest? = when (name) {
        "MD5" -> MD5Digest()
        "SHA-1" -> SHA1Digest()
        "SHA-224" -> SHA224Digest()
        "SHA-256" -> SHA256Digest()
        "SHA-384" -> SHA384Digest()
        "SHA-512" -> SHA512Digest()
        "SHA3-224" -> SHA3Digest(224)
        "SHA3-256" -> SHA3Digest(256)
        "SHA3-384" -> SHA3Digest(384)
        "SHA3-512" -> SHA3Digest(512)
        "SM3" -> SM3Digest()
        "KECCAK-256" -> KeccakDigest(256)
        else -> null
    }

    private fun digestOid(name: String): String? = when (name) {
        "MD5" -> "1.2.840.113549.2.5"
        "SHA-1" -> "1.3.14.3.2.26"
        "SHA-224" -> "2.16.840.1.101.3.4.2.4"
        "SHA-256" -> "2.16.840.1.101.3.4.2.1"
        "SHA-384" -> "2.16.840.1.101.3.4.2.2"
        "SHA-512" -> "2.16.840.1.101.3.4.2.3"
        "SHA3-224" -> "2.16.840.1.101.3.4.2.7"
        "SHA3-256" -> "2.16.840.1.101.3.4.2.8"
        "SHA3-384" -> "2.16.840.1.101.3.4.2.9"
        "SHA3-512" -> "2.16.840.1.101.3.4.2.10"
        "SM3" -> "1.2.156.10197.1.401"
        else -> null
    }

    override fun digest(algorithm: String, data: ByteArray): ByteArray? {
        val d = bcDigest(algorithm) ?: return null
        d.update(data, 0, data.size)
        return ByteArray(d.digestSize).also { d.doFinal(it, 0) }
    }

    private fun unsigned(b: ByteArray) = BigInteger(1, b)

    override fun rsaPkcs1Verify(modulus: ByteArray, exponent: ByteArray, digest: String, message: ByteArray?, hash: ByteArray, signature: ByteArray): Boolean? {
        val oid = ASN1ObjectIdentifier(digestOid(digest) ?: return null)
        val key = KeyFactory.getInstance("RSA", bc).generatePublic(RSAPublicKeySpec(unsigned(modulus), unsigned(exponent)))
        // RFC 8017 9.2 note 2: the DigestInfo NULL parameter may be present or absent.
        for (alg in listOf(AlgorithmIdentifier(oid, DERNull.INSTANCE), AlgorithmIdentifier(oid))) {
            val s = Signature.getInstance("NONEwithRSA", bc)
            s.initVerify(key)
            s.update(DigestInfo(alg, hash).getEncoded("DER"))
            if (runCatching { s.verify(signature) }.getOrDefault(false)) return true
        }
        return false
    }

    override fun rsaPssVerify(
        modulus: ByteArray, exponent: ByteArray, digest: String, mgfDigest: String, saltLength: Int,
        message: ByteArray?, hash: ByteArray, signature: ByteArray,
    ): Boolean? {
        val content = bcDigest(digest) ?: return null
        val mgf = bcDigest(mgfDigest) ?: return null
        val signer = PSSSigner.createRawSigner(RSAEngine(), content, mgf, saltLength, PSSSigner.TRAILER_IMPLICIT)
        signer.init(false, RSAKeyParameters(false, unsigned(modulus), unsigned(exponent)))
        signer.update(hash, 0, hash.size)
        return runCatching { signer.verifySignature(signature) }.getOrDefault(false)
    }

    private fun curve(oid: String): X9ECParameters? = runCatching {
        val id = ASN1ObjectIdentifier(oid)
        CustomNamedCurves.getByOID(id) ?: ECNamedCurveTable.getByOID(id)
    }.getOrNull()

    private fun publicKey(oid: String, point: ByteArray): ECPublicKeyParameters? {
        val x9 = curve(oid) ?: return null
        val domain = ECDomainParameters(x9.curve, x9.g, x9.n, x9.h, x9.seed)
        return ECPublicKeyParameters(x9.curve.decodePoint(point), domain)
    }

    override fun ecdsaVerify(curve: String, point: ByteArray, hash: ByteArray, signature: ByteArray): Boolean? {
        val key = publicKey(curve, point) ?: return null
        val size = signature.size / 2
        if (signature.size % 2 != 0 || size == 0) return false
        val signer = ECDSASigner()
        signer.init(false, key)
        return signer.verifySignature(hash, unsigned(signature.copyOfRange(0, size)), unsigned(signature.copyOfRange(size, signature.size)))
    }

    override fun sm2Verify(point: ByteArray, id: ByteArray, message: ByteArray, signature: ByteArray): Boolean? {
        val key = publicKey(CurveOids.SM2, point) ?: return null
        val signer = SM2Signer(PlainDSAEncoding.INSTANCE)
        signer.init(false, ParametersWithID(key, id))
        signer.update(message, 0, message.size)
        return runCatching { signer.verifySignature(signature) }.getOrDefault(false)
    }

    override fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? {
        if (publicKey.size != 32 || signature.size != 64) return false
        // Bouncy Castle refuses keys that are not canonical or of small order when it reads them: no signature.
        val key = try {
            Ed25519PublicKeyParameters(publicKey, 0)
        } catch (_: IllegalArgumentException) {
            return false
        }
        val signer = Ed25519Signer()
        signer.init(false, key)
        signer.update(message, 0, message.size)
        return signer.verifySignature(signature)
    }

    override fun mlDsaVerify(level: Int, publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? {
        val params = when (level) {
            44 -> MLDSAParameters.ml_dsa_44
            65 -> MLDSAParameters.ml_dsa_65
            87 -> MLDSAParameters.ml_dsa_87
            else -> return null
        }
        val key = try {
            MLDSAPublicKeyParameters(params, publicKey)
        } catch (_: IllegalArgumentException) {
            return false
        }
        val signer = MLDSASigner()
        signer.init(false, key)
        signer.update(message, 0, message.size)
        return runCatching { signer.verifySignature(signature) }.getOrDefault(false)
    }

    override fun mlDsaSign(level: Int, seed: ByteArray, message: ByteArray, sign: Boolean): ByteArray? {
        val params = when (level) {
            44 -> MLDSAParameters.ml_dsa_44
            65 -> MLDSAParameters.ml_dsa_65
            87 -> MLDSAParameters.ml_dsa_87
            else -> return null
        }
        if (seed.size != 32) return null
        val key = org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters(params, seed)
        if (!sign) return key.publicKeyParameters.encoded
        val signer = MLDSASigner()
        signer.init(true, key)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    private fun privateKey(curve: String, scalar: ByteArray): ECPrivateKeyParameters? {
        val x9 = curve(curve) ?: return null
        val d = BigInteger(1, scalar)
        if (d.signum() == 0 || d >= x9.n) return null
        return ECPrivateKeyParameters(d, ECDomainParameters(x9))
    }

    override fun ecdsaSign(curve: String, scalar: ByteArray, digest: String, message: ByteArray): ByteArray? {
        if (curve !in setOf(CurveOids.P256, CurveOids.P384, CurveOids.P521)) return null
        val key = privateKey(curve, scalar) ?: return null
        val d = bcDigest(digest) ?: return null
        val hash = ByteArray(d.digestSize).also { d.update(message, 0, message.size); d.doFinal(it, 0) }
        val signer = ECDSASigner(HMacDSAKCalculator(bcDigest(digest)!!))
        signer.init(true, key)
        val (r, s) = signer.generateSignature(hash)
        val size = CurveOids.size(curve)!!
        return fixed(r, size) + fixed(s, size)
    }

    override fun sm2Sign(scalar: ByteArray, id: ByteArray, message: ByteArray): ByteArray? {
        val key = privateKey(CurveOids.SM2, scalar) ?: return null
        val signer = SM2Signer(PlainDSAEncoding.INSTANCE)
        signer.init(true, ParametersWithID(ParametersWithRandom(key, java.security.SecureRandom()), id))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    override fun ecPublicKey(curve: String, scalar: ByteArray): ByteArray? {
        if (curve !in setOf(CurveOids.P256, CurveOids.P384, CurveOids.P521, CurveOids.SM2, CurveOids.SECP256K1)) return null
        val key = privateKey(curve, scalar) ?: return null
        return ECAlgorithms.referenceMultiply(key.parameters.g, key.d).normalize().getEncoded(false)
    }

    override fun ecMultiply(curve: String, scalar: ByteArray, point: ByteArray): ByteArray? {
        if (curve !in setOf(CurveOids.P256, CurveOids.P384, CurveOids.SECP256K1)) return null
        val key = privateKey(curve, scalar) ?: return null
        val product = publicKey(curve, point)?.q?.multiply(key.d)?.normalize() ?: return null
        require(!product.isInfinity) { "ec_point" }
        return product.getEncoded(false)
    }

    override fun aesGcm(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray? =
        javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").run {
            init(
                if (encrypt) javax.crypto.Cipher.ENCRYPT_MODE else javax.crypto.Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce),
            )
            updateAAD(aad)
            doFinal(data)
        }

    override fun hkdf(digest: String, ikm: ByteArray, salt: ByteArray, info: ByteArray, size: Int): ByteArray? {
        val d = bcDigest(digest) ?: return null
        return ByteArray(size).also {
            org.bouncycastle.crypto.generators.HKDFBytesGenerator(d).apply {
                init(org.bouncycastle.crypto.params.HKDFParameters(ikm, salt, info))
            }.generateBytes(it, 0, size)
        }
    }

    override fun rsaSign(privateKey: ByteArray, digest: String, pss: Boolean, message: ByteArray): ByteArray? {
        val k = org.bouncycastle.asn1.pkcs.RSAPrivateKey.getInstance(privateKey)
        val spec = java.security.spec.RSAPrivateCrtKeySpec(k.modulus, k.publicExponent, k.privateExponent, k.prime1, k.prime2, k.exponent1, k.exponent2, k.coefficient)
        val key = KeyFactory.getInstance("RSA", bc).generatePrivate(spec)
        val name = digest.replace("-", "")
        val s = if (pss) {
            val size = bcDigest(digest)?.digestSize ?: return null
            Signature.getInstance("RSASSA-PSS", bc).apply { setParameter(java.security.spec.PSSParameterSpec(digest, "MGF1", java.security.spec.MGF1ParameterSpec(digest), size, 1)) }
        } else Signature.getInstance(name + "withRSA", bc)
        s.initSign(key)
        s.update(message)
        return s.sign()
    }

    private fun fixed(v: BigInteger, size: Int): ByteArray {
        val b = v.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        require(b.size <= size) { "Signature value too long" }
        return ByteArray(size - b.size) + b
    }

    override fun ecUncompress(curve: String, point: ByteArray): ByteArray? {
        val x9 = curve(curve) ?: return null
        return x9.curve.decodePoint(point).getEncoded(false)
    }

    private val secp256k1 by lazy { CustomNamedCurves.getByName("secp256k1") }

    override fun secp256k1Recover(hash: ByteArray, signature: ByteArray): ByteArray? {
        if (hash.size != 32 || signature.size != 65) return ByteArray(0)
        val v = signature[64].toInt() and 0xFF
        val recId = when (v) {
            27, 28 -> v - 27
            0, 1 -> v
            else -> return ByteArray(0)
        }
        val n = secp256k1.n
        val r = unsigned(signature.copyOfRange(0, 32))
        val s = unsigned(signature.copyOfRange(32, 64))
        if (r.signum() == 0 || r >= n || s.signum() == 0 || s >= n) return ByteArray(0)
        return runCatching {
            // R is the point with x = r and the parity recId names; Q = r^-1 (sR - eG) (SEC 1 4.1.6).
            val x = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, r)
            val rPoint = secp256k1.curve.decodePoint(byteArrayOf((0x02 + (recId and 1)).toByte()) + x)
            val rInv = r.modInverse(n)
            val q = ECAlgorithms.sumOfTwoMultiplies(
                secp256k1.g, unsigned(hash).negate().mod(n).multiply(rInv).mod(n), rPoint, s.multiply(rInv).mod(n),
            ).normalize()
            if (q.isInfinity) ByteArray(0) else q.getEncoded(false)
        }.getOrDefault(ByteArray(0))
    }

    override fun blockCipher(cipher: String, mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray? {
        if (cipher.uppercase() == "RC2") return rc2(mode.uppercase(), encrypt, key, iv, data)
        if (cipher.uppercase() == "SM4") return sm4(mode.uppercase(), encrypt, key, iv, data)
        val (algorithm, k) = when (cipher.uppercase()) {
            "AES" -> "AES" to key
            // A two-key 3DES key (K1 K2) is used as K1 K2 K1.
            "DESEDE" -> "DESede" to (if (key.size == 16) key + key.copyOfRange(0, 8) else key)
            else -> return null
        }
        val m = mode.uppercase()
        if (m == "KW") {
            if (algorithm != "AES") return null
            val engine = org.bouncycastle.crypto.engines.RFC3394WrapEngine(org.bouncycastle.crypto.engines.AESEngine.newInstance())
            engine.init(encrypt, org.bouncycastle.crypto.params.KeyParameter(k))
            return if (encrypt) engine.wrap(data, 0, data.size) else engine.unwrap(data, 0, data.size)
        }
        if (m != "CBC" && m != "ECB") return null
        val c = Cipher.getInstance("$algorithm/$m/NoPadding")
        val op = if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE
        if (m == "CBC") c.init(op, SecretKeySpec(k, algorithm), IvParameterSpec(iv ?: return null)) else c.init(op, SecretKeySpec(k, algorithm))
        return c.doFinal(data)
    }

    /** SM4 (GB/T 32907) in CBC or ECB without padding, through Bouncy Castle (the JDK has no SM4). */
    private fun sm4(mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray? {
        if (key.size != 16 || data.size % 16 != 0) return null
        val engine = org.bouncycastle.crypto.engines.SM4Engine()
        val params = org.bouncycastle.crypto.params.KeyParameter(key)
        val c: org.bouncycastle.crypto.BlockCipher = when (mode) {
            "CBC" -> org.bouncycastle.crypto.modes.CBCBlockCipher.newInstance(engine).also {
                it.init(encrypt, org.bouncycastle.crypto.params.ParametersWithIV(params, iv ?: return null))
            }
            "ECB" -> engine.also { it.init(encrypt, params) }
            else -> return null
        }
        val out = ByteArray(data.size)
        var i = 0
        while (i < data.size) { c.processBlock(data, i, out, i); i += 16 }
        return out
    }

    /** RC2 (RFC 2268) with the effective key size of the key itself, as PKCS #12 uses it. */
    private fun rc2(mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray? {
        if (key.isEmpty() || key.size > 128 || data.size % 8 != 0) return null
        val engine = org.bouncycastle.crypto.engines.RC2Engine()
        val params = org.bouncycastle.crypto.params.RC2Parameters(key, key.size * 8)
        val c: org.bouncycastle.crypto.BlockCipher = when (mode) {
            "CBC" -> org.bouncycastle.crypto.modes.CBCBlockCipher.newInstance(engine).also {
                it.init(encrypt, org.bouncycastle.crypto.params.ParametersWithIV(params, iv ?: return null))
            }
            "ECB" -> engine.also { it.init(encrypt, params) }
            else -> return null
        }
        val out = ByteArray(data.size)
        var i = 0
        while (i < data.size) { c.processBlock(data, i, out, i); i += 8 }
        return out
    }
}
