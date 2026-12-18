package diw.wallet.core.pki

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.crypto.CurveOids
import diw.wallet.core.x509.Der

/** Digest algorithms by OID (RFC 3279, RFC 5754, NIST CSOR, GM/T 0006). */
object Digests {
    const val SHA1 = "1.3.14.3.2.26"
    const val SHA256 = "2.16.840.1.101.3.4.2.1"
    const val SHA384 = "2.16.840.1.101.3.4.2.2"
    const val SHA512 = "2.16.840.1.101.3.4.2.3"
    const val SHA224 = "2.16.840.1.101.3.4.2.4"
    const val SHA3_224 = "2.16.840.1.101.3.4.2.7"
    const val SHA3_256 = "2.16.840.1.101.3.4.2.8"
    const val SHA3_384 = "2.16.840.1.101.3.4.2.9"
    const val SHA3_512 = "2.16.840.1.101.3.4.2.10"
    const val MD5 = "1.2.840.113549.2.5"
    const val SM3 = "1.2.156.10197.1.401"

    /** The display name of a digest OID (the OID itself when unknown). */
    fun name(oid: String): String = when (oid) {
        SHA1 -> "SHA-1"
        SHA256 -> "SHA-256"
        SHA384 -> "SHA-384"
        SHA512 -> "SHA-512"
        SHA224 -> "SHA-224"
        SHA3_224 -> "SHA3-224"
        SHA3_256 -> "SHA3-256"
        SHA3_384 -> "SHA3-384"
        SHA3_512 -> "SHA3-512"
        MD5 -> "MD5"
        SM3 -> "SM3"
        else -> oid
    }

    fun supported(oid: String): Boolean = name(oid) != oid

    /** The digest of [data] by OID through the crypto chain; null for an unknown algorithm or one no backend has. */
    fun digest(oid: String, data: ByteArray): ByteArray? = if (supported(oid)) CryptoChain.digestOrNull(name(oid), data) else null

    fun size(oid: String): Int? = when (oid) {
        MD5 -> 16
        SHA1 -> 20
        SHA224, SHA3_224 -> 28
        SHA256, SHA3_256, SM3 -> 32
        SHA384, SHA3_384 -> 48
        SHA512, SHA3_512 -> 64
        else -> null
    }
}

/**
 * Signature verification on every platform through the crypto chain ([CryptoChain]: the Rust library, then the
 * maintained Kotlin libraries, then the JVM providers): RSA PKCS#1 v1.5 and RSASSA-PSS (RFC 8017), ECDSA over the
 * NIST, secp256k1 and Brainpool curves (SEC 1, RFC 5639), SM2 (GB/T 32918.2) and Ed25519 (RFC 8032, RFC 8419). This
 * object only reads the DER structures (SubjectPublicKeyInfo, AlgorithmIdentifier, signature encodings) and picks the
 * primitive.
 */
object Signatures {
    const val RSA = "1.2.840.113549.1.1.1"
    const val RSA_PSS = "1.2.840.113549.1.1.10"
    const val EC_PUBLIC_KEY = "1.2.840.10045.2.1"
    const val SM2_KEY = "1.2.156.10197.1.301"
    const val SM2_SIGN = "1.2.156.10197.1.301.1"
    const val SM2_SM3 = "1.2.156.10197.1.501"
    const val ED25519 = "1.3.101.112"

    /** The digest an algorithm OID names by itself (sha256WithRSAEncryption and so on); null when it names none. */
    fun impliedDigest(oid: String): String? = when (oid) {
        "1.2.840.113549.1.1.4" -> Digests.MD5
        "1.2.840.113549.1.1.5", "1.3.14.3.2.29", "1.2.840.10045.4.1" -> Digests.SHA1
        "1.2.840.113549.1.1.14", "1.2.840.10045.4.3.1" -> Digests.SHA224
        "1.2.840.113549.1.1.11", "1.2.840.10045.4.3.2" -> Digests.SHA256
        "1.2.840.113549.1.1.12", "1.2.840.10045.4.3.3" -> Digests.SHA384
        "1.2.840.113549.1.1.13", "1.2.840.10045.4.3.4" -> Digests.SHA512
        "2.16.840.1.101.3.4.3.13", "2.16.840.1.101.3.4.3.9" -> Digests.SHA3_224
        "2.16.840.1.101.3.4.3.14", "2.16.840.1.101.3.4.3.10" -> Digests.SHA3_256
        "2.16.840.1.101.3.4.3.15", "2.16.840.1.101.3.4.3.11" -> Digests.SHA3_384
        "2.16.840.1.101.3.4.3.16", "2.16.840.1.101.3.4.3.12" -> Digests.SHA3_512
        SM2_SM3 -> Digests.SM3
        else -> null
    }

    private enum class Scheme { RSA, PSS, ECDSA, SM2, ED25519 }

    private fun scheme(oid: String): Scheme? = when (oid) {
        RSA, "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.3.14.3.2.29", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12",
        "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.14", "2.16.840.1.101.3.4.3.13", "2.16.840.1.101.3.4.3.14",
        "2.16.840.1.101.3.4.3.15", "2.16.840.1.101.3.4.3.16" -> Scheme.RSA
        RSA_PSS -> Scheme.PSS
        EC_PUBLIC_KEY, "1.2.840.10045.4.1", "1.2.840.10045.4.3.1", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3",
        "1.2.840.10045.4.3.4", "2.16.840.1.101.3.4.3.9", "2.16.840.1.101.3.4.3.10", "2.16.840.1.101.3.4.3.11",
        "2.16.840.1.101.3.4.3.12" -> Scheme.ECDSA
        SM2_KEY, SM2_SIGN, SM2_SM3 -> Scheme.SM2
        ED25519 -> Scheme.ED25519
        else -> null
    }

    /** A public key read from a SubjectPublicKeyInfo. */
    sealed class Key {
        /** [modulus] and [exponent] are unsigned big-endian without leading zero octets. */
        class Rsa(val modulus: ByteArray, val exponent: ByteArray, val bits: Int) : Key() {
            constructor(modulus: ByteArray, exponent: ByteArray) : this(strip(modulus), strip(exponent), bitLength(modulus))
        }

        /** [point] is the SEC 1 encoding on the named curve [curveOid]. */
        class Ec(val curveOid: String, val point: ByteArray) : Key() {
            val sm2: Boolean get() = curveOid == SM2_KEY
            val size: Int get() = CurveOids.size(curveOid) ?: 0
        }

        class Ed25519(val publicKey: ByteArray) : Key()

        class Other(val algorithm: String) : Key()
    }

    private val CURVES = setOf(
        CurveOids.P256, CurveOids.P384, CurveOids.P521, CurveOids.SECP256K1, CurveOids.BRAINPOOL_P256R1,
        CurveOids.BRAINPOOL_P384R1, CurveOids.BRAINPOOL_P512R1, CurveOids.SM2,
    )

    internal fun strip(b: ByteArray): ByteArray {
        var i = 0
        while (i < b.size - 1 && b[i].toInt() == 0) i++
        return if (i == 0) b else b.copyOfRange(i, b.size)
    }

    /** The bit length of an unsigned big-endian number. */
    fun bitLength(b: ByteArray): Int {
        val s = strip(b)
        if (s.isEmpty() || (s.size == 1 && s[0].toInt() == 0)) return 0
        return (s.size - 1) * 8 + (32 - (s[0].toInt() and 0xFF).countLeadingZeroBits())
    }

    /** The key of a DER SubjectPublicKeyInfo. */
    fun key(spki: ByteArray): Key {
        val parts = Der.parse(spki).children()
        val alg = parts[0].children()
        val oid = alg[0].oid()
        val bits = parts[1].bitStringBytes()
        return when (oid) {
            RSA, RSA_PSS -> {
                val rsa = Der.parse(bits).children()
                Key.Rsa(rsa[0].content, rsa[1].content)
            }
            EC_PUBLIC_KEY, SM2_KEY -> {
                val curveOid = alg.getOrNull(1)?.takeIf { it.isUniversal(Der.OID) }?.oid() ?: if (oid == SM2_KEY) SM2_KEY else return Key.Other(oid)
                if (curveOid !in CURVES) return Key.Other("$oid $curveOid")
                val size = CurveOids.size(curveOid)!!
                val valid = when (bits.firstOrNull()?.toInt()) {
                    4 -> bits.size == 1 + 2 * size
                    2, 3 -> bits.size == 1 + size
                    else -> false
                }
                require(valid) { "Invalid EC point encoding" }
                Key.Ec(curveOid, bits)
            }
            ED25519 -> {
                require(bits.size == 32) { "Invalid Ed25519 key" }
                Key.Ed25519(bits)
            }
            else -> Key.Other(oid)
        }
    }

    /** Whether [algorithm] (a DER AlgorithmIdentifier) with this key type can be checked here. */
    fun supported(spki: ByteArray, algorithm: ByteArray): Boolean = runCatching {
        val oid = Der.parse(algorithm).children()[0].oid()
        scheme(oid) != null && key(spki) !is Key.Other
    }.getOrDefault(false)

    /**
     * Verifies [signature] over [data]. [digestOid] is the digest for algorithms that do not name one (CMS
     * rsaEncryption and ecPublicKey with the SignerInfo digestAlgorithm). True or false for a checked signature;
     * null when the algorithm, curve or digest is not supported by any backend.
     */
    fun verify(spki: ByteArray, algorithm: ByteArray, data: ByteArray, signature: ByteArray, digestOid: String? = null): Boolean? {
        val alg = Der.parse(algorithm).children()
        val oid = alg[0].oid()
        val sch = scheme(oid) ?: return null
        val key = runCatching { key(spki) }.getOrElse { return false }
        if (key is Key.Other) return null
        if (sch == Scheme.ED25519) {
            if (key !is Key.Ed25519) return false
            return CryptoChain.ed25519Verify(key.publicKey, data, signature)
        }
        if (sch == Scheme.SM2 || (sch == Scheme.ECDSA && key is Key.Ec && key.sm2 && (impliedDigest(oid) ?: digestOid) == Digests.SM3)) {
            if (key !is Key.Ec) return false
            return sm2Verify(key, data, signature, SM2_DEFAULT_ID)
        }
        if (sch == Scheme.PSS) {
            if (key !is Key.Rsa) return false
            val params = runCatching { PssParams.of(alg.getOrNull(1)) }.getOrElse { return false }
            val hash = Digests.digest(params.hash, data) ?: return null
            return pssVerify(key, data, hash, signature, params)
        }
        val d = impliedDigest(oid) ?: digestOid ?: return null
        val hash = Digests.digest(d, data) ?: return null
        return verifyHash(key, sch, d, data, hash, signature)
    }

    /**
     * Verifies [signature] over an already computed [hash] made with [digestOid]. SM2 and Ed25519 need the message
     * itself and are not supported here (null).
     */
    fun verifyDigest(spki: ByteArray, algorithm: ByteArray, digestOid: String, hash: ByteArray, signature: ByteArray): Boolean? {
        val alg = Der.parse(algorithm).children()
        val oid = alg[0].oid()
        val sch = scheme(oid) ?: return null
        if (sch == Scheme.SM2 || sch == Scheme.ED25519) return null
        val key = runCatching { key(spki) }.getOrElse { return false }
        if (key is Key.Other || key is Key.Ed25519) return null
        if (key is Key.Ec && key.sm2 && digestOid == Digests.SM3) return null
        if (sch == Scheme.PSS) {
            if (key !is Key.Rsa) return false
            val params = runCatching { PssParams.of(alg.getOrNull(1)) }.getOrElse { return false }
            if (params.hash != digestOid) return false
            return pssVerify(key, null, hash, signature, params)
        }
        impliedDigest(oid)?.let { if (it != digestOid) return false }
        return verifyHash(key, sch, digestOid, null, hash, signature)
    }

    private fun verifyHash(key: Key, scheme: Scheme, digestOid: String, message: ByteArray?, hash: ByteArray, signature: ByteArray): Boolean? = when (scheme) {
        Scheme.RSA -> if (key is Key.Rsa) pkcs1Verify(key, digestOid, message, hash, signature) else false
        Scheme.ECDSA -> if (key is Key.Ec) ecdsaVerify(key, hash, signature) else false
        else -> false
    }

    /** RSA PKCS#1 v1.5 verification of [hash] for a key given by its numbers (OpenPGP keys are not SPKI); null when no backend answers. */
    internal fun verifyRsaPkcs1(key: Key.Rsa, digestOid: String, hash: ByteArray, signature: ByteArray): Boolean? =
        pkcs1Verify(key, digestOid, null, hash, signature)

    /** EMSA-PKCS1-v1_5 (RFC 8017 9.2); the DigestInfo NULL parameter may be absent. */
    private fun pkcs1Verify(key: Key.Rsa, digestOid: String, message: ByteArray?, hash: ByteArray, signature: ByteArray): Boolean? {
        if (!Digests.supported(digestOid)) return null
        return CryptoChain.rsaPkcs1Verify(key.modulus, key.exponent, Digests.name(digestOid), message, hash, signature)
    }

    /** RSASSA-PSS parameters (RFC 4055 3.1) with their defaults: SHA-1, MGF1 with SHA-1, salt 20, trailer 1. */
    class PssParams(val hash: String, val mgfHash: String, val saltLength: Int, val trailer: Int) {
        companion object {
            fun of(params: Der?): PssParams {
                var hash = Digests.SHA1
                var mgf = Digests.SHA1
                var salt = 20
                var trailer = 1
                if (params != null && params.isUniversal(Der.SEQUENCE)) {
                    for (p in params.children()) {
                        when {
                            p.isContext(0) -> hash = p.inner().children()[0].oid()
                            p.isContext(1) -> {
                                val m = p.inner().children()
                                require(m[0].oid() == "1.2.840.113549.1.1.8") { "Unknown mask generation function" }
                                mgf = m[1].children()[0].oid()
                            }
                            p.isContext(2) -> salt = p.inner().long().toInt()
                            p.isContext(3) -> trailer = p.inner().long().toInt()
                        }
                    }
                }
                require(trailer == 1) { "Unknown PSS trailer" }
                require(salt >= 0) { "Negative PSS salt length" }
                return PssParams(hash, mgf, salt, trailer)
            }
        }
    }

    /** EMSA-PSS-VERIFY (RFC 8017 9.1.2). */
    private fun pssVerify(key: Key.Rsa, message: ByteArray?, mHash: ByteArray, signature: ByteArray, params: PssParams): Boolean? {
        if (!Digests.supported(params.hash) || !Digests.supported(params.mgfHash)) return null
        if (Digests.size(params.hash) != mHash.size) return false
        return CryptoChain.rsaPssVerify(
            key.modulus, key.exponent, Digests.name(params.hash), Digests.name(params.mgfHash), params.saltLength,
            message, mHash, signature,
        )
    }

    /** The raw r || s of an ECDSA or SM2 signature: DER Ecdsa-Sig-Value, or already raw (some PDF signers). */
    private fun rawSignature(size: Int, signature: ByteArray): ByteArray? {
        val parsed = runCatching { Der.parse(signature).children() }.getOrNull()
        if (parsed != null && parsed.size == 2 && parsed.all { it.isUniversal(Der.INTEGER) }) {
            val out = ByteArray(2 * size)
            for ((i, v) in parsed.withIndex()) {
                var c = v.content
                if (c.isNotEmpty() && c[0] < 0) return null
                var start = 0
                while (start < c.size - 1 && c[start].toInt() == 0) start++
                c = c.copyOfRange(start, c.size)
                if (c.size > size) return null
                c.copyInto(out, i * size + size - c.size)
            }
            return out
        }
        return if (signature.size == 2 * size) signature else null
    }

    private fun ecdsaVerify(key: Key.Ec, hash: ByteArray, signature: ByteArray): Boolean? {
        val raw = rawSignature(key.size, signature) ?: return false
        if (raw.all { it.toInt() == 0 }) return false
        return CryptoChain.ecdsaVerify(key.curveOid, key.point, hash, raw)
    }

    /** The default SM2 user identity, "1234567812345678" (GB/T 35276). */
    val SM2_DEFAULT_ID = "1234567812345678".encodeToByteArray()

    /** SM2 verification (GB/T 32918.2 7.1) of [message]; null when no backend offers SM2. */
    fun sm2Verify(key: Key.Ec, message: ByteArray, signature: ByteArray, id: ByteArray = SM2_DEFAULT_ID): Boolean? {
        if (!key.sm2) return false
        val raw = rawSignature(key.size, signature) ?: return false
        return CryptoChain.sm2Verify(key.point, id, message, raw)
    }
}
