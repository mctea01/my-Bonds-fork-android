package diw.wallet.core.pki

import diw.wallet.core.crypto.BigNat
import diw.wallet.core.crypto.Hashes
import diw.wallet.core.crypto.PrimeField
import diw.wallet.core.crypto.WeierstrassCurve
import diw.wallet.core.document.DocCrypto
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

    /** The digest of [data] by OID; null for an unknown algorithm. */
    fun digest(oid: String, data: ByteArray): ByteArray? = when (oid) {
        SHA3_224 -> Hashes.sha3(224, data)
        SHA3_256 -> Hashes.sha3(256, data)
        SHA3_384 -> Hashes.sha3(384, data)
        SHA3_512 -> Hashes.sha3(512, data)
        SM3 -> Hashes.sm3(data)
        SHA1, SHA256, SHA384, SHA512, SHA224, MD5 -> DocCrypto.digest(name(oid), data)
        else -> null
    }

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
 * Signature verification in pure Kotlin for every platform: RSA PKCS#1 v1.5 and RSASSA-PSS (RFC 8017), ECDSA over
 * the NIST, secp256k1 and Brainpool curves (SEC 1, RFC 5639) and SM2 (GB/T 32918.2). Keys are DER
 * SubjectPublicKeyInfo; algorithms are DER AlgorithmIdentifiers. Only public values are handled, so nothing needs to
 * run in constant time.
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

    private enum class Scheme { RSA, PSS, ECDSA, SM2 }

    private fun scheme(oid: String): Scheme? = when (oid) {
        RSA, "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.3.14.3.2.29", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12",
        "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.14", "2.16.840.1.101.3.4.3.13", "2.16.840.1.101.3.4.3.14",
        "2.16.840.1.101.3.4.3.15", "2.16.840.1.101.3.4.3.16" -> Scheme.RSA
        RSA_PSS -> Scheme.PSS
        EC_PUBLIC_KEY, "1.2.840.10045.4.1", "1.2.840.10045.4.3.1", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3",
        "1.2.840.10045.4.3.4", "2.16.840.1.101.3.4.3.9", "2.16.840.1.101.3.4.3.10", "2.16.840.1.101.3.4.3.11",
        "2.16.840.1.101.3.4.3.12" -> Scheme.ECDSA
        SM2_KEY, SM2_SIGN, SM2_SM3 -> Scheme.SM2
        else -> null
    }

    /** A public key read from a SubjectPublicKeyInfo. */
    sealed class Key {
        class Rsa(val n: BigNat, val e: BigNat, val bits: Int) : Key()
        class Ec(val curve: WeierstrassCurve, val curveOid: String, val point: WeierstrassCurve.Point) : Key() {
            val sm2: Boolean get() = curve === WeierstrassCurve.SM2P256V1
        }
        class Other(val algorithm: String) : Key()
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
                val n = BigNat.of(rsa[0].content)
                Key.Rsa(n, BigNat.of(rsa[1].content), n.bitLength())
            }
            EC_PUBLIC_KEY, SM2_KEY -> {
                val curveOid = alg.getOrNull(1)?.takeIf { it.isUniversal(Der.OID) }?.oid() ?: if (oid == SM2_KEY) SM2_KEY else return Key.Other(oid)
                val curve = WeierstrassCurve.byOid(curveOid) ?: return Key.Other("$oid $curveOid")
                val point = curve.decode(bits) ?: throw IllegalArgumentException("EC point not on the curve")
                Key.Ec(curve, curveOid, point)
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
     * null when the algorithm, curve or digest is not supported.
     */
    fun verify(spki: ByteArray, algorithm: ByteArray, data: ByteArray, signature: ByteArray, digestOid: String? = null): Boolean? {
        val alg = Der.parse(algorithm).children()
        val oid = alg[0].oid()
        val sch = scheme(oid) ?: return null
        val key = runCatching { key(spki) }.getOrElse { return false }
        if (key is Key.Other) return null
        if (sch == Scheme.SM2 || (sch == Scheme.ECDSA && key is Key.Ec && key.sm2 && (impliedDigest(oid) ?: digestOid) == Digests.SM3)) {
            if (key !is Key.Ec) return false
            return sm2Verify(key, data, signature, SM2_DEFAULT_ID)
        }
        if (sch == Scheme.PSS) {
            if (key !is Key.Rsa) return false
            val params = runCatching { PssParams.of(alg.getOrNull(1)) }.getOrElse { return false }
            val hash = Digests.digest(params.hash, data) ?: return null
            return pssVerify(key, hash, signature, params)
        }
        val d = impliedDigest(oid) ?: digestOid ?: return null
        val hash = Digests.digest(d, data) ?: return null
        return verifyHash(key, sch, d, hash, signature)
    }

    /**
     * Verifies [signature] over an already computed [hash] made with [digestOid]. SM2 needs the message itself and
     * is not supported here (null).
     */
    fun verifyDigest(spki: ByteArray, algorithm: ByteArray, digestOid: String, hash: ByteArray, signature: ByteArray): Boolean? {
        val alg = Der.parse(algorithm).children()
        val oid = alg[0].oid()
        val sch = scheme(oid) ?: return null
        if (sch == Scheme.SM2) return null
        val key = runCatching { key(spki) }.getOrElse { return false }
        if (key is Key.Other) return null
        if (key is Key.Ec && key.sm2 && digestOid == Digests.SM3) return null
        if (sch == Scheme.PSS) {
            if (key !is Key.Rsa) return false
            val params = runCatching { PssParams.of(alg.getOrNull(1)) }.getOrElse { return false }
            if (params.hash != digestOid) return false
            return pssVerify(key, hash, signature, params)
        }
        impliedDigest(oid)?.let { if (it != digestOid) return false }
        return verifyHash(key, sch, digestOid, hash, signature)
    }

    private fun verifyHash(key: Key, scheme: Scheme, digestOid: String, hash: ByteArray, signature: ByteArray): Boolean = when (scheme) {
        Scheme.RSA -> key is Key.Rsa && pkcs1Verify(key, digestOid, hash, signature)
        Scheme.ECDSA -> key is Key.Ec && ecdsaVerify(key, hash, signature)
        else -> false
    }

    /** s^e mod n as exactly k bytes, or null when the signature is out of range. */
    private fun rsaPublic(key: Key.Rsa, signature: ByteArray): ByteArray? {
        val k = (key.bits + 7) / 8
        if (signature.size > k + 1 || signature.isEmpty()) return null
        val s = BigNat.of(signature)
        if (s >= key.n || !key.n.testBit(0)) return null
        return PrimeField(key.n).pow(s, key.e).toBytes(k)
    }

    /** RSA PKCS#1 v1.5 verification of [hash] for a key given by its numbers (OpenPGP keys are not SPKI). */
    internal fun verifyRsaPkcs1(key: Key.Rsa, digestOid: String, hash: ByteArray, signature: ByteArray): Boolean =
        pkcs1Verify(key, digestOid, hash, signature)

    /** EMSA-PKCS1-v1_5 (RFC 8017 9.2): 00 01 FF..FF 00 DigestInfo; the DigestInfo NULL parameter may be absent. */
    private fun pkcs1Verify(key: Key.Rsa, digestOid: String, hash: ByteArray, signature: ByteArray): Boolean {
        val em = rsaPublic(key, signature) ?: return false
        if (em.size < 11 || em[0].toInt() != 0 || em[1].toInt() != 1) return false
        var i = 2
        while (i < em.size && em[i] == 0xFF.toByte()) i++
        if (i - 2 < 8 || i >= em.size || em[i].toInt() != 0) return false
        val info = runCatching { Der.parse(em.copyOfRange(i + 1, em.size)).children() }.getOrElse { return false }
        if (info.size != 2) return false
        val alg = runCatching { info[0].children() }.getOrElse { return false }
        val oid = runCatching { alg[0].oid() }.getOrElse { return false }
        if (oid != digestOid) return false
        if (alg.size > 2 || (alg.size == 2 && !alg[1].isUniversal(Der.NULL))) return false
        return info[1].isUniversal(Der.OCTET_STRING) && info[1].content.contentEquals(hash)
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
                return PssParams(hash, mgf, salt, trailer)
            }
        }
    }

    private fun mgf1(hashOid: String, seed: ByteArray, length: Int): ByteArray {
        val out = ByteSinkLite(length)
        var counter = 0
        while (out.size < length) {
            val c = byteArrayOf((counter ushr 24).toByte(), (counter ushr 16).toByte(), (counter ushr 8).toByte(), counter.toByte())
            out.add(Digests.digest(hashOid, seed + c)!!)
            counter++
        }
        return out.bytes()
    }

    private class ByteSinkLite(private val length: Int) {
        private val buf = ByteArray(length)
        var size = 0
            private set
        fun add(b: ByteArray) {
            val n = minOf(b.size, length - size)
            b.copyInto(buf, size, 0, n)
            size += n
        }
        fun bytes() = buf
    }

    /** EMSA-PSS-VERIFY (RFC 8017 9.1.2). */
    private fun pssVerify(key: Key.Rsa, mHash: ByteArray, signature: ByteArray, params: PssParams): Boolean {
        val hLen = Digests.size(params.hash) ?: return false
        if (mHash.size != hLen || Digests.size(params.mgfHash) == null) return false
        val m = rsaPublic(key, signature) ?: return false
        val emBits = key.bits - 1
        val emLen = (emBits + 7) / 8
        // m has k bytes; when emBits is a multiple of 8 the leading byte must be zero and EM is the rest.
        if (m.size > emLen) { for (i in 0 until m.size - emLen) if (m[i].toInt() != 0) return false }
        val em = m.copyOfRange(m.size - emLen, m.size)
        val sLen = params.saltLength
        if (emLen < hLen + sLen + 2) return false
        if (em[emLen - 1] != 0xBC.toByte()) return false
        val maskedDb = em.copyOfRange(0, emLen - hLen - 1)
        val h = em.copyOfRange(emLen - hLen - 1, emLen - 1)
        val zeroBits = 8 * emLen - emBits
        if (zeroBits > 0 && (maskedDb[0].toInt() and 0xFF) ushr (8 - zeroBits) != 0) return false
        val dbMask = mgf1(params.mgfHash, h, maskedDb.size)
        val db = ByteArray(maskedDb.size) { (maskedDb[it].toInt() xor dbMask[it].toInt()).toByte() }
        if (zeroBits > 0) db[0] = (db[0].toInt() and (0xFF ushr zeroBits)).toByte()
        val psLen = emLen - hLen - sLen - 2
        for (i in 0 until psLen) if (db[i].toInt() != 0) return false
        if (db[psLen].toInt() != 1) return false
        val salt = db.copyOfRange(db.size - sLen, db.size)
        val mPrime = ByteArray(8) + mHash + salt
        val h2 = Digests.digest(params.hash, mPrime) ?: return false
        return h2.contentEquals(h)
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

    private fun ecdsaVerify(key: Key.Ec, hash: ByteArray, signature: ByteArray): Boolean {
        val raw = rawSignature(key.curve.size, signature) ?: return false
        return key.curve.verify(key.point, hash, raw)
    }

    /** The default SM2 user identity, "1234567812345678" (GB/T 35276). */
    val SM2_DEFAULT_ID = "1234567812345678".encodeToByteArray()

    /** SM2 verification (GB/T 32918.2 7.1): e = SM3(Z || M), R = (e + x1) mod n with (x1, y1) = s G + (r + s) P. */
    fun sm2Verify(key: Key.Ec, message: ByteArray, signature: ByteArray, id: ByteArray = SM2_DEFAULT_ID): Boolean {
        val c = key.curve
        val raw = rawSignature(c.size, signature) ?: return false
        val r = BigNat.of(raw.copyOfRange(0, c.size))
        val s = BigNat.of(raw.copyOfRange(c.size, raw.size))
        if (r.isZero || s.isZero || r >= c.n || s >= c.n) return false
        val entl = id.size * 8
        val z = Hashes.sm3(
            byteArrayOf((entl ushr 8).toByte(), entl.toByte()) + id + c.a.toBytes(c.size) + c.b.toBytes(c.size) +
                c.g.x.toBytes(c.size) + c.g.y.toBytes(c.size) + key.point.x.toBytes(c.size) + key.point.y.toBytes(c.size),
        )
        val e = BigNat.of(Hashes.sm3(z + message)) % c.n
        val t = c.order.add(r, s)
        if (t.isZero) return false
        val pt = c.sumOfTwoMultiplies(c.g, s, key.point, t) ?: return false
        return c.order.add(e, pt.x % c.n) == r
    }
}
