package diw.wallet.core.document.sign

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.crypto.CurveOids
import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Ber
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.DerWriter
import diw.wallet.core.pki.Names
import diw.wallet.core.pki.Signatures
import diw.wallet.core.x509.Der
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * PKCS #12 key files (RFC 7292) read and written by the common code: the MAC (PKCS #12 key derivation or PBMAC1,
 * RFC 9579), PBES2 with PBKDF2 (AES-CBC, triple DES) and the PKCS #12 PBE schemes of older files (triple DES, RC2,
 * RC4), key bags with RSA, EC (P-256, P-384, P-521) and SM2 keys, and certificate bags. Ciphers and digests come from
 * the crypto chain; HMAC, PBKDF2 and the PKCS #12 key derivation are the standard constructions over its digests.
 */
object Pkcs12 {
    private const val DATA = "1.2.840.113549.1.7.1"
    private const val ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
    private const val KEY_BAG = "1.2.840.113549.1.12.10.1.1"
    private const val SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
    private const val CERT_BAG = "1.2.840.113549.1.12.10.1.3"
    private const val SAFE_CONTENTS_BAG = "1.2.840.113549.1.12.10.1.6"
    private const val X509_CERTIFICATE = "1.2.840.113549.1.9.22.1"
    private const val FRIENDLY_NAME = "1.2.840.113549.1.9.20"
    private const val LOCAL_KEY_ID = "1.2.840.113549.1.9.21"
    private const val PBES2 = "1.2.840.113549.1.5.13"
    private const val PBKDF2 = "1.2.840.113549.1.5.12"
    private const val PBMAC1 = "1.2.840.113549.1.5.14"
    private const val AES128_CBC = "2.16.840.1.101.3.4.1.2"
    private const val AES192_CBC = "2.16.840.1.101.3.4.1.22"
    private const val AES256_CBC = "2.16.840.1.101.3.4.1.42"
    private const val DES_EDE3_CBC = "1.2.840.113549.3.7"
    private const val SM4_CBC = "1.2.156.10197.1.104.2"
    /** ML-DSA-44, 65 and 87 (RFC 9881) by OID. */
    internal val ML_DSA = mapOf("2.16.840.1.101.3.4.3.17" to 44, "2.16.840.1.101.3.4.3.18" to 65, "2.16.840.1.101.3.4.3.19" to 87)
    private const val RSA = "1.2.840.113549.1.1.1"
    private const val EC = "1.2.840.10045.2.1"
    private const val SHA256 = "2.16.840.1.101.3.4.2.1"
    private const val HMAC_SHA256 = "1.2.840.113549.2.9"
    private const val SM3_WITH_SM2 = "1.2.156.10197.1.501"
    private const val ITERATIONS = 10_000

    /** HMAC algorithm OIDs (RFC 8018 B.1) and the PKCS #12 MAC digests, by digest name. */
    private val HMACS = mapOf(
        "1.2.840.113549.2.7" to "SHA-1", "1.2.840.113549.2.8" to "SHA-224", HMAC_SHA256 to "SHA-256",
        "1.2.840.113549.2.10" to "SHA-384", "1.2.840.113549.2.11" to "SHA-512", "1.2.156.10197.1.401.3.1" to "SM3",
        "2.16.840.1.101.3.4.2.13" to "SHA3-224", "2.16.840.1.101.3.4.2.14" to "SHA3-256",
        "2.16.840.1.101.3.4.2.15" to "SHA3-384", "2.16.840.1.101.3.4.2.16" to "SHA3-512",
    )
    private val DIGESTS = mapOf(
        "1.3.14.3.2.26" to "SHA-1", "2.16.840.1.101.3.4.2.4" to "SHA-224", SHA256 to "SHA-256",
        "2.16.840.1.101.3.4.2.2" to "SHA-384", "2.16.840.1.101.3.4.2.3" to "SHA-512", "1.2.156.10197.1.401" to "SM3",
    )

    /** A private key from a key bag: RSA (its PKCS #1 RSAPrivateKey) or EC and SM2 (curve and scalar). */
    sealed class PrivateKey {
        class Rsa(val pkcs1: ByteArray) : PrivateKey()
        class Ec(val curveOid: String, val scalar: ByteArray) : PrivateKey()
        /** ML-DSA (FIPS 204) for parameter set [level], by its 32-byte seed; it signs only COSE signatures. */
        class MlDsa(val level: Int, val seed: ByteArray) : PrivateKey()
    }

    /** What a PKCS #12 file holds: the key and its certificate chain, signer certificate first. */
    class Contents(val key: PrivateKey, val chain: List<ByteArray>)

    /** A signer over the key of [p12]; every signature is checked against the certificate. */
    fun signer(p12: ByteArray, password: String): DocumentSigner {
        val c = read(p12, password)
        return SoftwareKeySigner(c.key, c.chain, SignerSource.PKCS12)
    }

    /**
     * Reads [p12] with [password]: checks the MAC, decrypts the bags and pairs the key with its certificate (by
     * localKeyId, else by public key). Throws [SigningException] for a wrong password, a file without a key or
     * certificate, and keys this code does not take (Ed25519, ML-DSA given only as an expanded key).
     */
    fun read(p12: ByteArray, password: String): Contents {
        val pfx = try {
            Der.parse(Ber.normalize(p12)).children()
        } catch (e: Exception) {
            throw SigningException(ct("core_p12_open_failed"), e)
        }
        val authSafe = try {
            val ci = pfx[1].children()
            require(ci[0].oid() == DATA) { "AuthenticatedSafe not data" }
            ci[1].inner().also { require(it.isUniversal(Der.OCTET_STRING)) }.content
        } catch (e: Exception) {
            throw SigningException(ct("core_p12_open_failed"), e)
        }
        pfx.getOrNull(2)?.let { if (!macValid(it.children(), authSafe, password)) throw SigningException(ct("core_p12_open_failed")) }

        val bags = ArrayList<Bag>()
        try {
            for (ci in Der.parse(Ber.normalize(authSafe)).children()) {
                val parts = ci.children()
                when (parts[0].oid()) {
                    DATA -> bags += safeContents(parts[1].inner().content, password)
                    ENCRYPTED_DATA -> {
                        val eci = parts[1].inner().children()[1].children()
                        val alg = eci[1]
                        val encrypted = eci.getOrNull(2)?.takeIf { it.isContext(0) }?.let { e -> if (e.constructed) concatOctets(e) else e.content } ?: continue
                        bags += safeContents(decrypt(alg, password, encrypted), password)
                    }
                }
            }
        } catch (e: SigningException) {
            throw e
        } catch (e: Exception) {
            throw SigningException(ct("core_p12_open_failed"), e)
        }
        val keys = bags.filter { it.key != null }
        val certs = bags.filter { it.cert != null }
        if (keys.isEmpty()) throw SigningException(ct("core_p12_no_key"))
        if (certs.isEmpty()) throw SigningException(ct("core_p12_no_cert"))
        for (k in keys) {
            val key = k.key!!
            val leaf = certs.firstOrNull { c -> k.localKeyId != null && c.localKeyId?.contentEquals(k.localKeyId) == true }
                ?: certs.firstOrNull { c -> matches(key, c.cert!!) }
                ?: continue
            val others = certs.filter { it !== leaf }.mapNotNull { Cert.orNull(it.cert!!) }
            return Contents(key, chain(Cert.parse(leaf.cert!!), others))
        }
        throw SigningException(ct("core_p12_no_cert"))
    }

    /** The certificates from [leaf] towards its root, as far as [pool] has them. */
    private fun chain(leaf: Cert, pool: List<Cert>): List<ByteArray> {
        val out = mutableListOf(leaf)
        while (out.size < 10) {
            val last = out.last()
            if (last.selfSigned) break
            val issuer = pool.firstOrNull { it !in out && Names.equal(it.subject, last.issuer) && last.issuedBy(it) } ?: break
            out += issuer
        }
        return out.map { it.der }
    }

    private class Bag(val key: PrivateKey? = null, val cert: ByteArray? = null, val localKeyId: ByteArray? = null)

    private fun safeContents(der: ByteArray, password: String): List<Bag> = Der.parse(Ber.normalize(der)).children().flatMap { bag ->
        val b = bag.children()
        val id = b[0].oid()
        val value = b[1].inner()
        val localKeyId = b.getOrNull(2)?.children()?.firstOrNull { it.children()[0].oid() == LOCAL_KEY_ID }
            ?.children()?.get(1)?.children()?.firstOrNull()?.content
        when (id) {
            KEY_BAG -> listOf(Bag(key = privateKey(value.encoded), localKeyId = localKeyId))
            SHROUDED_KEY_BAG -> {
                val epki = value.children()
                listOf(Bag(key = privateKey(decrypt(epki[0], password, epki[1].content)), localKeyId = localKeyId))
            }
            CERT_BAG -> {
                val cb = value.children()
                if (cb[0].oid() != X509_CERTIFICATE) emptyList()
                else listOf(Bag(cert = cb[1].inner().content, localKeyId = localKeyId))
            }
            SAFE_CONTENTS_BAG -> safeContents(value.encoded, password)
            else -> emptyList()
        }
    }

    private fun concatOctets(e: Der): ByteArray = DerWriter.concat(e.children().map { if (it.constructed) concatOctets(it) else it.content })

    /**
     * The key of a PrivateKeyInfo (RFC 5208, RFC 5958): RSA, EC and SM2 on the curves the signer takes, and ML-DSA
     * with its seed (RFC 9881: the seed alone or with the expanded key).
     */
    private fun privateKey(der: ByteArray): PrivateKey {
        val pki = Der.parse(der).children()
        val alg = pki[1].children()
        val inner = pki[2].content
        return when (alg[0].oid()) {
            RSA -> PrivateKey.Rsa(inner)
            EC, Signatures.SM2_KEY -> {
                val ec = Der.parse(inner).children()
                val curve = alg.getOrNull(1)?.takeIf { it.isUniversal(Der.OID) }?.oid()
                    ?: ec.firstOrNull { it.isContext(0) }?.inner()?.takeIf { it.isUniversal(Der.OID) }?.oid()
                    ?: if (alg[0].oid() == Signatures.SM2_KEY) CurveOids.SM2 else throw SigningException(ct("core_key_curve_unsupported", "-"))
                val size = when (curve) {
                    CurveOids.P256, CurveOids.P384, CurveOids.P521, CurveOids.SM2 -> CurveOids.size(curve)!!
                    else -> throw SigningException(ct("core_key_curve_unsupported", curve))
                }
                val d = Signatures.strip(ec[1].content)
                if (d.size > size) throw SigningException(ct("core_p12_open_failed"))
                PrivateKey.Ec(curve, ByteArray(size - d.size) + d)
            }
            in ML_DSA -> {
                val level = ML_DSA.getValue(alg[0].oid())
                val choice = Der.parse(inner)
                val seed = when {
                    choice.isContext(0) && !choice.constructed -> choice.content
                    choice.isUniversal(Der.SEQUENCE) -> choice.children().firstOrNull()?.takeIf { it.isUniversal(Der.OCTET_STRING) }?.content
                    // An expanded key alone cannot be checked before use; the seed form is the one RFC 9881 recommends.
                    else -> null
                }
                if (seed == null || seed.size != 32) throw SigningException(ct("core_key_type_unsupported", "ML-DSA-$level"))
                PrivateKey.MlDsa(level, seed)
            }
            else -> throw SigningException(ct("core_key_type_unsupported", alg[0].oid()))
        }
    }

    /** Whether [key] is the private half of the key in certificate [cert]. */
    private fun matches(key: PrivateKey, cert: ByteArray): Boolean = runCatching {
        val c = Cert.parse(cert)
        when (key) {
            is PrivateKey.Rsa -> {
                val pub = Signatures.key(c.spki) as? Signatures.Key.Rsa ?: return false
                Signatures.strip(Der.parse(key.pkcs1).children()[1].content).contentEquals(pub.modulus)
            }
            is PrivateKey.MlDsa -> {
                if (ML_DSA[Der.parse(c.spki).children()[0].children()[0].oid()] != key.level) return false
                CryptoChain.mlDsaSign(key.level, key.seed, ByteArray(0), sign = false)?.contentEquals(c.publicKeyBits) == true
            }
            is PrivateKey.Ec -> {
                val point = CryptoChain.ecPublicKey(key.curveOid, key.scalar) ?: return false
                val pub = Signatures.key(c.spki) as? Signatures.Key.Ec ?: return false
                (CryptoChain.ecUncompress(pub.curveOid, pub.point) ?: pub.point).contentEquals(point)
            }
        }
    }.getOrDefault(false)

    // ---------------------------------------------------------------- MAC

    private fun macValid(mac: List<Der>, data: ByteArray, password: String): Boolean = runCatching {
        val digestInfo = mac[0].children()
        val alg = digestInfo[0].children()
        val expected = digestInfo[1].content
        if (alg[0].oid() == PBMAC1) {
            val params = alg[1].children()
            val (key, _) = pbkdf2Key(params[0], password.encodeToByteArray(), null)
            val hmac = HMACS[params[1].children()[0].oid()] ?: return false
            return hmac(hmac, key, data).contentEquals(expected)
        }
        val digest = DIGESTS[alg[0].oid()] ?: return false
        val salt = mac[1].content
        val iterations = mac.getOrNull(2)?.long()?.toInt() ?: 1
        val size = CryptoChain.digest(digest, ByteArray(0)).size
        // A password is a BMPString with its terminator; some writers derive an empty password from no bytes at all.
        listOfNotNull(bmp(password), if (password.isEmpty()) ByteArray(0) else null).any { p ->
            hmac(digest, pkcs12Kdf(digest, p, salt, iterations, 3, size), data).contentEquals(expected)
        }
    }.getOrDefault(false)

    // ---------------------------------------------------------------- encryption

    /** Decrypts [data] with the password-based scheme [alg] (an AlgorithmIdentifier) and removes the PKCS #7 padding. */
    private fun decrypt(alg: Der, password: String, data: ByteArray): ByteArray {
        val a = alg.children()
        val oid = a[0].oid()
        val plain = when {
            oid == PBES2 -> {
                val params = a[1].children()
                val scheme = params[1].children()
                val (cipher, keySize) = cipherOf(scheme[0].oid())
                val (key, _) = pbkdf2Key(params[0], password.encodeToByteArray(), keySize)
                CryptoChain.blockCipher(cipher, "CBC", false, key, scheme[1].content, data)
            }
            oid.startsWith("1.2.840.113549.1.12.1.") -> {
                val params = a[1].children()
                val salt = params[0].content
                val iterations = params[1].long().toInt()
                val p = bmp(password)
                fun kdf(id: Int, n: Int) = pkcs12Kdf("SHA-1", p, salt, iterations, id, n)
                when (oid.substringAfterLast('.')) {
                    "1" -> return DocCryptoUtil.rc4(kdf(1, 16), data)
                    "2" -> return DocCryptoUtil.rc4(kdf(1, 5), data)
                    "3" -> CryptoChain.blockCipher("DESede", "CBC", false, kdf(1, 24), kdf(2, 8), data)
                    "4" -> CryptoChain.blockCipher("DESede", "CBC", false, kdf(1, 16), kdf(2, 8), data)
                    "5" -> CryptoChain.blockCipher("RC2", "CBC", false, kdf(1, 16), kdf(2, 8), data)
                    "6" -> CryptoChain.blockCipher("RC2", "CBC", false, kdf(1, 5), kdf(2, 8), data)
                    else -> throw SigningException(ct("core_p12_open_failed"))
                }
            }
            else -> throw SigningException(ct("core_p12_open_failed"))
        }
        return unpad(plain)
    }

    private fun cipherOf(oid: String): Pair<String, Int> = when (oid) {
        AES128_CBC -> "AES" to 16
        AES192_CBC -> "AES" to 24
        AES256_CBC -> "AES" to 32
        DES_EDE3_CBC -> "DESede" to 24
        SM4_CBC -> "SM4" to 16
        else -> throw SigningException(ct("core_p12_open_failed"))
    }

    private fun unpad(b: ByteArray): ByteArray {
        val n = b.lastOrNull()?.toInt()?.and(0xFF) ?: throw SigningException(ct("core_p12_open_failed"))
        if (n == 0 || n > 16 || n > b.size || (b.size - n until b.size).any { b[it].toInt() and 0xFF != n }) throw SigningException(ct("core_p12_open_failed"))
        return b.copyOf(b.size - n)
    }

    /** The key PBKDF2 (RFC 8018 5.2) derives with the parameters of [kdf] (an AlgorithmIdentifier), and its PRF digest. */
    private fun pbkdf2Key(kdf: Der, password: ByteArray, keySize: Int?): Pair<ByteArray, String> {
        val k = kdf.children()
        require(k[0].oid() == PBKDF2) { "Not PBKDF2" }
        val p = k[1].children()
        val salt = p[0].content
        val iterations = p[1].long().toInt()
        val length = p.getOrNull(2)?.takeIf { it.isUniversal(Der.INTEGER) }?.long()?.toInt()
        val prf = p.firstOrNull { it.isUniversal(Der.SEQUENCE) }?.children()?.get(0)?.oid()?.let { HMACS[it] ?: throw SigningException(ct("core_p12_open_failed")) } ?: "SHA-1"
        val size = length ?: keySize ?: CryptoChain.digest(prf, ByteArray(0)).size
        return pbkdf2(prf, password, salt, iterations, size) to prf
    }

    // ---------------------------------------------------------------- primitives

    private fun blockSize(digest: String): Int = when (digest) {
        "SHA-384", "SHA-512" -> 128
        "SHA3-224" -> 144
        "SHA3-256" -> 136
        "SHA3-384" -> 104
        "SHA3-512" -> 72
        else -> 64
    }

    /** HMAC (RFC 2104) with [digest]. */
    internal fun hmac(digest: String, key: ByteArray, data: ByteArray): ByteArray {
        val block = blockSize(digest)
        val k = (if (key.size > block) CryptoChain.digest(digest, key) else key).copyOf(block)
        val inner = ByteArray(block) { (k[it].toInt() xor 0x36).toByte() }
        val outer = ByteArray(block) { (k[it].toInt() xor 0x5C).toByte() }
        return CryptoChain.digest(digest, outer + CryptoChain.digest(digest, inner + data))
    }

    /** PBKDF2 (RFC 8018 5.2) with HMAC over [digest]. */
    internal fun pbkdf2(digest: String, password: ByteArray, salt: ByteArray, iterations: Int, size: Int): ByteArray {
        require(iterations in 1..10_000_000) { "PBKDF2 iteration count out of range" }
        val out = ArrayList<ByteArray>()
        var produced = 0
        var i = 1
        while (produced < size) {
            var u = hmac(digest, password, salt + byteArrayOf((i ushr 24).toByte(), (i ushr 16).toByte(), (i ushr 8).toByte(), i.toByte()))
            val t = u.copyOf()
            repeat(iterations - 1) {
                u = hmac(digest, password, u)
                for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            out += t
            produced += t.size
            i++
        }
        return DerWriter.concat(out).copyOf(size)
    }

    /** The PKCS #12 key derivation (RFC 7292 B.2): [id] 1 for keys, 2 for IVs, 3 for MAC keys. */
    internal fun pkcs12Kdf(digest: String, password: ByteArray, salt: ByteArray, iterations: Int, id: Int, size: Int): ByteArray {
        require(iterations in 1..10_000_000) { "PKCS #12 iteration count out of range" }
        val v = blockSize(digest)
        fun fill(b: ByteArray): ByteArray = if (b.isEmpty()) ByteArray(0) else ByteArray(v * ((b.size + v - 1) / v)) { b[it % b.size] }
        val d = ByteArray(v) { id.toByte() }
        val i = fill(salt) + fill(password)
        val out = ArrayList<ByteArray>()
        var produced = 0
        while (produced < size) {
            var a = CryptoChain.digest(digest, d + i)
            repeat(iterations - 1) { a = CryptoChain.digest(digest, a) }
            out += a
            produced += a.size
            if (produced >= size) break
            val b = ByteArray(v) { a[it % a.size] }
            for (j in 0 until i.size / v) {
                // I_j = (I_j + B + 1) mod 2^(8v), big-endian.
                var carry = 1
                for (k in v - 1 downTo 0) {
                    val sum = (i[j * v + k].toInt() and 0xFF) + (b[k].toInt() and 0xFF) + carry
                    i[j * v + k] = sum.toByte()
                    carry = sum ushr 8
                }
            }
        }
        return DerWriter.concat(out).copyOf(size)
    }

    /** A password as PKCS #12 takes it: a BMPString (UTF-16 big-endian) with a two-byte terminator. */
    private fun bmp(password: String): ByteArray {
        val out = ByteArray(password.length * 2 + 2)
        password.forEachIndexed { i, c -> out[2 * i] = (c.code ushr 8).toByte(); out[2 * i + 1] = c.code.toByte() }
        return out
    }

    // ---------------------------------------------------------------- writing

    /**
     * A new SM2 key with a self-issued certificate for [subjectName] (SM3 with SM2, valid [validDays] days, digital
     * signature and non-repudiation), as a PKCS #12 file protected by [password]: PBES2 with PBKDF2-HMAC-SHA256 and
     * AES-256-CBC for the key and the certificate, an HMAC-SHA256 MAC.
     */
    fun sm2(subjectName: String, password: String, validDays: Int, now: Instant = Clock.System.now()): ByteArray {
        val scalar = sm2Scalar()
        val point = CryptoChain.ecPublicKey(CurveOids.SM2, scalar) ?: throw SigningException(ct("core_key_type_unsupported", "SM2"))
        val spki = DerWriter.sequence(DerWriter.algorithm(EC, DerWriter.oid(CurveOids.SM2)), DerWriter.bitString(point))
        val cert = sm2Certificate(spki, scalar, subjectName, validDays, now)
        val pkcs8 = DerWriter.sequence(
            DerWriter.integer(0),
            DerWriter.algorithm(EC, DerWriter.oid(CurveOids.SM2)),
            DerWriter.octetString(DerWriter.sequence(DerWriter.integer(1), DerWriter.octetString(scalar), DerWriter.context(1, DerWriter.bitString(point)))),
        )
        return write(pkcs8, listOf(cert), password, "sm2")
    }

    /** A random scalar in [1, n - 2] for the SM2 curve (GB/T 32918.1 6.1). */
    private fun sm2Scalar(): ByteArray {
        val limit = DocCryptoUtil.unhex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54121")
        while (true) {
            val d = DocCrypto.randomBytes(32)
            if (d.all { it.toInt() == 0 }) continue
            if (compare(d, limit) <= 0) return d
        }
    }

    private fun compare(a: ByteArray, b: ByteArray): Int {
        for (i in a.indices) {
            val x = a[i].toInt() and 0xFF
            val y = b[i].toInt() and 0xFF
            if (x != y) return x - y
        }
        return 0
    }

    private fun sm2Certificate(spki: ByteArray, scalar: ByteArray, subjectName: String, validDays: Int, now: Instant): ByteArray {
        fun rdn(oid: String, value: String) = DerWriter.set(DerWriter.sequence(DerWriter.oid(oid), DerWriter.utf8(value)))
        val name = DerWriter.sequence(rdn("2.5.4.3", subjectName.replace(",", " ").replace("=", " ")), rdn("2.5.4.10", "DIW MY WALLET self-issued SM2"))
        val keyId = CryptoChain.digest("SHA-1", Der.parse(spki).children()[1].bitStringBytes())
        fun extension(oid: String, critical: Boolean, value: ByteArray) = DerWriter.sequenceOf(
            listOfNotNull(DerWriter.oid(oid), if (critical) DerWriter.boolean(true) else null, DerWriter.octetString(value)),
        )
        val extensions = listOf(
            extension("2.5.29.19", true, DerWriter.sequence()),
            extension("2.5.29.15", true, DerWriter.bitString(byteArrayOf(0xC0.toByte()), 6)),
            extension("2.5.29.14", false, DerWriter.octetString(keyId)),
            extension("2.5.29.35", false, DerWriter.sequence(DerWriter.contextPrimitive(0, keyId))),
        )
        val alg = DerWriter.algorithm(SM3_WITH_SM2)
        val serial = DocCrypto.randomBytes(16).also { it[0] = (it[0].toInt() and 0x7F).toByte() }
        val tbs = DerWriter.sequence(
            DerWriter.context(0, DerWriter.integer(2)),
            DerWriter.integer(serial),
            alg,
            name,
            DerWriter.sequence(DerWriter.time(Instant.fromEpochSeconds(now.epochSeconds - 60)), DerWriter.time(Instant.fromEpochSeconds(now.epochSeconds + validDays * 86_400L))),
            name,
            spki,
            DerWriter.context(3, DerWriter.sequenceOf(extensions)),
        )
        val raw = CryptoChain.sm2Sign(scalar, Signatures.SM2_DEFAULT_ID, tbs) ?: throw SigningException(ct("core_key_type_unsupported", "SM2"))
        val signature = SoftwareKeySigner.derSignature(raw)
        if (Signatures.verify(spki, alg, tbs, signature) != true) throw SigningException(ct("core_wallet_cert_invalid"))
        return DerWriter.sequence(tbs, alg, DerWriter.bitString(signature))
    }

    /** A PKCS #12 file with the PrivateKeyInfo [pkcs8] and [chain] (signer certificate first), named [alias]. */
    fun write(pkcs8: ByteArray, chain: List<ByteArray>, password: String, alias: String): ByteArray {
        val localKeyId = CryptoChain.digest("SHA-1", chain.first())
        fun attributes(withName: Boolean) = DerWriter.setOf(
            listOfNotNull(
                if (withName) DerWriter.sequence(DerWriter.oid(FRIENDLY_NAME), DerWriter.set(bmpString(alias))) else null,
                DerWriter.sequence(DerWriter.oid(LOCAL_KEY_ID), DerWriter.set(DerWriter.octetString(localKeyId))),
            ),
        )
        val (keyAlg, keyEncrypt) = pbes2(password)
        val keyBag = DerWriter.sequence(
            DerWriter.oid(SHROUDED_KEY_BAG),
            DerWriter.context(0, DerWriter.sequence(keyAlg, DerWriter.octetString(keyEncrypt(pkcs8)))),
            attributes(true),
        )
        val certBags = chain.mapIndexed { i, c ->
            DerWriter.sequenceOf(
                listOfNotNull(
                    DerWriter.oid(CERT_BAG),
                    DerWriter.context(0, DerWriter.sequence(DerWriter.oid(X509_CERTIFICATE), DerWriter.context(0, DerWriter.octetString(c)))),
                    if (i == 0) attributes(true) else null,
                ),
            )
        }
        val (certAlg, certEncrypt) = pbes2(password)
        val encryptedCerts = DerWriter.sequence(
            DerWriter.oid(ENCRYPTED_DATA),
            DerWriter.context(
                0,
                DerWriter.sequence(
                    DerWriter.integer(0),
                    DerWriter.sequence(DerWriter.oid(DATA), certAlg, DerWriter.contextPrimitive(0, certEncrypt(DerWriter.sequenceOf(certBags)))),
                ),
            ),
        )
        val keyData = DerWriter.sequence(DerWriter.oid(DATA), DerWriter.context(0, DerWriter.octetString(DerWriter.sequence(keyBag))))
        val authSafe = DerWriter.sequence(encryptedCerts, keyData)
        val macSalt = DocCrypto.randomBytes(16)
        val mac = hmac("SHA-256", pkcs12Kdf("SHA-256", bmp(password), macSalt, ITERATIONS, 3, 32), authSafe)
        return DerWriter.sequence(
            DerWriter.integer(3),
            DerWriter.sequence(DerWriter.oid(DATA), DerWriter.context(0, DerWriter.octetString(authSafe))),
            DerWriter.sequence(
                DerWriter.sequence(DerWriter.algorithm(SHA256, DerWriter.NULL), DerWriter.octetString(mac)),
                DerWriter.octetString(macSalt),
                DerWriter.integer(ITERATIONS.toLong()),
            ),
        )
    }

    /** A fresh PBES2 AlgorithmIdentifier (PBKDF2-HMAC-SHA256, AES-256-CBC) and the encryption it describes. */
    private fun pbes2(password: String): Pair<ByteArray, (ByteArray) -> ByteArray> {
        val salt = DocCrypto.randomBytes(16)
        val iv = DocCrypto.randomBytes(16)
        val alg = DerWriter.sequence(
            DerWriter.oid(PBES2),
            DerWriter.sequence(
                DerWriter.sequence(
                    DerWriter.oid(PBKDF2),
                    DerWriter.sequence(DerWriter.octetString(salt), DerWriter.integer(ITERATIONS.toLong()), DerWriter.algorithm(HMAC_SHA256, DerWriter.NULL)),
                ),
                DerWriter.sequence(DerWriter.oid(AES256_CBC), DerWriter.octetString(iv)),
            ),
        )
        val key = pbkdf2("SHA-256", password.encodeToByteArray(), salt, ITERATIONS, 32)
        return alg to { plain ->
            val n = 16 - plain.size % 16
            CryptoChain.blockCipher("AES", "CBC", true, key, iv, plain + ByteArray(n) { n.toByte() })
        }
    }

    private fun bmpString(s: String): ByteArray = DerWriter.tlv(0x1E, bmp(s).copyOf(s.length * 2))
}
