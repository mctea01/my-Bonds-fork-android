package diw.testservers

import diw.wallet.core.crypto.CryptoBackend
import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.crypto.CurveOids
import diw.wallet.core.crypto.JvmCrypto
import diw.wallet.core.crypto.LibraryCrypto
import diw.wallet.core.document.DocCrypto
import diw.wallet.core.zk.native.NativeCrypto
import diw.wallet.core.zk.native.ZkNative
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.DigestInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.digests.KeccakDigest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SM3Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.ParametersWithID
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.crypto.signers.PlainDSAEncoding
import org.bouncycastle.crypto.signers.SM2Signer
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Every backend of the crypto chain against Bouncy Castle and the JDK: the Rust library (when it is built for this
 * run: CI builds it, a local run with DIW_ZK_NATIVE=skip has none unless DIW_ZK_NATIVE_LIBRARY names one), the
 * maintained Kotlin libraries and the JVM providers. A backend may answer null (not offered) where [optional] says
 * so; every answer it gives must be the expected one.
 */
class CryptoChainTest {
    private val random = Random(20261219)
    private val bc = BouncyCastleProvider()

    private val native: CryptoBackend? by lazy {
        val wanted = System.getProperty("diw.zkNative") == "require" || System.getenv("DIW_ZK_NATIVE_LIBRARY") != null ||
            ZkNative::class.java.getResource("/zk/native") != null
        if (wanted) {
            assertTrue(ZkNative.ensureLoaded(), "the Rust library does not load: ${ZkNative.loadFailure}")
            NativeCrypto
        } else {
            null
        }
    }

    private val backends: List<CryptoBackend> get() = listOfNotNull(native, LibraryCrypto, JvmCrypto)

    private fun <T : Any> ask(backend: CryptoBackend, op: (CryptoBackend) -> T?): T? = try {
        op(backend)
    } catch (_: Exception) {
        null
    }

    /**
     * Checks every backend's answer to [op]. [optional] names the backends allowed to answer null; the JVM providers
     * and the Rust library must answer everything else.
     */
    private fun <T : Any> check(what: String, expected: T, optional: (CryptoBackend) -> Boolean = { it === LibraryCrypto }, op: (CryptoBackend) -> T?) {
        for (b in backends) {
            val answer = ask(b, op)
            if (answer == null) {
                assertTrue(optional(b), "${b.name} gave no answer: $what")
                continue
            }
            if (expected is ByteArray) assertContentEquals(expected, answer as ByteArray, "${b.name}: $what") else assertEquals(expected, answer, "${b.name}: $what")
        }
    }

    private fun flip(b: ByteArray, at: Int = b.size - 1) = b.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }

    @Test
    fun theRustLibraryComesFirstOnceLoaded() {
        val n = native ?: return
        assertTrue(CryptoChain.backends.first() === n, "chain: ${CryptoChain.backends.map { it.name }}")
        assertEquals(listOf(n, LibraryCrypto, JvmCrypto), CryptoChain.backends)
    }

    @Test
    fun digestsMatchBouncyCastle() {
        val names = mapOf(
            "MD5" to "MD5", "SHA-1" to "SHA-1", "SHA-224" to "SHA-224", "SHA-256" to "SHA-256", "SHA-384" to "SHA-384",
            "SHA-512" to "SHA-512", "SHA3-224" to "SHA3-224", "SHA3-256" to "SHA3-256", "SHA3-384" to "SHA3-384",
            "SHA3-512" to "SHA3-512",
        )
        for (n in listOf(0, 1, 55, 56, 64, 135, 136, 1000, 65537)) {
            val data = random.nextBytes(n)
            for ((name, jca) in names) check("$name of $n bytes", MessageDigest.getInstance(jca, bc).digest(data)) { it.digest(name, data) }
            val sm3 = SM3Digest().run { update(data, 0, data.size); ByteArray(32).also { doFinal(it, 0) } }
            check("SM3 of $n bytes", sm3) { it.digest("SM3", data) }
            val keccak = KeccakDigest(256).run { update(data, 0, data.size); ByteArray(32).also { doFinal(it, 0) } }
            check("Keccak-256 of $n bytes", keccak) { it.digest("KECCAK-256", data) }
        }
        assertContentEquals(MessageDigest.getInstance("SHA-256").digest(byteArrayOf(1, 2)), CryptoChain.digest("sha256", byteArrayOf(1, 2)))
    }

    @Test
    fun blockCiphersMatchTheJdk() {
        for (size in listOf(16, 24, 32)) {
            val key = random.nextBytes(size)
            val iv = random.nextBytes(16)
            val data = random.nextBytes(64)
            for ((mode, ivOrNull) in listOf("CBC" to iv, "ECB" to null)) {
                val c = Cipher.getInstance("AES/$mode/NoPadding")
                if (ivOrNull != null) c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(ivOrNull)) else c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
                val expected = c.doFinal(data)
                check("AES-${size * 8}/$mode encrypt", expected) { it.blockCipher("AES", mode, true, key, ivOrNull, data) }
                check("AES-${size * 8}/$mode decrypt", data) { it.blockCipher("AES", mode, false, key, ivOrNull, expected) }
            }
        }
        for (size in listOf(16, 24)) {
            val key = random.nextBytes(size)
            val full = if (size == 16) key + key.copyOfRange(0, 8) else key
            val iv = random.nextBytes(8)
            val data = random.nextBytes(32)
            val expected = Cipher.getInstance("DESede/CBC/NoPadding").run { init(Cipher.ENCRYPT_MODE, SecretKeySpec(full, "DESede"), IvParameterSpec(iv)); doFinal(data) }
            check("DESede ${size * 8}/CBC encrypt", expected) { it.blockCipher("DESede", "CBC", true, key, iv, data) }
            check("DESede ${size * 8}/CBC decrypt", data) { it.blockCipher("DESede", "CBC", false, key, iv, expected) }
        }
        // SM4: the GB/T 32907 example, and CBC against Bouncy Castle (the JDK has no SM4).
        val sm4Key = "0123456789abcdeffedcba9876543210".hexToByteArray()
        check("SM4/ECB vector", "681edf34d206965e86b3e94f536e4246".hexToByteArray()) { it.blockCipher("SM4", "ECB", true, sm4Key, null, sm4Key) }
        val sm4Iv = random.nextBytes(16)
        val sm4Data = random.nextBytes(48)
        val sm4Expected = Cipher.getInstance("SM4/CBC/NoPadding", BouncyCastleProvider()).run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(sm4Key, "SM4"), IvParameterSpec(sm4Iv)); doFinal(sm4Data)
        }
        check("SM4/CBC encrypt", sm4Expected) { it.blockCipher("SM4", "CBC", true, sm4Key, sm4Iv, sm4Data) }
        check("SM4/CBC decrypt", sm4Data) { it.blockCipher("SM4", "CBC", false, sm4Key, sm4Iv, sm4Expected) }
        // AES Key Wrap (RFC 3394), as OpenPGP ECDH session keys use: compared with the JDK's AESWrap.
        for (size in listOf(16, 24, 32)) {
            val kek = random.nextBytes(size)
            val data = random.nextBytes(40)
            val expected = Cipher.getInstance("AESWrap").run { init(Cipher.WRAP_MODE, SecretKeySpec(kek, "AES")); wrap(SecretKeySpec(data, "RAW")) }
            check("AES-${size * 8}/KW wrap", expected) { it.blockCipher("AES", "KW", true, kek, null, data) }
            check("AES-${size * 8}/KW unwrap", data) { it.blockCipher("AES", "KW", false, kek, null, expected) }
            for (b in backends) assertEquals(null, ask(b) { it.blockCipher("AES", "KW", false, kek, null, flip(expected, 3)) }, "${b.name}: KW integrity")
        }
    }

    private fun unsigned(v: BigInteger): ByteArray = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(v)

    @Test
    fun rsaMatchesTheJdk() {
        for (bits in listOf(1024, 2048)) {
            val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()
            val pub = pair.public as RSAPublicKey
            val n = unsigned(pub.modulus)
            val e = unsigned(pub.publicExponent)
            for ((digest, jca) in listOf("SHA-1" to "SHA1withRSA", "SHA-256" to "SHA256withRSA", "SHA-512" to "SHA512withRSA")) {
                val message = random.nextBytes(100)
                val hash = MessageDigest.getInstance(digest).digest(message)
                val sig = Signature.getInstance(jca).run { initSign(pair.private); update(message); sign() }
                check("RSA-$bits PKCS#1 $digest", true) { it.rsaPkcs1Verify(n, e, digest, message, hash, sig) }
                check("RSA-$bits PKCS#1 $digest prehashed", true, { it === LibraryCrypto }) { it.rsaPkcs1Verify(n, e, digest, null, hash, sig) }
                check("RSA-$bits PKCS#1 $digest wrong", false) { it.rsaPkcs1Verify(n, e, digest, message, hash, flip(sig)) }
            }
            // A DigestInfo without the NULL parameter (RFC 8017 9.2 note 2), checked from the hash.
            val message = random.nextBytes(50)
            val hash = MessageDigest.getInstance("SHA-256").digest(message)
            val info = DigestInfo(AlgorithmIdentifier(ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.1")), hash).getEncoded("DER")
            val noNull = Signature.getInstance("NONEwithRSA", bc).run { initSign(pair.private); update(info); sign() }
            check("RSA-$bits PKCS#1 without NULL", true, { it === LibraryCrypto }) { it.rsaPkcs1Verify(n, e, "SHA-256", null, hash, noNull) }
            // A signature whose leading zero octet was dropped.
            var short: Pair<ByteArray, ByteArray>? = null
            for (i in 0 until 4000) {
                val m = random.nextBytes(20)
                val s = Signature.getInstance("SHA256withRSA").run { initSign(pair.private); update(m); sign() }
                if (s[0].toInt() == 0) { short = m to s.copyOfRange(1, s.size); break }
            }
            val (m, s) = assertNotNull(short)
            check("RSA-$bits short signature", true, { it === LibraryCrypto }) { it.rsaPkcs1Verify(n, e, "SHA-256", null, MessageDigest.getInstance("SHA-256").digest(m), s) }

            for ((digest, salt) in listOf("SHA-256" to 32, "SHA-1" to 20, "SHA-512" to 0)) {
                val msg = random.nextBytes(77)
                val h = MessageDigest.getInstance(digest).digest(msg)
                val pss = Signature.getInstance("RSASSA-PSS").run {
                    setParameter(PSSParameterSpec(digest, "MGF1", MGF1ParameterSpec(digest), salt, 1))
                    initSign(pair.private); update(msg); sign()
                }
                check("RSA-$bits PSS $digest salt $salt", true) { it.rsaPssVerify(n, e, digest, digest, salt, msg, h, pss) }
                check("RSA-$bits PSS $digest wrong salt", false) { it.rsaPssVerify(n, e, digest, digest, salt + 1, msg, h, pss) }
            }
            // MGF1 with another hash than the content: only the JVM providers take it.
            val msg = random.nextBytes(30)
            val h = MessageDigest.getInstance("SHA-256").digest(msg)
            val mixed = Signature.getInstance("RSASSA-PSS").run {
                setParameter(PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, 32, 1))
                initSign(pair.private); update(msg); sign()
            }
            check("RSA-$bits PSS SHA-256 with MGF1 SHA-1", true, { it !== JvmCrypto }) { it.rsaPssVerify(n, e, "SHA-256", "SHA-1", 32, msg, h, mixed) }
        }
    }

    private val curves = listOf(
        CurveOids.P256 to "secp256r1", CurveOids.P384 to "secp384r1", CurveOids.P521 to "secp521r1", CurveOids.SECP256K1 to "secp256k1",
        CurveOids.BRAINPOOL_P256R1 to "brainpoolP256r1", CurveOids.BRAINPOOL_P384R1 to "brainpoolP384r1", CurveOids.BRAINPOOL_P512R1 to "brainpoolP512r1",
    )

    private fun x9(name: String) = CustomNamedCurves.getByName(name) ?: ECNamedCurveTable.getByName(name)

    @Test
    fun ecdsaAndPointsMatchBouncyCastle() {
        for ((oid, name) in curves) {
            val x9 = x9(name)
            val size = (x9.curve.fieldSize + 7) / 8
            val domain = ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
            // Brainpool P-512 has no RustCrypto crate; secp256k1 and Brainpool are not in the JDK.
            val optional: (CryptoBackend) -> Boolean = { it === LibraryCrypto || (it === native && oid == CurveOids.BRAINPOOL_P512R1) }
            repeat(3) {
                val d = BigInteger(x9.n.bitLength() - 1, java.util.Random(random.nextLong()))
                val q = x9.g.multiply(d).normalize()
                for (hashSize in listOf(20, 32, 64)) {
                    val hash = random.nextBytes(hashSize)
                    val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest())).apply { init(true, ECPrivateKeyParameters(d, domain)) }
                    val (r, s) = signer.generateSignature(hash).let { it[0] to it[1] }
                    val raw = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(size, r) + org.bouncycastle.util.BigIntegers.asUnsignedByteArray(size, s)
                    val high = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(size, r) + org.bouncycastle.util.BigIntegers.asUnsignedByteArray(size, x9.n - s)
                    for (point in listOf(q.getEncoded(false), q.getEncoded(true))) {
                        val form = if (point.size > size + 1) "uncompressed" else "compressed"
                        check("ECDSA $name $form, $hashSize byte hash", true, optional) { it.ecdsaVerify(oid, point, hash, raw) }
                        check("ECDSA $name high s", true, optional) { it.ecdsaVerify(oid, point, hash, high) }
                        check("ECDSA $name wrong", false, optional) { it.ecdsaVerify(oid, point, flip(hash, 0), raw) }
                    }
                }
                check("uncompress $name", q.getEncoded(false), optional) { it.ecUncompress(oid, q.getEncoded(true)) }
            }
        }
    }

    @Test
    fun sm2MatchesBouncyCastle() {
        val x9 = x9("sm2p256v1")
        val domain = ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
        for (id in listOf("1234567812345678", "ALICE123@YAHOO.COM")) {
            val d = BigInteger(255, java.util.Random(random.nextLong()))
            val point = x9.g.multiply(d).normalize().getEncoded(false)
            val message = random.nextBytes(90)
            val signer = SM2Signer(PlainDSAEncoding.INSTANCE).apply { init(true, ParametersWithID(ECPrivateKeyParameters(d, domain), id.encodeToByteArray())) }
            signer.update(message, 0, message.size)
            val sig = signer.generateSignature()
            check("SM2 $id", true) { it.sm2Verify(point, id.encodeToByteArray(), message, sig) }
            check("SM2 $id wrong message", false) { it.sm2Verify(point, id.encodeToByteArray(), flip(message), sig) }
            check("SM2 $id other identity", false) { it.sm2Verify(point, "other".encodeToByteArray(), message, sig) }
        }
    }

    /**
     * Private-key signatures: every backend that signs must give signatures Bouncy Castle and the JDK accept, and
     * public points equal to Bouncy Castle's. The Rust library signs with EC and SM2 keys but not with RSA keys (its
     * RSA private operations are not constant time), so RSA signing is optional there.
     */
    @Test
    fun privateKeySignaturesVerifyWithBouncyCastle() {
        for ((oid, name, digest) in listOf(Triple(CurveOids.P256, "secp256r1", "SHA-256"), Triple(CurveOids.P384, "secp384r1", "SHA-384"), Triple(CurveOids.P521, "secp521r1", "SHA-512"))) {
            val x9 = x9(name)
            val size = (x9.curve.fieldSize + 7) / 8
            val domain = ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
            val d = BigInteger(x9.n.bitLength() - 1, java.util.Random(random.nextLong()))
            val scalar = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(size, d)
            val q = x9.g.multiply(d).normalize()
            check("public point $name", q.getEncoded(false)) { it.ecPublicKey(oid, scalar) }
            val message = random.nextBytes(120)
            val hash = MessageDigest.getInstance(digest).digest(message)
            for (b in backends) {
                val raw = ask(b) { it.ecdsaSign(oid, scalar, digest, message) }
                if (raw == null) {
                    assertTrue(b === LibraryCrypto, "${b.name} gave no ECDSA signature on $name")
                    continue
                }
                assertEquals(2 * size, raw.size, "${b.name}: ECDSA $name size")
                val verifier = ECDSASigner().apply { init(false, org.bouncycastle.crypto.params.ECPublicKeyParameters(q, domain)) }
                val r = BigInteger(1, raw.copyOfRange(0, size))
                val sv = BigInteger(1, raw.copyOfRange(size, raw.size))
                assertTrue(verifier.verifySignature(hash, r, sv), "${b.name}: ECDSA $name signature")
                assertTrue(!verifier.verifySignature(flip(hash), r, sv), "${b.name}: ECDSA $name wrong hash")
            }
        }
        val sm2 = x9("sm2p256v1")
        val sm2Domain = ECDomainParameters(sm2.curve, sm2.g, sm2.n, sm2.h)
        val d = BigInteger(255, java.util.Random(random.nextLong()))
        val scalar = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, d)
        val point = sm2.g.multiply(d).normalize()
        check("public point SM2", point.getEncoded(false)) { it.ecPublicKey(CurveOids.SM2, scalar) }
        val message = random.nextBytes(70)
        val id = "1234567812345678".encodeToByteArray()
        for (b in backends) {
            val raw = ask(b) { it.sm2Sign(scalar, id, message) }
            if (raw == null) {
                assertTrue(b === LibraryCrypto, "${b.name} gave no SM2 signature")
                continue
            }
            val verifier = SM2Signer(PlainDSAEncoding.INSTANCE).apply { init(false, ParametersWithID(org.bouncycastle.crypto.params.ECPublicKeyParameters(point, sm2Domain), id)) }
            verifier.update(message, 0, message.size)
            assertTrue(verifier.verifySignature(raw), "${b.name}: SM2 signature")
        }

        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val pkcs1 = org.bouncycastle.asn1.pkcs.PrivateKeyInfo.getInstance(pair.private.encoded).parsePrivateKey().toASN1Primitive().getEncoded("DER")
        for (b in backends) {
            for ((digest, pss) in listOf("SHA-256" to false, "SHA-384" to false, "SHA-256" to true, "SHA-512" to true)) {
                val sig = ask(b) { it.rsaSign(pkcs1, digest, pss, message) }
                if (sig == null) {
                    assertTrue(b !== JvmCrypto, "${b.name} gave no RSA signature")
                    continue
                }
                val jca = digest.replace("-", "") + "withRSA"
                val ok = if (pss) {
                    Signature.getInstance("RSASSA-PSS").run {
                        setParameter(PSSParameterSpec(digest, "MGF1", MGF1ParameterSpec(digest), MessageDigest.getInstance(digest).digestLength, 1))
                        initVerify(pair.public); update(message); verify(sig)
                    }
                } else {
                    Signature.getInstance(jca).run { initVerify(pair.public); update(message); verify(sig) }
                }
                assertTrue(ok, "${b.name}: RSA $digest ${if (pss) "PSS" else "PKCS#1"}")
            }
        }

        // RC2-CBC as PKCS #12 files use it (128 and 40 effective key bits), against the JDK's RC2.
        for (size in listOf(16, 5)) {
            val key = random.nextBytes(size)
            val iv = random.nextBytes(8)
            val data = random.nextBytes(48)
            val expected = Cipher.getInstance("RC2/CBC/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "RC2"), javax.crypto.spec.RC2ParameterSpec(size * 8, iv)); doFinal(data)
            }
            check("RC2-${size * 8}/CBC encrypt", expected) { it.blockCipher("RC2", "CBC", true, key, iv, data) }
            check("RC2-${size * 8}/CBC decrypt", data) { it.blockCipher("RC2", "CBC", false, key, iv, expected) }
        }
    }

    @Test
    fun ed25519MatchesBouncyCastle() {
        repeat(4) {
            val key = Ed25519PrivateKeyParameters(java.security.SecureRandom())
            val pub = key.generatePublicKey().encoded
            val message = random.nextBytes(it * 40)
            val sig = Ed25519Signer().run { init(true, key); update(message, 0, message.size); generateSignature() }
            check("Ed25519", true) { b -> b.ed25519Verify(pub, message, sig) }
            check("Ed25519 wrong", false) { b -> b.ed25519Verify(pub, message, flip(sig, 0)) }
        }
        // A small-order key (the identity point) verifies nothing.
        val identity = ByteArray(32).also { it[0] = 1 }
        check("Ed25519 small-order key", false, { it === LibraryCrypto }) { it.ed25519Verify(identity, ByteArray(0), ByteArray(64)) }
    }

    @Test
    fun mlDsaMatchesBouncyCastle() {
        val bc = BouncyCastleProvider()
        for (level in listOf(44, 65, 87)) {
            val keys = KeyPairGenerator.getInstance("ML-DSA-$level", bc).generateKeyPair()
            // The raw FIPS 204 public key is the BIT STRING of the SubjectPublicKeyInfo.
            val pub = org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(keys.public.encoded).publicKeyData.bytes
            val message = random.nextBytes(level)
            val sig = Signature.getInstance("ML-DSA-$level", bc).run { initSign(keys.private); update(message); sign() }
            check("ML-DSA-$level", true) { b -> b.mlDsaVerify(level, pub, message, sig) }
            check("ML-DSA-$level wrong", false) { b -> b.mlDsaVerify(level, pub, message, flip(sig, 0)) }
            check("ML-DSA-$level short key", false) { b -> b.mlDsaVerify(level, pub.copyOf(pub.size - 1), message, sig) }
            val other = if (level == 44) 65 else 44
            check("ML-DSA-$level as $other", false) { b -> b.mlDsaVerify(other, pub, message, sig) }
        }
        for (b in backends) assertEquals(null, ask(b) { it.mlDsaVerify(50, ByteArray(1312), ByteArray(0), ByteArray(2420)) }, "${b.name}: unknown level")
    }

    @Test
    fun mlDsaSeedKeysSignLikeBouncyCastle() {
        val bc = BouncyCastleProvider()
        val oids = mapOf(44 to "2.16.840.1.101.3.4.3.17", 65 to "2.16.840.1.101.3.4.3.18", 87 to "2.16.840.1.101.3.4.3.19")
        for (level in listOf(44, 65, 87)) {
            val seed = random.nextBytes(32)
            val params = when (level) {
                44 -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_44
                65 -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_65
                else -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_87
            }
            val pub = org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters(params, seed).publicKeyParameters.encoded
            check("ML-DSA-$level public key", pub) { it.mlDsaSign(level, seed, ByteArray(0), false) }
            val spki = org.bouncycastle.asn1.x509.SubjectPublicKeyInfo(
                org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.ASN1ObjectIdentifier(oids.getValue(level))), pub,
            )
            val publicKey = java.security.KeyFactory.getInstance("ML-DSA-$level", bc).generatePublic(java.security.spec.X509EncodedKeySpec(spki.encoded))
            val message = random.nextBytes(100)
            for (b in backends) {
                val sig = ask(b) { it.mlDsaSign(level, seed, message, true) } ?: continue.also { assertTrue(b === LibraryCrypto, "${b.name}: ML-DSA-$level sign") }
                assertTrue(Signature.getInstance("ML-DSA-$level", bc).run { initVerify(publicKey); update(message); verify(sig) }, "${b.name}: ML-DSA-$level signature")
            }
        }
        for (b in backends) assertEquals(null, ask(b) { it.mlDsaSign(44, ByteArray(31), ByteArray(0), false) }, "${b.name}: short seed")
    }

    @Test
    fun secp256k1RecoveryMatchesBouncyCastle() {
        val x9 = x9("secp256k1")
        val domain = ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
        repeat(6) {
            val d = BigInteger(255, java.util.Random(random.nextLong()))
            val hash = random.nextBytes(32)
            val (r, s) = ECDSASigner(HMacDSAKCalculator(SHA256Digest())).apply { init(true, ECPrivateKeyParameters(d, domain)) }
                .generateSignature(hash).let { it[0] to it[1] }
            val expected = x9.g.multiply(d).normalize().getEncoded(false)
            val sigs = (27..28).map { v -> org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, r) + org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, s) + byteArrayOf(v.toByte()) }
            val right = sigs.first { sig -> JvmCrypto.secp256k1Recover(hash, sig)!!.contentEquals(expected) }
            check("recover", expected) { it.secp256k1Recover(hash, right) }
            val keccak = KeccakDigest(256).run { update(expected, 1, 64); ByteArray(32).also { o -> doFinal(o, 0) } }
            assertContentEquals(keccak.copyOfRange(12, 32), DocCrypto.ecRecoverAddress(hash, right))
        }
    }

    /** ECDH points, AES-GCM and HKDF, which zkPassport's bridge runs in common code (Rust on iOS). */
    @Test
    fun pointsGcmAndHkdfMatchBouncyCastle() {
        for (name in listOf("secp256k1", "secp256r1", "secp384r1")) {
            val oid = CurveOids.byName(name)!!
            val x9 = x9(name)
            val a = BigInteger(x9.n.bitLength() - 1, java.util.Random(random.nextLong()))
            val b = BigInteger(x9.n.bitLength() - 1, java.util.Random(random.nextLong()))
            val size = CurveOids.size(oid)!!
            val pointB = x9.g.multiply(b).normalize()
            val expected = pointB.multiply(a).normalize().getEncoded(false)
            val scalar = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(size, a)
            check("$name multiply", expected) { it.ecMultiply(oid, scalar, pointB.getEncoded(true)) }
            check("$name public key", x9.g.multiply(a).normalize().getEncoded(false), { it === LibraryCrypto }) { it.ecPublicKey(oid, scalar) }
        }
        for (size in listOf(16, 32)) {
            val key = random.nextBytes(size)
            val nonce = random.nextBytes(12)
            val aad = random.nextBytes(20)
            val data = random.nextBytes(70)
            val expected = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce)); updateAAD(aad); doFinal(data)
            }
            check("AES-${size * 8}/GCM seal", expected) { it.aesGcm(true, key, nonce, aad, data) }
            check("AES-${size * 8}/GCM open", data) { it.aesGcm(false, key, nonce, aad, expected) }
            for (b in backends) assertEquals(null, ask(b) { it.aesGcm(false, key, nonce, aad, flip(expected, 5)) }, "${b.name}: GCM tag")
        }
        val ikm = random.nextBytes(32)
        val salt = random.nextBytes(66)
        val info = "obsidion-bridge v2 creator-to-joiner".encodeToByteArray()
        val expected = ByteArray(32).also {
            org.bouncycastle.crypto.generators.HKDFBytesGenerator(SHA256Digest()).apply {
                init(org.bouncycastle.crypto.params.HKDFParameters(ikm, salt, info))
            }.generateBytes(it, 0, 32)
        }
        check("HKDF-SHA-256", expected, { it !== JvmCrypto && it !== LibraryCrypto }) { it.hkdf("SHA-256", ikm, salt, info, 32) }
    }
}
