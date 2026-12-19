package diw.testservers.pgp

import diw.wallet.core.crypto.Aes
import diw.wallet.core.crypto.AuthenticationException
import diw.wallet.core.crypto.BlockCipher128
import diw.wallet.core.crypto.BlockModes
import diw.wallet.core.crypto.Curve25519
import diw.wallet.core.util.Bzip2
import org.bouncycastle.apache.bzip2.CBZip2OutputStream
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.EAXBlockCipher
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.modes.OCBBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The pure-Kotlin primitives behind the common OpenPGP code, against the JDK and Bouncy Castle. */
class PortablePrimitivesTest {
    private val random = Random(11)

    @Test
    fun aesAndCfbAndKeyWrapMatchTheJdk() {
        for (size in listOf(16, 24, 32)) repeat(20) {
            val key = random.nextBytes(size)
            val block = random.nextBytes(16)
            val jdk = Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES")) }.doFinal(block)
            val aes = Aes(key)
            assertContentEquals(jdk, aes.encryptBlock(block))
            assertContentEquals(block, aes.decryptBlock(jdk))
            val data = random.nextBytes(random.nextInt(0, 100))
            val cfb = Cipher.getInstance("AES/CFB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(ByteArray(16))) }.doFinal(data)
            assertContentEquals(cfb, BlockModes.cfbEncrypt(BlockCipher128.aes(key), data))
            assertContentEquals(data, BlockModes.cfbDecrypt(BlockCipher128.aes(key), cfb))
            val toWrap = random.nextBytes(8 * random.nextInt(2, 6))
            val wrapped = Cipher.getInstance("AESWrap").apply { init(Cipher.WRAP_MODE, SecretKeySpec(key, "AES")) }.wrap(SecretKeySpec(toWrap, "AES"))
            assertContentEquals(wrapped, BlockModes.keyWrap(key, toWrap))
        }
    }

    @Test
    fun aeadModesMatchBouncyCastle() {
        for ((name, nonceSize) in listOf("EAX" to 16, "OCB" to 15, "GCM" to 12)) repeat(30) {
            val key = random.nextBytes(listOf(16, 24, 32)[it % 3])
            val nonce = random.nextBytes(nonceSize)
            val ad = random.nextBytes(random.nextInt(0, 40))
            val plain = random.nextBytes(random.nextInt(0, 90))
            val bc = when (name) {
                "EAX" -> EAXBlockCipher(AESEngine.newInstance())
                "OCB" -> OCBBlockCipher(AESEngine.newInstance(), AESEngine.newInstance())
                else -> GCMBlockCipher.newInstance(AESEngine.newInstance())
            }
            bc.init(true, AEADParameters(KeyParameter(key), 128, nonce, ad))
            val expected = ByteArray(bc.getOutputSize(plain.size))
            val n = bc.processBytes(plain, 0, plain.size, expected, 0)
            bc.doFinal(expected, n)
            val c = BlockCipher128.aes(key)
            val sealed = when (name) {
                "EAX" -> BlockModes.eaxEncrypt(c, nonce, ad, plain)
                "OCB" -> BlockModes.ocbEncrypt(c, nonce, ad, plain)
                else -> BlockModes.gcmEncrypt(c, nonce, ad, plain)
            }
            assertContentEquals(expected, sealed, "$name ${plain.size}")
            val open = when (name) {
                "EAX" -> BlockModes.eaxDecrypt(c, nonce, ad, sealed)
                "OCB" -> BlockModes.ocbDecrypt(c, nonce, ad, sealed)
                else -> BlockModes.gcmDecrypt(c, nonce, ad, sealed)
            }
            assertContentEquals(plain, open)
            val bad = sealed.copyOf().also { b -> b[b.size - 1] = (b[b.size - 1] + 1).toByte() }
            assertFailsWith<AuthenticationException> {
                when (name) {
                    "EAX" -> BlockModes.eaxDecrypt(c, nonce, ad, bad)
                    "OCB" -> BlockModes.ocbDecrypt(c, nonce, ad, bad)
                    else -> BlockModes.gcmDecrypt(c, nonce, ad, bad)
                }
            }
        }
        repeat(10) {
            val ikm = random.nextBytes(32)
            val salt = random.nextBytes(32)
            val info = random.nextBytes(5)
            val expected = ByteArray(40)
            HKDFBytesGenerator(SHA256Digest()).apply { init(HKDFParameters(ikm, salt, info)) }.generateBytes(expected, 0, 40)
            assertContentEquals(expected, BlockModes.hkdfSha256(ikm, salt, info, 40))
        }
    }

    @Test
    fun curve25519MatchesBouncyCastle() {
        val rng = SecureRandom()
        repeat(15) {
            val key = Ed25519PrivateKeyParameters(rng)
            val msg = random.nextBytes(random.nextInt(0, 200))
            val sig = Ed25519Signer().apply { init(true, key); update(msg, 0, msg.size) }.generateSignature()
            val pub = key.generatePublicKey().encoded
            assertTrue(Curve25519.verify(pub, msg, sig))
            assertFalse(Curve25519.verify(pub, msg + 1, sig))
            assertFalse(Curve25519.verify(pub, msg, sig.copyOf().also { s -> s[5] = (s[5] + 1).toByte() }))
            val a = X25519PrivateKeyParameters(rng)
            val b = X25519PrivateKeyParameters(rng)
            assertContentEquals(a.generatePublicKey().encoded, Curve25519.x25519Public(a.encoded))
            val shared = ByteArray(32).also { s -> a.generateSecret(b.generatePublicKey(), s, 0) }
            assertContentEquals(shared, Curve25519.x25519(a.encoded, b.generatePublicKey().encoded))
        }
        // RFC 8032 7.1 test 1 (empty message).
        val pub = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val sig = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        assertTrue(Curve25519.verify(pub, ByteArray(0), sig))
    }

    @Test
    fun ed25519RefusesSmallOrderKeysAsBouncyCastle() {
        // The points of order 1, 2, 4 and 8: with such a key, R = identity and S = 0 would pass for any message.
        val smallOrder = listOf(
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        ).map(::hex)
        val forged = hex("01" + "00".repeat(63))
        for (key in smallOrder) {
            for (msg in listOf("a".encodeToByteArray(), "another document".encodeToByteArray())) {
                // Bouncy Castle refuses such a key when it is read.
                val bc = runCatching {
                    Ed25519Signer().apply { init(false, Ed25519PublicKeyParameters(key, 0)); update(msg, 0, msg.size) }.verifySignature(forged)
                }.getOrElse { e -> assertTrue(e is IllegalArgumentException, e.toString()); false }
                assertFalse(bc)
                assertFalse(Curve25519.verify(key, msg, forged))
            }
        }
    }

    @Test
    fun bzip2MatchesBouncyCastle() {
        val inputs = listOf(
            ByteArray(0), "a".toByteArray(), ByteArray(1000) { 7 }, random.nextBytes(5000),
            ("長期保存內容 ".repeat(30_000)).toByteArray(), ByteArray(300_000) { (it % 7 + if (it % 1000 < 5) 1 else 0).toByte() },
            (0 until 20_000).joinToString(",").toByteArray(),
        )
        for (input in inputs) {
            val bos = ByteArrayOutputStream()
            CBZip2OutputStream(bos).use { it.write(input) }
            // Highly repetitive input makes Bouncy Castle fall back to randomised blocks.
            val stream = bos.toByteArray()
            assertContentEquals(input, Bzip2.decode(stream), "length ${input.size}")
        }
        assertFailsWith<Bzip2.Bzip2Exception> { Bzip2.decode("BZh9garbage".toByteArray()) }
    }

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
