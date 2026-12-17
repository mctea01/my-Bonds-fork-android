package diw.testservers

import diw.wallet.core.crypto.BigNat
import diw.wallet.core.crypto.Hashes
import diw.wallet.core.crypto.Secp256k1
import diw.wallet.core.crypto.WeierstrassCurve
import diw.wallet.core.document.DocCrypto
import org.bouncycastle.crypto.digests.KeccakDigest
import org.bouncycastle.crypto.digests.SM3Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.crypto.digests.SHA256Digest
import java.math.BigInteger
import java.security.MessageDigest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The pure Kotlin hashes and curve arithmetic that iOS uses (no platform API there) checked against Bouncy Castle
 * and the JDK, which the JVM targets use for the same operations.
 */
class PortableCryptoTest {
    private val random = Random(20261217)
    private val lengths = (0..300).toList() + listOf(1000, 4096, 65537)

    private fun bc(digest: org.bouncycastle.crypto.Digest, data: ByteArray): ByteArray {
        digest.update(data, 0, data.size)
        return ByteArray(digest.digestSize).also { digest.doFinal(it, 0) }
    }

    @Test
    fun keccakSha3AndSm3MatchBouncyCastle() {
        for (n in lengths) {
            val data = random.nextBytes(n)
            assertContentEquals(bc(KeccakDigest(256), data), Hashes.keccak256(data), "Keccak-256, $n bytes")
            assertContentEquals(bc(SM3Digest(), data), Hashes.sm3(data), "SM3, $n bytes")
            for (bits in listOf(224, 256, 384, 512)) {
                assertContentEquals(MessageDigest.getInstance("SHA3-$bits").digest(data), Hashes.sha3(bits, data), "SHA3-$bits, $n bytes")
            }
        }
        // GB/T 32905 example 1: "abc".
        assertEquals("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0", Hashes.sm3("abc".encodeToByteArray()).toHexString())
    }

    private fun bcCurve(name: String) = CustomNamedCurves.getByName(name)

    private fun raw(v: BigInteger, size: Int): ByteArray = org.bouncycastle.util.BigIntegers.asUnsignedByteArray(size, v)

    @Test
    fun pointDecodingMatchesBouncyCastle() {
        for ((name, curve) in listOf("secp256r1" to WeierstrassCurve.SECP256R1, "secp384r1" to WeierstrassCurve.SECP384R1, "secp256k1" to WeierstrassCurve.SECP256K1)) {
            val x9 = bcCurve(name)
            repeat(8) {
                val d = BigInteger(x9.n.bitLength() - 1, java.util.Random(random.nextLong()))
                val q = x9.g.multiply(d).normalize()
                val compressed = q.getEncoded(true)
                val decoded = assertNotNull(curve.decode(compressed), name)
                assertContentEquals(q.getEncoded(false), curve.encodeUncompressed(decoded), name)
                assertContentEquals(q.getEncoded(false), curve.encodeUncompressed(assertNotNull(curve.decode(q.getEncoded(false)))), name)
            }
        }
    }

    @Test
    fun ecdsaVerificationMatchesBouncyCastle() {
        for ((name, curve) in listOf("secp256r1" to WeierstrassCurve.SECP256R1, "secp384r1" to WeierstrassCurve.SECP384R1, "secp256k1" to WeierstrassCurve.SECP256K1)) {
            val x9 = bcCurve(name)
            val domain = ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
            repeat(4) {
                val d = BigInteger(x9.n.bitLength() - 1, java.util.Random(random.nextLong()))
                val q = x9.g.multiply(d).normalize()
                val hash = MessageDigest.getInstance("SHA-256").digest(random.nextBytes(64))
                val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest())).apply { init(true, ECPrivateKeyParameters(d, domain)) }
                val (r, s) = signer.generateSignature(hash)
                val signature = raw(r, curve.size) + raw(s, curve.size)
                val point = WeierstrassCurve.Point(BigNat.of(q.affineXCoord.encoded), BigNat.of(q.affineYCoord.encoded))
                assertTrue(curve.verify(point, hash, signature), name)
                val bad = signature.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
                assertFalse(curve.verify(point, hash, bad), name)
                assertFalse(curve.verify(point, hash.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, signature), name)
            }
        }
    }

    @Test
    fun addressRecoveryMatchesTheJvmImplementation() {
        val x9 = bcCurve("secp256k1")
        val domain = ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
        repeat(6) {
            val d = BigInteger(255, java.util.Random(random.nextLong()))
            val hash = Hashes.keccak256(random.nextBytes(40))
            val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest())).apply { init(true, ECPrivateKeyParameters(d, domain)) }
            val (r, s) = signer.generateSignature(hash)
            val expected = Hashes.keccak256(x9.g.multiply(d).normalize().getEncoded(false).copyOfRange(1, 65)).copyOfRange(12, 32)
            val found = (27..28).map { v -> raw(r, 32) + raw(s, 32) + byteArrayOf(v.toByte()) }
                .firstOrNull { sig -> Secp256k1.recoverAddress(hash, sig)?.contentEquals(expected) == true }
            val sig = assertNotNull(found, "one of v = 27, 28 recovers the signer")
            assertContentEquals(DocCrypto.ecRecoverAddress(hash, sig), Secp256k1.recoverAddress(hash, sig))
        }
    }

    private operator fun Array<BigInteger>.component1() = this[0]
    private operator fun Array<BigInteger>.component2() = this[1]

    private fun ByteArray.toHexString() = joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
}
