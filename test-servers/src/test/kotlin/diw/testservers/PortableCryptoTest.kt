package diw.testservers

import diw.wallet.core.crypto.BigNat
import diw.wallet.core.crypto.WeierstrassCurve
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
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The pure Kotlin curve arithmetic the OpenPGP code still uses (until it moves to a maintained library) checked
 * against Bouncy Castle. Hashes and signature checks go through the crypto chain (CryptoChainTest).
 */
class PortableCryptoTest {
    private val random = Random(20261217)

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

    private operator fun Array<BigInteger>.component1() = this[0]
    private operator fun Array<BigInteger>.component2() = this[1]

}
