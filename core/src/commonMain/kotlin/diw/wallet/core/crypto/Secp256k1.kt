package diw.wallet.core.crypto

/** Ethereum address recovery (EIP-191 / personal_sign signatures) on secp256k1, without a platform library. */
object Secp256k1 {
    /** The 20-byte address of the key that made the 65-byte signature r || s || v over [hash], or null. */
    fun recoverAddress(hash: ByteArray, signature: ByteArray): ByteArray? {
        if (hash.size != 32 || signature.size != 65) return null
        val v = signature[64].toInt() and 0xFF
        val recId = when (v) {
            27, 28 -> v - 27
            0, 1 -> v
            else -> return null
        }
        val curve = WeierstrassCurve.SECP256K1
        val n = curve.n
        val r = BigNat.of(signature.copyOfRange(0, 32))
        val s = BigNat.of(signature.copyOfRange(32, 64))
        if (r.isZero || r >= n || s.isZero || s >= n) return null
        // R is the point with x = r and the parity recId names; Q = r^-1 (sR - eG).
        val point = curve.decompress(r, recId and 1 == 1) ?: return null
        if (curve.multiply(point, n) != null) return null
        val e = BigNat.of(hash) % n
        val rInv = curve.order.inv(r)
        val q = curve.sumOfTwoMultiplies(curve.g, curve.order.mul(curve.negate(e), rInv), point, curve.order.mul(s, rInv)) ?: return null
        val pub = curve.encodeUncompressed(q).copyOfRange(1, 65)
        return Hashes.keccak256(pub).copyOfRange(12, 32)
    }
}
