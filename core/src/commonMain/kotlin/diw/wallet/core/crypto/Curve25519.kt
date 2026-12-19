package diw.wallet.core.crypto

/**
 * Ed25519 signature verification (RFC 8032 5.1.7, cofactorless, canonical encodings only) and X25519 (RFC 7748) in
 * pure Kotlin over [PrimeField], for OpenPGP keys on every platform. Not constant time: X25519 here only makes
 * one-off ephemeral keys for encryption, and verification handles public data.
 */
object Curve25519 {
    private val P = BigNat.of("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
    private val F = PrimeField(P)
    private val L = BigNat.of("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")
    private val D = BigNat.of("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")
    private val D2 = F.add(D, D)
    private val SQRT_M1 = BigNat.of("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0")
    private val P58 = BigNat.of("0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd")
    private val PM2 = BigNat.of("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeb")
    private val BX = BigNat.of("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a")
    private val BY = BigNat.of("6666666666666666666666666666666666666666666666666666666666666658")
    private val A24 = BigNat.of(121_665L)

    private class Ext(val x: BigNat, val y: BigNat, val z: BigNat, val t: BigNat)

    private val IDENTITY = Ext(BigNat.ZERO, BigNat.ONE, BigNat.ONE, BigNat.ZERO)
    private val BASE = Ext(BX, BY, BigNat.ONE, F.mul(BX, BY))

    private fun le(b: ByteArray): BigNat = BigNat.of(b.reversedArray())

    private fun toLe(v: BigNat, size: Int = 32): ByteArray = v.toBytes(size).reversedArray()

    private fun add(p: Ext, q: Ext): Ext {
        val a = F.mul(F.sub(p.y, p.x), F.sub(q.y, q.x))
        val b = F.mul(F.add(p.y, p.x), F.add(q.y, q.x))
        val c = F.mul(F.mul(p.t, D2), q.t)
        val d = F.mul(F.add(p.z, p.z), q.z)
        val e = F.sub(b, a)
        val f = F.sub(d, c)
        val g = F.add(d, c)
        val h = F.add(b, a)
        return Ext(F.mul(e, f), F.mul(g, h), F.mul(f, g), F.mul(e, h))
    }

    private fun double(p: Ext): Ext {
        val a = F.mul(p.x, p.x)
        val b = F.mul(p.y, p.y)
        val zz = F.mul(p.z, p.z)
        val c = F.add(zz, zz)
        val h = F.add(a, b)
        val xy = F.add(p.x, p.y)
        val e = F.sub(h, F.mul(xy, xy))
        val g = F.sub(a, b)
        val f = F.add(c, g)
        return Ext(F.mul(e, f), F.mul(g, h), F.mul(f, g), F.mul(e, h))
    }

    private fun negate(p: Ext): Ext = Ext(F.sub(BigNat.ZERO, p.x), p.y, p.z, F.sub(BigNat.ZERO, p.t))

    /** [a]P + [b]Q by a joint double-and-add. */
    private fun twoMultiplies(p: Ext, a: BigNat, q: Ext, b: BigNat): Ext {
        val pq = add(p, q)
        var r = IDENTITY
        for (i in maxOf(a.bitLength(), b.bitLength()) - 1 downTo 0) {
            r = double(r)
            val x = a.testBit(i)
            val y = b.testBit(i)
            if (x && y) r = add(r, pq) else if (x) r = add(r, p) else if (y) r = add(r, q)
        }
        return r
    }

    private fun encode(p: Ext): ByteArray {
        val zi = F.inv(p.z)
        val x = F.mul(p.x, zi)
        val y = F.mul(p.y, zi)
        val out = toLe(y)
        if (x.testBit(0)) out[31] = (out[31].toInt() or 0x80).toByte()
        return out
    }

    private fun decode(b: ByteArray): Ext? {
        if (b.size != 32) return null
        val sign = (b[31].toInt() and 0x80) != 0
        val yb = b.copyOf().also { it[31] = (it[31].toInt() and 0x7F).toByte() }
        val y = le(yb)
        if (y >= P) return null
        val yy = F.mul(y, y)
        val u = F.sub(yy, BigNat.ONE)
        val v = F.add(F.mul(D, yy), BigNat.ONE)
        val v3 = F.mul(F.mul(v, v), v)
        val v7 = F.mul(F.mul(v3, v3), v)
        var x = F.mul(F.mul(u, v3), F.pow(F.mul(u, v7), P58))
        val vxx = F.mul(v, F.mul(x, x))
        when {
            vxx == u -> {}
            vxx == F.sub(BigNat.ZERO, u) -> x = F.mul(x, SQRT_M1)
            else -> return null
        }
        if (x.isZero && sign) return null
        if (x.testBit(0) != sign) x = F.sub(BigNat.ZERO, x)
        return Ext(x, y, BigNat.ONE, F.mul(x, y))
    }

    /** Whether [p] times the cofactor 8 is the identity. */
    private fun smallOrder(p: Ext): Boolean {
        val q = double(double(double(p)))
        return q.x.isZero && q.y == q.z
    }

    /** Whether [signature] (R || S, 64 bytes) by the Ed25519 public key [publicKey] (32 bytes) covers [message]. */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val a = decode(publicKey) ?: return false
        // A key of small order (the identity among them) lets R = identity, S = 0 pass for any message; Bouncy
        // Castle rejects such keys too.
        if (smallOrder(a)) return false
        val r = signature.copyOfRange(0, 32)
        if (decode(r) == null) return false
        val s = le(signature.copyOfRange(32, 64))
        if (s >= L) return false
        val h = le(diw.wallet.core.pki.Digests.digest(diw.wallet.core.pki.Digests.SHA512, r + publicKey + message)!!) % L
        val check = twoMultiplies(BASE, s, negate(a), h)
        return encode(check).contentEquals(r)
    }

    /** X25519 (RFC 7748 5): the scalar [k] (32 bytes, clamped here) times the u-coordinate [u]. */
    fun x25519(k: ByteArray, u: ByteArray): ByteArray {
        require(k.size == 32 && u.size == 32) { "X25519 needs 32-byte inputs" }
        val scalar = k.copyOf()
        scalar[0] = (scalar[0].toInt() and 248).toByte()
        scalar[31] = ((scalar[31].toInt() and 127) or 64).toByte()
        val kn = le(scalar)
        val x1 = le(u.copyOf().also { it[31] = (it[31].toInt() and 0x7F).toByte() }) % P
        var x2 = BigNat.ONE
        var z2 = BigNat.ZERO
        var x3 = x1
        var z3 = BigNat.ONE
        var swap = false
        for (t in 254 downTo 0) {
            val bit = kn.testBit(t)
            if (swap != bit) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = bit
            val a = F.add(x2, z2)
            val aa = F.mul(a, a)
            val b = F.sub(x2, z2)
            val bb = F.mul(b, b)
            val e = F.sub(aa, bb)
            val c = F.add(x3, z3)
            val d = F.sub(x3, z3)
            val da = F.mul(d, a)
            val cb = F.mul(c, b)
            val s1 = F.add(da, cb)
            x3 = F.mul(s1, s1)
            val s2 = F.sub(da, cb)
            z3 = F.mul(x1, F.mul(s2, s2))
            x2 = F.mul(aa, bb)
            z2 = F.mul(e, F.add(aa, F.mul(A24, e)))
        }
        if (swap) {
            x2 = x3; z2 = z3
        }
        return toLe(F.mul(x2, F.pow(z2, PM2)))
    }

    private val NINE = ByteArray(32).also { it[0] = 9 }

    /** The X25519 public key of the private key [k]. */
    fun x25519Public(k: ByteArray): ByteArray = x25519(k, NINE)
}
