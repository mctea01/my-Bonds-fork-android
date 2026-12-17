package diw.wallet.core.crypto

/**
 * A small non-negative integer for the elliptic curve operations a platform offers no API for (iOS: secp256k1
 * signatures and address recovery, compressed point decoding). Only public values pass through it (signatures, keys, hashes), so
 * the arithmetic need not run in constant time. Limbs are 32 bits, least significant first.
 */
class BigNat private constructor(private val limbs: IntArray) : Comparable<BigNat> {
    val isZero: Boolean get() = limbs.all { it == 0 }

    fun bitLength(): Int {
        for (i in limbs.indices.reversed()) {
            if (limbs[i] != 0) return i * 32 + (32 - limbs[i].countLeadingZeroBits())
        }
        return 0
    }

    fun testBit(n: Int): Boolean {
        val i = n / 32
        return i < limbs.size && (limbs[i] ushr (n % 32)) and 1 == 1
    }

    private fun limb(i: Int): Long = if (i < limbs.size) limbs[i].toLong() and MASK else 0L

    override fun compareTo(other: BigNat): Int {
        for (i in maxOf(limbs.size, other.limbs.size) - 1 downTo 0) {
            val a = limb(i)
            val b = other.limb(i)
            if (a != b) return if (a < b) -1 else 1
        }
        return 0
    }

    override fun equals(other: Any?): Boolean = other is BigNat && compareTo(other) == 0

    override fun hashCode(): Int = toBytes(bitLength() / 8 + 1).contentHashCode()

    operator fun plus(other: BigNat): BigNat {
        val n = maxOf(limbs.size, other.limbs.size) + 1
        val out = IntArray(n)
        var carry = 0L
        for (i in 0 until n) {
            val s = limb(i) + other.limb(i) + carry
            out[i] = s.toInt()
            carry = s ushr 32
        }
        return BigNat(out)
    }

    /** this - other; requires this >= other. */
    operator fun minus(other: BigNat): BigNat {
        require(this >= other) { "negative result" }
        val out = IntArray(limbs.size)
        var borrow = 0L
        for (i in limbs.indices) {
            var d = limb(i) - other.limb(i) - borrow
            borrow = if (d < 0) { d += 1L shl 32; 1L } else 0L
            out[i] = d.toInt()
        }
        return BigNat(out)
    }

    operator fun times(other: BigNat): BigNat {
        val out = LongArray(limbs.size + other.limbs.size + 1)
        for (i in limbs.indices) {
            val a = limb(i)
            if (a == 0L) continue
            var carry = 0L
            for (j in other.limbs.indices) {
                val t = a * other.limb(j) + (out[i + j] and MASK) + carry
                out[i + j] = t and MASK
                carry = t ushr 32
            }
            var k = i + other.limbs.size
            while (carry != 0L) {
                val t = (out[k] and MASK) + carry
                out[k] = t and MASK
                carry = t ushr 32
                k++
            }
        }
        return BigNat(IntArray(out.size) { out[it].toInt() })
    }

    private fun shiftLeft1(): BigNat {
        val out = IntArray(limbs.size + 1)
        var carry = 0
        for (i in limbs.indices) {
            out[i] = (limbs[i] shl 1) or carry
            carry = limbs[i] ushr 31
        }
        out[limbs.size] = carry
        return BigNat(out)
    }

    /** this mod m by binary long division. */
    operator fun rem(m: BigNat): BigNat {
        require(!m.isZero) { "modulus is zero" }
        if (this < m) return this
        var r = ZERO
        for (bit in bitLength() - 1 downTo 0) {
            r = r.shiftLeft1()
            if (testBit(bit)) r = r + ONE
            if (r >= m) r -= m
        }
        return r
    }

    /** The value as exactly [n] limbs (the value must fit). */
    internal fun limbs(n: Int): IntArray = IntArray(n) { if (it < limbs.size) limbs[it] else 0 }

    fun toBytes(size: Int): ByteArray {
        val out = ByteArray(size)
        for (i in 0 until size) {
            val limb = i / 4
            if (limb < limbs.size) out[size - 1 - i] = (limbs[limb] ushr ((i % 4) * 8)).toByte()
        }
        return out
    }

    companion object {
        internal const val MASK = 0xFFFFFFFFL
        val ZERO = BigNat(IntArray(1))
        val ONE = BigNat(intArrayOf(1))

        /** An unsigned big-endian number. */
        fun of(bytes: ByteArray): BigNat {
            val n = (bytes.size + 3) / 4
            val out = IntArray(maxOf(n, 1))
            for (i in bytes.indices) {
                val b = bytes[bytes.size - 1 - i].toInt() and 0xFF
                out[i / 4] = out[i / 4] or (b shl ((i % 4) * 8))
            }
            return BigNat(out)
        }

        fun of(hex: String): BigNat = of(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())

        fun of(value: Long): BigNat = BigNat(intArrayOf(value.toInt(), (value ushr 32).toInt()))

        internal fun ofLimbs(limbs: IntArray): BigNat = BigNat(limbs.copyOf())
    }
}

/**
 * Arithmetic modulo the odd prime [p]. Products use Montgomery multiplication (CIOS) over fixed-size limbs, so a
 * signature check takes milliseconds rather than the seconds of plain long division.
 */
class PrimeField(val p: BigNat) {
    private companion object { const val MASK = 0xFFFFFFFFL }

    private val n = (p.bitLength() + 31) / 32
    private val pl = p.limbs(n)

    /** -p^-1 mod 2^32, by Newton's iteration (p is odd). */
    private val n0: Int = run {
        var x = 1
        repeat(5) { x *= 2 - pl[0] * x }
        -x
    }

    /** R^2 mod p with R = 2^(32n), to move a product back out of the Montgomery domain. */
    private val r2: IntArray = run {
        val bytes = ByteArray(8 * n + 1)
        bytes[0] = 1
        (BigNat.of(bytes) % p).limbs(n)
    }

    private fun montMul(a: IntArray, b: IntArray): IntArray {
        val t = LongArray(n + 2)
        for (i in 0 until n) {
            var carry = 0L
            val ai = a[i].toLong() and MASK
            for (j in 0 until n) {
                val v = t[j] + ai * (b[j].toLong() and MASK) + carry
                t[j] = v and MASK
                carry = v ushr 32
            }
            var v = t[n] + carry
            t[n] = v and MASK
            t[n + 1] += v ushr 32
            val m = (t[0] * (n0.toLong() and MASK)) and MASK
            v = t[0] + m * (pl[0].toLong() and MASK)
            carry = v ushr 32
            for (j in 1 until n) {
                v = t[j] + m * (pl[j].toLong() and MASK) + carry
                t[j - 1] = v and MASK
                carry = v ushr 32
            }
            v = t[n] + carry
            t[n - 1] = v and MASK
            t[n] = t[n + 1] + (v ushr 32)
            t[n + 1] = 0
        }
        val out = IntArray(n) { t[it].toInt() }
        // t < 2p: one conditional subtraction.
        var ge = t[n] != 0L
        if (!ge) {
            ge = true
            for (j in n - 1 downTo 0) {
                val x = out[j].toLong() and MASK
                val y = pl[j].toLong() and MASK
                if (x != y) { ge = x > y; break }
            }
        }
        if (ge) {
            var borrow = 0L
            for (j in 0 until n) {
                var d = (out[j].toLong() and MASK) - (pl[j].toLong() and MASK) - borrow
                borrow = if (d < 0) { d += 1L shl 32; 1L } else 0L
                out[j] = d.toInt()
            }
        }
        return out
    }

    private fun reduce(a: BigNat): BigNat = if (a.bitLength() <= p.bitLength() && a < p) a else a % p

    fun add(a: BigNat, b: BigNat): BigNat = (reduce(a) + reduce(b)).let { if (it >= p) it - p else it }
    fun sub(a: BigNat, b: BigNat): BigNat = reduce(a).let { x -> reduce(b).let { y -> if (x >= y) x - y else (x + p) - y } }
    fun mul(a: BigNat, b: BigNat): BigNat =
        BigNat.ofLimbs(montMul(montMul(reduce(a).limbs(n), reduce(b).limbs(n)), r2))

    fun pow(base: BigNat, exponent: BigNat): BigNat {
        var result = BigNat.ONE
        val b = base % p
        for (bit in exponent.bitLength() - 1 downTo 0) {
            result = mul(result, result)
            if (exponent.testBit(bit)) result = mul(result, b)
        }
        return result
    }

    /** The inverse by Fermat's little theorem. */
    fun inv(a: BigNat): BigNat {
        require(!(a % p).isZero) { "zero has no inverse" }
        return pow(a, p - BigNat.of(2))
    }

    /** A square root, for primes p = 3 (mod 4), or null when [a] is not a square. */
    fun sqrt(a: BigNat): BigNat? {
        require(p.testBit(0) && p.testBit(1)) { "only p = 3 mod 4" }
        val r = pow(a, (p + BigNat.ONE).quarter())
        return r.takeIf { mul(r, r) == a % p }
    }

    private fun BigNat.quarter(): BigNat {
        // (p + 1) / 4 by dividing the bytes: the value is exact.
        val bytes = toBytes(bitLength() / 8 + 1)
        var carry = 0
        val out = ByteArray(bytes.size)
        for (i in bytes.indices) {
            val cur = (carry shl 8) or (bytes[i].toInt() and 0xFF)
            out[i] = (cur / 4).toByte()
            carry = cur % 4
        }
        return BigNat.of(out)
    }
}

/** A short Weierstrass curve y^2 = x^3 + ax + b over GF(p) with base point (gx, gy) of order n. */
class WeierstrassCurve(
    p: String,
    a: String,
    b: String,
    gx: String,
    gy: String,
    n: String,
    val size: Int,
) {
    val field = PrimeField(BigNat.of(p))
    val a = BigNat.of(a)
    val b = BigNat.of(b)
    val n = BigNat.of(n)
    val order = PrimeField(this.n)
    val g = Point(BigNat.of(gx), BigNat.of(gy))

    /** An affine point; null stands for the point at infinity. */
    data class Point(val x: BigNat, val y: BigNat)

    /** Jacobian coordinates (X, Y, Z) with x = X/Z^2 and y = Y/Z^3; Z = 0 is the point at infinity. */
    private class Jac(val x: BigNat, val y: BigNat, val z: BigNat)

    private val infinity = Jac(BigNat.ONE, BigNat.ONE, BigNat.ZERO)

    fun isOnCurve(q: Point): Boolean {
        val f = field
        if (q.x >= f.p || q.y >= f.p) return false
        val left = f.mul(q.y, q.y)
        val right = f.add(f.add(f.mul(f.mul(q.x, q.x), q.x), f.mul(a, q.x)), b)
        return left == right
    }

    /** The point with [x] whose y has the parity [odd], or null when x is not on the curve. */
    fun decompress(x: BigNat, odd: Boolean): Point? {
        val f = field
        if (x >= f.p) return null
        val rhs = f.add(f.add(f.mul(f.mul(x, x), x), f.mul(a, x)), b)
        val y = f.sqrt(rhs) ?: return null
        val yy = if (y.isZero || y.testBit(0) == odd) y else f.p - y
        return Point(x, yy)
    }

    /** SEC 1 point decoding: 04 || X || Y, or 02/03 || X. */
    fun decode(encoded: ByteArray): Point? = when {
        encoded.size == 1 + 2 * size && encoded[0] == 4.toByte() ->
            Point(BigNat.of(encoded.copyOfRange(1, 1 + size)), BigNat.of(encoded.copyOfRange(1 + size, encoded.size))).takeIf { isOnCurve(it) }
        encoded.size == 1 + size && (encoded[0] == 2.toByte() || encoded[0] == 3.toByte()) ->
            decompress(BigNat.of(encoded.copyOfRange(1, encoded.size)), encoded[0] == 3.toByte())
        else -> null
    }

    fun encodeUncompressed(q: Point): ByteArray = byteArrayOf(4) + q.x.toBytes(size) + q.y.toBytes(size)

    private fun toJac(q: Point) = Jac(q.x, q.y, BigNat.ONE)

    private fun toAffine(q: Jac): Point? {
        if (q.z.isZero) return null
        val f = field
        val zi = f.inv(q.z)
        val zi2 = f.mul(zi, zi)
        return Point(f.mul(q.x, zi2), f.mul(q.y, f.mul(zi2, zi)))
    }

    private fun double(q: Jac): Jac {
        if (q.z.isZero || q.y.isZero) return infinity
        val f = field
        val y2 = f.mul(q.y, q.y)
        val s = f.mul(BigNat.of(4), f.mul(q.x, y2))
        val z2 = f.mul(q.z, q.z)
        val m = f.add(f.mul(BigNat.of(3), f.mul(q.x, q.x)), f.mul(a, f.mul(z2, z2)))
        val x3 = f.sub(f.mul(m, m), f.add(s, s))
        val y3 = f.sub(f.mul(m, f.sub(s, x3)), f.mul(BigNat.of(8), f.mul(y2, y2)))
        val z3 = f.mul(BigNat.of(2), f.mul(q.y, q.z))
        return Jac(x3, y3, z3)
    }

    private fun add(p1: Jac, p2: Jac): Jac {
        if (p1.z.isZero) return p2
        if (p2.z.isZero) return p1
        val f = field
        val z1z1 = f.mul(p1.z, p1.z)
        val z2z2 = f.mul(p2.z, p2.z)
        val u1 = f.mul(p1.x, z2z2)
        val u2 = f.mul(p2.x, z1z1)
        val s1 = f.mul(p1.y, f.mul(p2.z, z2z2))
        val s2 = f.mul(p2.y, f.mul(p1.z, z1z1))
        if (u1 == u2) return if (s1 == s2) double(p1) else infinity
        val h = f.sub(u2, u1)
        val r = f.sub(s2, s1)
        val h2 = f.mul(h, h)
        val h3 = f.mul(h2, h)
        val u1h2 = f.mul(u1, h2)
        val x3 = f.sub(f.sub(f.mul(r, r), h3), f.add(u1h2, u1h2))
        val y3 = f.sub(f.mul(r, f.sub(u1h2, x3)), f.mul(s1, h3))
        val z3 = f.mul(h, f.mul(p1.z, p2.z))
        return Jac(x3, y3, z3)
    }

    /** k1 * P1 + k2 * P2 (Shamir's trick); null for the point at infinity. */
    fun sumOfTwoMultiplies(p1: Point, k1: BigNat, p2: Point, k2: BigNat): Point? {
        val j1 = toJac(p1)
        val j2 = toJac(p2)
        val both = add(j1, j2)
        var acc = infinity
        for (bit in maxOf(k1.bitLength(), k2.bitLength()) - 1 downTo 0) {
            acc = double(acc)
            val b1 = k1.testBit(bit)
            val b2 = k2.testBit(bit)
            acc = when {
                b1 && b2 -> add(acc, both)
                b1 -> add(acc, j1)
                b2 -> add(acc, j2)
                else -> acc
            }
        }
        return toAffine(acc)
    }

    fun multiply(q: Point, k: BigNat): Point? = sumOfTwoMultiplies(q, k, q, BigNat.ZERO)

    /** ECDSA verification of [hash] (truncated to the order's length) with the raw signature r || s. */
    fun verify(q: Point, hash: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != 2 * size || !isOnCurve(q)) return false
        val r = BigNat.of(signature.copyOfRange(0, size))
        val s = BigNat.of(signature.copyOfRange(size, signature.size))
        if (r.isZero || s.isZero || r >= n || s >= n) return false
        val e = truncate(hash)
        val w = order.inv(s)
        val u1 = order.mul(e, w)
        val u2 = order.mul(r, w)
        val point = sumOfTwoMultiplies(g, u1, q, u2) ?: return false
        return point.x % n == r
    }

    /** The hash as an integer of the order's bit length (SEC 1, 4.1.4 step 5), reduced modulo n. */
    fun truncate(hash: ByteArray): BigNat {
        val bits = n.bitLength()
        var e = BigNat.of(hash)
        val extra = hash.size * 8 - bits
        if (extra > 0) {
            // Drop the low bits by shifting the big-endian bytes.
            val shifted = BigNat.of(hash.copyOfRange(0, (bits + 7) / 8))
            e = if (bits % 8 == 0) shifted else shiftRight(shifted, 8 - bits % 8)
        }
        return e % n
    }

    private fun shiftRight(v: BigNat, s: Int): BigNat {
        val bytes = v.toBytes(v.bitLength() / 8 + 1)
        val out = ByteArray(bytes.size)
        var carry = 0
        for (i in bytes.indices) {
            val cur = bytes[i].toInt() and 0xFF
            out[i] = ((cur ushr s) or (carry shl (8 - s))).toByte()
            carry = cur and ((1 shl s) - 1)
        }
        return BigNat.of(out)
    }

    fun negate(k: BigNat): BigNat = order.sub(BigNat.ZERO, k % n)

    companion object {
        val SECP256R1 = WeierstrassCurve(
            p = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            a = "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
            b = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            gx = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            gy = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            n = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            size = 32,
        )
        val SECP384R1 = WeierstrassCurve(
            p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            a = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
            b = "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            gx = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            gy = "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            n = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            size = 48,
        )
        val SECP256K1 = WeierstrassCurve(
            p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            a = "00",
            b = "07",
            gx = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            gy = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
            n = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            size = 32,
        )

        fun named(name: String): WeierstrassCurve? = when (name.lowercase()) {
            "secp256r1", "p-256", "prime256v1" -> SECP256R1
            "secp384r1", "p-384" -> SECP384R1
            "secp256k1" -> SECP256K1
            else -> null
        }
    }
}
