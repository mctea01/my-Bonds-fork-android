package diw.wallet.core.crypto

/**
 * The AES block cipher (FIPS 197) in pure Kotlin with 32-bit tables built at start-up, for the modes that work block
 * by block (OpenPGP CFB, EAX, OCB, GCM) where a platform call per block would be slow. Not constant time: it is used
 * for data the holder encrypts or decrypts on their own device, not as a network-facing oracle.
 */
class Aes(key: ByteArray) {
    private val rounds = when (key.size) {
        16 -> 10
        24 -> 12
        32 -> 14
        else -> throw IllegalArgumentException("AES key of ${key.size} bytes")
    }
    private val ek = expand(key)
    private val dk = inverseSchedule(ek)

    private fun expand(key: ByteArray): IntArray {
        val nk = key.size / 4
        val total = 4 * (rounds + 1)
        val w = IntArray(total)
        for (i in 0 until nk) w[i] = load(key, 4 * i)
        var rcon = 1
        for (i in nk until total) {
            var t = w[i - 1]
            if (i % nk == 0) {
                t = subWord((t shl 8) or (t ushr 24)) xor (rcon shl 24)
                rcon = xtime(rcon)
            } else if (nk > 6 && i % nk == 4) t = subWord(t)
            w[i] = w[i - nk] xor t
        }
        return w
    }

    private fun inverseSchedule(e: IntArray): IntArray {
        val d = IntArray(e.size)
        for (r in 0..rounds) {
            for (c in 0 until 4) {
                val w = e[4 * (rounds - r) + c]
                d[4 * r + c] = if (r == 0 || r == rounds) w else
                    TD0[SBOX[w ushr 24]] xor TD1[SBOX[(w ushr 16) and 0xFF]] xor TD2[SBOX[(w ushr 8) and 0xFF]] xor TD3[SBOX[w and 0xFF]]
            }
        }
        return d
    }

    fun encryptBlock(input: ByteArray, inOff: Int, out: ByteArray, outOff: Int) {
        var s0 = load(input, inOff) xor ek[0]
        var s1 = load(input, inOff + 4) xor ek[1]
        var s2 = load(input, inOff + 8) xor ek[2]
        var s3 = load(input, inOff + 12) xor ek[3]
        var k = 4
        for (r in 1 until rounds) {
            val t0 = TE0[s0 ushr 24] xor TE1[(s1 ushr 16) and 0xFF] xor TE2[(s2 ushr 8) and 0xFF] xor TE3[s3 and 0xFF] xor ek[k]
            val t1 = TE0[s1 ushr 24] xor TE1[(s2 ushr 16) and 0xFF] xor TE2[(s3 ushr 8) and 0xFF] xor TE3[s0 and 0xFF] xor ek[k + 1]
            val t2 = TE0[s2 ushr 24] xor TE1[(s3 ushr 16) and 0xFF] xor TE2[(s0 ushr 8) and 0xFF] xor TE3[s1 and 0xFF] xor ek[k + 2]
            val t3 = TE0[s3 ushr 24] xor TE1[(s0 ushr 16) and 0xFF] xor TE2[(s1 ushr 8) and 0xFF] xor TE3[s2 and 0xFF] xor ek[k + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
            k += 4
        }
        store(last(s0, s1, s2, s3, SBOX) xor ek[k], out, outOff)
        store(last(s1, s2, s3, s0, SBOX) xor ek[k + 1], out, outOff + 4)
        store(last(s2, s3, s0, s1, SBOX) xor ek[k + 2], out, outOff + 8)
        store(last(s3, s0, s1, s2, SBOX) xor ek[k + 3], out, outOff + 12)
    }

    fun decryptBlock(input: ByteArray, inOff: Int, out: ByteArray, outOff: Int) {
        var s0 = load(input, inOff) xor dk[0]
        var s1 = load(input, inOff + 4) xor dk[1]
        var s2 = load(input, inOff + 8) xor dk[2]
        var s3 = load(input, inOff + 12) xor dk[3]
        var k = 4
        for (r in 1 until rounds) {
            val t0 = TD0[s0 ushr 24] xor TD1[(s3 ushr 16) and 0xFF] xor TD2[(s2 ushr 8) and 0xFF] xor TD3[s1 and 0xFF] xor dk[k]
            val t1 = TD0[s1 ushr 24] xor TD1[(s0 ushr 16) and 0xFF] xor TD2[(s3 ushr 8) and 0xFF] xor TD3[s2 and 0xFF] xor dk[k + 1]
            val t2 = TD0[s2 ushr 24] xor TD1[(s1 ushr 16) and 0xFF] xor TD2[(s0 ushr 8) and 0xFF] xor TD3[s3 and 0xFF] xor dk[k + 2]
            val t3 = TD0[s3 ushr 24] xor TD1[(s2 ushr 16) and 0xFF] xor TD2[(s1 ushr 8) and 0xFF] xor TD3[s0 and 0xFF] xor dk[k + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
            k += 4
        }
        store(last(s0, s3, s2, s1, INV_SBOX) xor dk[k], out, outOff)
        store(last(s1, s0, s3, s2, INV_SBOX) xor dk[k + 1], out, outOff + 4)
        store(last(s2, s1, s0, s3, INV_SBOX) xor dk[k + 2], out, outOff + 8)
        store(last(s3, s2, s1, s0, INV_SBOX) xor dk[k + 3], out, outOff + 12)
    }

    fun encryptBlock(block: ByteArray): ByteArray = ByteArray(16).also { encryptBlock(block, 0, it, 0) }

    fun decryptBlock(block: ByteArray): ByteArray = ByteArray(16).also { decryptBlock(block, 0, it, 0) }

    private companion object {
        val SBOX = IntArray(256)
        val INV_SBOX = IntArray(256)
        val TE0 = IntArray(256)
        val TE1 = IntArray(256)
        val TE2 = IntArray(256)
        val TE3 = IntArray(256)
        val TD0 = IntArray(256)
        val TD1 = IntArray(256)
        val TD2 = IntArray(256)
        val TD3 = IntArray(256)

        fun xtime(a: Int): Int = ((a shl 1) xor (if (a and 0x80 != 0) 0x11B else 0)) and 0xFF

        fun mul(a: Int, b: Int): Int {
            var x = a
            var y = b
            var r = 0
            while (y != 0) {
                if (y and 1 != 0) r = r xor x
                x = xtime(x)
                y = y ushr 1
            }
            return r
        }

        fun rotr8(v: Int): Int = (v ushr 8) or (v shl 24)

        init {
            // The S-box from the multiplicative inverse and the affine map, walking GF(2^8) by powers of 3.
            var p = 1
            var q = 1
            do {
                p = p xor xtime(p)
                q = q xor (q shl 1)
                q = q xor (q shl 2)
                q = q xor (q shl 4)
                q = q and 0xFF
                if (q and 0x80 != 0) q = q xor 0x09
                fun rotl(v: Int, s: Int) = ((v shl s) or (v ushr (8 - s))) and 0xFF
                SBOX[p] = (q xor rotl(q, 1) xor rotl(q, 2) xor rotl(q, 3) xor rotl(q, 4) xor 0x63) and 0xFF
            } while (p != 1)
            SBOX[0] = 0x63
            for (i in 0 until 256) INV_SBOX[SBOX[i]] = i
            for (i in 0 until 256) {
                val s = SBOX[i]
                val e = (mul(s, 2) shl 24) or (s shl 16) or (s shl 8) or mul(s, 3)
                TE0[i] = e; TE1[i] = rotr8(e); TE2[i] = rotr8(TE1[i]); TE3[i] = rotr8(TE2[i])
                val v = INV_SBOX[i]
                val d = (mul(v, 14) shl 24) or (mul(v, 9) shl 16) or (mul(v, 13) shl 8) or mul(v, 11)
                TD0[i] = d; TD1[i] = rotr8(d); TD2[i] = rotr8(TD1[i]); TD3[i] = rotr8(TD2[i])
            }
        }

        fun subWord(w: Int): Int =
            (SBOX[w ushr 24] shl 24) or (SBOX[(w ushr 16) and 0xFF] shl 16) or (SBOX[(w ushr 8) and 0xFF] shl 8) or SBOX[w and 0xFF]

        fun last(a: Int, b: Int, c: Int, d: Int, box: IntArray): Int =
            (box[a ushr 24] shl 24) or (box[(b ushr 16) and 0xFF] shl 16) or (box[(c ushr 8) and 0xFF] shl 8) or box[d and 0xFF]

        fun load(b: ByteArray, o: Int): Int =
            ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

        fun store(v: Int, b: ByteArray, o: Int) {
            b[o] = (v ushr 24).toByte(); b[o + 1] = (v ushr 16).toByte(); b[o + 2] = (v ushr 8).toByte(); b[o + 3] = v.toByte()
        }
    }
}
