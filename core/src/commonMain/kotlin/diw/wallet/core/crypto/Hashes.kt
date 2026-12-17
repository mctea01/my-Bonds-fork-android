package diw.wallet.core.crypto

/**
 * Hashes a platform may not offer: Keccak-256 (Ethereum, original padding) and SM3 (GB/T 32905). Pure Kotlin, used
 * where the platform has no implementation (iOS); the JVM targets keep Bouncy Castle.
 */
object Hashes {
    private val ROUND_CONSTANTS = longArrayOf(
        0x0000000000000001L, 0x0000000000008082L, -0x7fffffffffff7f76L, -0x7fffffff7fff8000L,
        0x000000000000808bL, 0x0000000080000001L, -0x7fffffff7fff7f7fL, -0x7fffffffffff7ff7L,
        0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
        0x000000008000808bL, -0x7fffffffffffff75L, -0x7fffffffffff7f77L, -0x7fffffffffff7ffdL,
        -0x7fffffffffff7ffeL, -0x7fffffffffffff80L, 0x000000000000800aL, -0x7fffffff7ffffff6L,
        -0x7fffffff7fff7f7fL, -0x7fffffffffff7f80L, 0x0000000080000001L, -0x7fffffff7fff7ff8L,
    )
    private val ROTATIONS = intArrayOf(0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)

    private fun keccakF(a: LongArray) {
        val b = LongArray(25)
        val c = LongArray(5)
        for (round in 0 until 24) {
            for (x in 0 until 5) c[x] = a[x] xor a[x + 5] xor a[x + 10] xor a[x + 15] xor a[x + 20]
            for (x in 0 until 5) {
                val d = c[(x + 4) % 5] xor c[(x + 1) % 5].rotateLeft(1)
                for (y in 0 until 25 step 5) a[y + x] = a[y + x] xor d
            }
            for (x in 0 until 5) for (y in 0 until 5) {
                val i = x + 5 * y
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[i].rotateLeft(ROTATIONS[i])
            }
            for (y in 0 until 25 step 5) for (x in 0 until 5) {
                a[y + x] = b[y + x] xor (b[y + (x + 1) % 5].inv() and b[y + (x + 2) % 5])
            }
            a[0] = a[0] xor ROUND_CONSTANTS[round]
        }
    }

    /** A Keccak sponge with [rateBytes] and domain padding byte [pad] (0x01 Keccak, 0x06 SHA-3). */
    private fun sponge(data: ByteArray, rateBytes: Int, pad: Byte, outBytes: Int): ByteArray {
        val state = LongArray(25)
        val padded = data.size + 1
        val total = ((padded + rateBytes - 1) / rateBytes) * rateBytes
        val msg = ByteArray(total)
        data.copyInto(msg)
        msg[data.size] = (msg[data.size].toInt() xor pad.toInt()).toByte()
        msg[total - 1] = (msg[total - 1].toInt() xor 0x80).toByte()
        for (block in 0 until total step rateBytes) {
            for (i in 0 until rateBytes / 8) {
                var lane = 0L
                for (k in 0 until 8) lane = lane or ((msg[block + i * 8 + k].toLong() and 0xFF) shl (8 * k))
                state[i] = state[i] xor lane
            }
            keccakF(state)
        }
        val out = ByteArray(outBytes)
        for (i in 0 until outBytes) out[i] = (state[i / 8] ushr (8 * (i % 8))).toByte()
        return out
    }

    fun keccak256(data: ByteArray): ByteArray = sponge(data, 136, 0x01, 32)

    fun sha3(bits: Int, data: ByteArray): ByteArray = when (bits) {
        224 -> sponge(data, 144, 0x06, 28)
        256 -> sponge(data, 136, 0x06, 32)
        384 -> sponge(data, 104, 0x06, 48)
        512 -> sponge(data, 72, 0x06, 64)
        else -> throw IllegalArgumentException("SHA3-$bits")
    }

    private val SM3_IV = intArrayOf(
        0x7380166f, 0x4914b2b9, 0x172442d7, -0x2575fa00, -0x5690cf44, 0x163138aa, -0x1c7211b3, -0x4f04f1b2,
    )

    fun sm3(data: ByteArray): ByteArray {
        val bitLen = data.size.toLong() * 8
        val total = ((data.size + 9 + 63) / 64) * 64
        val msg = ByteArray(total)
        data.copyInto(msg)
        msg[data.size] = 0x80.toByte()
        for (i in 0 until 8) msg[total - 1 - i] = (bitLen ushr (8 * i)).toByte()
        val v = SM3_IV.copyOf()
        val w = IntArray(68)
        val w1 = IntArray(64)
        for (block in 0 until total step 64) {
            for (j in 0 until 16) {
                w[j] = ((msg[block + 4 * j].toInt() and 0xFF) shl 24) or ((msg[block + 4 * j + 1].toInt() and 0xFF) shl 16) or
                    ((msg[block + 4 * j + 2].toInt() and 0xFF) shl 8) or (msg[block + 4 * j + 3].toInt() and 0xFF)
            }
            for (j in 16 until 68) {
                val x = w[j - 16] xor w[j - 9] xor w[j - 3].rotateLeft(15)
                w[j] = (x xor x.rotateLeft(15) xor x.rotateLeft(23)) xor w[j - 13].rotateLeft(7) xor w[j - 6]
            }
            for (j in 0 until 64) w1[j] = w[j] xor w[j + 4]
            var a = v[0]; var b = v[1]; var c = v[2]; var d = v[3]
            var e = v[4]; var f = v[5]; var g = v[6]; var h = v[7]
            for (j in 0 until 64) {
                val t = if (j < 16) 0x79cc4519 else 0x7a879d8a
                val ss1 = (a.rotateLeft(12) + e + t.rotateLeft(j % 32)).rotateLeft(7)
                val ss2 = ss1 xor a.rotateLeft(12)
                val ff = if (j < 16) a xor b xor c else (a and b) or (a and c) or (b and c)
                val gg = if (j < 16) e xor f xor g else (e and f) or (e.inv() and g)
                val tt1 = ff + d + ss2 + w1[j]
                val tt2 = gg + h + ss1 + w[j]
                d = c; c = b.rotateLeft(9); b = a; a = tt1
                h = g; g = f.rotateLeft(19); f = e; e = tt2 xor tt2.rotateLeft(9) xor tt2.rotateLeft(17)
            }
            v[0] = v[0] xor a; v[1] = v[1] xor b; v[2] = v[2] xor c; v[3] = v[3] xor d
            v[4] = v[4] xor e; v[5] = v[5] xor f; v[6] = v[6] xor g; v[7] = v[7] xor h
        }
        val out = ByteArray(32)
        for (i in 0 until 8) for (k in 0 until 4) out[4 * i + k] = (v[i] ushr (24 - 8 * k)).toByte()
        return out
    }
}
