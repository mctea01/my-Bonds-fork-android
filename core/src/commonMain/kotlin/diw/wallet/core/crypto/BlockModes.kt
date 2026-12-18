package diw.wallet.core.crypto

import diw.wallet.core.pki.Digests

/** A 128-bit block cipher as the modes below use it. */
interface BlockCipher128 {
    fun encrypt(block: ByteArray, inOff: Int, out: ByteArray, outOff: Int)
    fun decrypt(block: ByteArray, inOff: Int, out: ByteArray, outOff: Int)

    companion object {
        fun aes(key: ByteArray): BlockCipher128 = object : BlockCipher128 {
            private val aes = Aes(key)
            override fun encrypt(block: ByteArray, inOff: Int, out: ByteArray, outOff: Int) = aes.encryptBlock(block, inOff, out, outOff)
            override fun decrypt(block: ByteArray, inOff: Int, out: ByteArray, outOff: Int) = aes.decryptBlock(block, inOff, out, outOff)
        }
    }
}

/** An authentication tag did not match: the data or the key is wrong. */
class AuthenticationException(message: String) : Exception(message)

/**
 * Block cipher modes in common code: OpenPGP CFB (RFC 9580 5.7, no resynchronisation), AES key wrap (RFC 3394), and
 * the AEAD modes of OpenPGP (EAX, OCB per RFC 7253, GCM per NIST SP 800-38D), with 16-byte tags. HMAC-SHA-256 and
 * HKDF (RFC 5869) for the keys of OpenPGP v2 encrypted data.
 */
object BlockModes {
    private const val BS = 16

    private fun xorInto(dst: ByteArray, src: ByteArray, srcOff: Int = 0, n: Int = BS) {
        for (i in 0 until n) dst[i] = (dst[i].toInt() xor src[srcOff + i].toInt()).toByte()
    }

    private fun xor(a: ByteArray, b: ByteArray): ByteArray = ByteArray(a.size) { (a[it].toInt() xor b[it].toInt()).toByte() }

    // ---------------------------------------------------------------- CFB

    /** CFB encryption with a zero IV and full-block feedback, as OpenPGP integrity-protected data uses it. */
    fun cfbEncrypt(cipher: BlockCipher128, data: ByteArray): ByteArray {
        val out = ByteArray(data.size)
        val fr = ByteArray(BS)
        val fre = ByteArray(BS)
        var p = 0
        while (p < data.size) {
            cipher.encrypt(fr, 0, fre, 0)
            val n = minOf(BS, data.size - p)
            for (i in 0 until n) {
                val c = (data[p + i].toInt() xor fre[i].toInt()).toByte()
                out[p + i] = c
                fr[i] = c
            }
            p += n
        }
        return out
    }

    fun cfbDecrypt(cipher: BlockCipher128, data: ByteArray): ByteArray {
        val out = ByteArray(data.size)
        val fr = ByteArray(BS)
        val fre = ByteArray(BS)
        var p = 0
        while (p < data.size) {
            cipher.encrypt(fr, 0, fre, 0)
            val n = minOf(BS, data.size - p)
            for (i in 0 until n) {
                val c = data[p + i]
                out[p + i] = (c.toInt() xor fre[i].toInt()).toByte()
                fr[i] = c
            }
            p += n
        }
        return out
    }

    // ---------------------------------------------------------------- key wrap

    /** AES key wrap (RFC 3394) with the default IV; [data] is a multiple of 8 bytes, at least 16. */
    fun keyWrap(kek: ByteArray, data: ByteArray): ByteArray {
        require(data.size >= 16 && data.size % 8 == 0) { "Key wrap input of ${data.size} bytes" }
        val aes = Aes(kek)
        val n = data.size / 8
        val a = ByteArray(8) { 0xA6.toByte() }
        val r = Array(n) { data.copyOfRange(8 * it, 8 * it + 8) }
        val b = ByteArray(16)
        for (j in 0..5) {
            for (i in 1..n) {
                a.copyInto(b, 0); r[i - 1].copyInto(b, 8)
                aes.encryptBlock(b, 0, b, 0)
                val t = (n * j + i).toLong()
                for (k in 0 until 8) a[k] = b[k]
                for (k in 0 until 8) a[7 - k] = (a[7 - k].toInt() xor ((t shr (8 * k)).toInt() and 0xFF)).toByte()
                r[i - 1] = b.copyOfRange(8, 16)
            }
        }
        return r.fold(a.copyOf()) { acc, x -> acc + x }
    }

    // ---------------------------------------------------------------- CMAC and EAX

    private fun dbl(s: ByteArray): ByteArray {
        val out = ByteArray(BS)
        var carry = 0
        for (i in BS - 1 downTo 0) {
            val v = s[i].toInt() and 0xFF
            out[i] = ((v shl 1) or carry).toByte()
            carry = v ushr 7
        }
        if (s[0].toInt() and 0x80 != 0) out[BS - 1] = (out[BS - 1].toInt() xor 0x87).toByte()
        return out
    }

    /** CMAC (NIST SP 800-38B) of [data]. */
    fun cmac(cipher: BlockCipher128, data: ByteArray): ByteArray {
        val l = ByteArray(BS).also { cipher.encrypt(ByteArray(BS), 0, it, 0) }
        val k1 = dbl(l)
        val k2 = dbl(k1)
        val n = if (data.isEmpty()) 1 else (data.size + BS - 1) / BS
        val complete = data.isNotEmpty() && data.size % BS == 0
        val x = ByteArray(BS)
        for (b in 0 until n - 1) {
            xorInto(x, data, b * BS)
            cipher.encrypt(x, 0, x, 0)
        }
        val last = ByteArray(BS)
        val start = (n - 1) * BS
        if (complete) {
            data.copyInto(last, 0, start, start + BS)
            xorInto(last, k1)
        } else {
            val rem = data.size - start
            data.copyInto(last, 0, start, start + rem)
            last[rem] = 0x80.toByte()
            xorInto(last, k2)
        }
        xorInto(x, last)
        cipher.encrypt(x, 0, x, 0)
        return x
    }

    private fun omac(cipher: BlockCipher128, t: Int, data: ByteArray): ByteArray = cmac(cipher, ByteArray(BS).also { it[BS - 1] = t.toByte() } + data)

    private fun ctr(cipher: BlockCipher128, counter: ByteArray, data: ByteArray, increment: (ByteArray) -> Unit): ByteArray {
        val out = ByteArray(data.size)
        val ctr = counter.copyOf()
        val ks = ByteArray(BS)
        var p = 0
        while (p < data.size) {
            cipher.encrypt(ctr, 0, ks, 0)
            val n = minOf(BS, data.size - p)
            for (i in 0 until n) out[p + i] = (data[p + i].toInt() xor ks[i].toInt()).toByte()
            increment(ctr)
            p += n
        }
        return out
    }

    private fun inc128(c: ByteArray) {
        for (i in BS - 1 downTo 0) {
            c[i] = (c[i] + 1).toByte()
            if (c[i].toInt() != 0) return
        }
    }

    private fun inc32(c: ByteArray) {
        for (i in BS - 1 downTo BS - 4) {
            c[i] = (c[i] + 1).toByte()
            if (c[i].toInt() != 0) return
        }
    }

    /** EAX encryption: ciphertext followed by the 16-byte tag. */
    fun eaxEncrypt(cipher: BlockCipher128, nonce: ByteArray, ad: ByteArray, plain: ByteArray): ByteArray {
        val n = omac(cipher, 0, nonce)
        val h = omac(cipher, 1, ad)
        val c = ctr(cipher, n, plain, ::inc128)
        val tag = xor(xor(n, omac(cipher, 2, c)), h)
        return c + tag
    }

    fun eaxDecrypt(cipher: BlockCipher128, nonce: ByteArray, ad: ByteArray, sealed: ByteArray): ByteArray {
        if (sealed.size < BS) throw AuthenticationException("EAX data shorter than its tag")
        val c = sealed.copyOfRange(0, sealed.size - BS)
        val n = omac(cipher, 0, nonce)
        val h = omac(cipher, 1, ad)
        val tag = xor(xor(n, omac(cipher, 2, c)), h)
        if (!tag.contentEquals(sealed.copyOfRange(sealed.size - BS, sealed.size))) throw AuthenticationException("EAX tag mismatch")
        return ctr(cipher, n, c, ::inc128)
    }

    // ---------------------------------------------------------------- OCB (RFC 7253)

    private class OcbKey(cipher: BlockCipher128) {
        val lStar = ByteArray(BS).also { cipher.encrypt(ByteArray(BS), 0, it, 0) }
        val lDollar = dbl(lStar)
        private val l = ArrayList<ByteArray>().apply { add(dbl(lDollar)) }
        fun l(i: Int): ByteArray {
            while (l.size <= i) l.add(dbl(l.last()))
            return l[i]
        }
    }

    private fun ntz(i: Long): Int = i.countTrailingZeroBits()

    private fun ocbHash(cipher: BlockCipher128, k: OcbKey, ad: ByteArray): ByteArray {
        val sum = ByteArray(BS)
        val offset = ByteArray(BS)
        val tmp = ByteArray(BS)
        val full = ad.size / BS
        for (i in 1..full) {
            xorInto(offset, k.l(ntz(i.toLong())))
            for (j in 0 until BS) tmp[j] = (ad[(i - 1) * BS + j].toInt() xor offset[j].toInt()).toByte()
            cipher.encrypt(tmp, 0, tmp, 0)
            xorInto(sum, tmp)
        }
        val rem = ad.size - full * BS
        if (rem > 0) {
            xorInto(offset, k.lStar)
            val block = ByteArray(BS)
            ad.copyInto(block, 0, full * BS, ad.size)
            block[rem] = 0x80.toByte()
            xorInto(block, offset)
            cipher.encrypt(block, 0, block, 0)
            xorInto(sum, block)
        }
        return sum
    }

    private fun ocbOffset0(cipher: BlockCipher128, nonce: ByteArray): ByteArray {
        require(nonce.size in 1..15) { "OCB nonce of ${nonce.size} bytes" }
        val full = ByteArray(BS)
        nonce.copyInto(full, BS - nonce.size)
        full[BS - 1 - nonce.size] = (full[BS - 1 - nonce.size].toInt() or 1).toByte()
        // A 128-bit tag puts zero in the first seven bits.
        val bottom = full[BS - 1].toInt() and 0x3F
        val top = full.copyOf().also { it[BS - 1] = (it[BS - 1].toInt() and 0xC0).toByte() }
        val ktop = ByteArray(BS).also { cipher.encrypt(top, 0, it, 0) }
        val stretch = ktop + ByteArray(8) { (ktop[it].toInt() xor ktop[it + 1].toInt()).toByte() }
        val out = ByteArray(BS)
        val byteShift = bottom / 8
        val bitShift = bottom % 8
        for (i in 0 until BS) {
            val a = stretch[i + byteShift].toInt() and 0xFF
            val b = stretch[i + byteShift + 1].toInt() and 0xFF
            out[i] = (if (bitShift == 0) a else ((a shl bitShift) or (b ushr (8 - bitShift))) and 0xFF).toByte()
        }
        return out
    }

    private fun ocb(cipher: BlockCipher128, nonce: ByteArray, ad: ByteArray, input: ByteArray, encrypt: Boolean): Pair<ByteArray, ByteArray> {
        val k = OcbKey(cipher)
        val offset = ocbOffset0(cipher, nonce)
        val checksum = ByteArray(BS)
        val out = ByteArray(input.size)
        val tmp = ByteArray(BS)
        val full = input.size / BS
        for (i in 1..full) {
            xorInto(offset, k.l(ntz(i.toLong())))
            val off = (i - 1) * BS
            for (j in 0 until BS) tmp[j] = (input[off + j].toInt() xor offset[j].toInt()).toByte()
            if (encrypt) cipher.encrypt(tmp, 0, tmp, 0) else cipher.decrypt(tmp, 0, tmp, 0)
            for (j in 0 until BS) out[off + j] = (tmp[j].toInt() xor offset[j].toInt()).toByte()
            xorInto(checksum, if (encrypt) input else out, off)
        }
        val rem = input.size - full * BS
        if (rem > 0) {
            xorInto(offset, k.lStar)
            val pad = ByteArray(BS).also { cipher.encrypt(offset, 0, it, 0) }
            val off = full * BS
            for (j in 0 until rem) out[off + j] = (input[off + j].toInt() xor pad[j].toInt()).toByte()
            val plain = if (encrypt) input else out
            val block = ByteArray(BS)
            plain.copyInto(block, 0, off, off + rem)
            block[rem] = 0x80.toByte()
            xorInto(checksum, block)
        }
        val t = xor(xor(checksum, offset), k.lDollar)
        cipher.encrypt(t, 0, t, 0)
        return out to xor(t, ocbHash(cipher, k, ad))
    }

    fun ocbEncrypt(cipher: BlockCipher128, nonce: ByteArray, ad: ByteArray, plain: ByteArray): ByteArray =
        ocb(cipher, nonce, ad, plain, true).let { (c, tag) -> c + tag }

    fun ocbDecrypt(cipher: BlockCipher128, nonce: ByteArray, ad: ByteArray, sealed: ByteArray): ByteArray {
        if (sealed.size < BS) throw AuthenticationException("OCB data shorter than its tag")
        val (p, tag) = ocb(cipher, nonce, ad, sealed.copyOfRange(0, sealed.size - BS), false)
        if (!tag.contentEquals(sealed.copyOfRange(sealed.size - BS, sealed.size))) throw AuthenticationException("OCB tag mismatch")
        return p
    }

    // ---------------------------------------------------------------- GCM

    private fun gmul(x: LongArray, y: LongArray): LongArray {
        var zh = 0L
        var zl = 0L
        var vh = y[0]
        var vl = y[1]
        for (i in 0 until 128) {
            val bit = if (i < 64) (x[0] ushr (63 - i)) and 1L else (x[1] ushr (127 - i)) and 1L
            if (bit == 1L) { zh = zh xor vh; zl = zl xor vl }
            val lsb = vl and 1L
            vl = (vl ushr 1) or (vh shl 63)
            vh = vh ushr 1
            if (lsb == 1L) vh = vh xor (0xE1L shl 56)
        }
        return longArrayOf(zh, zl)
    }

    private fun toLongs(b: ByteArray, off: Int = 0): LongArray {
        var h = 0L
        var l = 0L
        for (i in 0 until 8) h = (h shl 8) or (b[off + i].toLong() and 0xFF)
        for (i in 8 until 16) l = (l shl 8) or (b[off + i].toLong() and 0xFF)
        return longArrayOf(h, l)
    }

    private fun toBytes(v: LongArray): ByteArray = ByteArray(BS) { i -> (if (i < 8) v[0] ushr (56 - 8 * i) else v[1] ushr (120 - 8 * i)).toByte() }

    private fun ghash(h: LongArray, ad: ByteArray, c: ByteArray): ByteArray {
        var y = longArrayOf(0, 0)
        fun absorb(data: ByteArray) {
            var p = 0
            while (p < data.size) {
                val block = ByteArray(BS)
                data.copyInto(block, 0, p, minOf(p + BS, data.size))
                val x = toLongs(block)
                y = gmul(longArrayOf(y[0] xor x[0], y[1] xor x[1]), h)
                p += BS
            }
        }
        absorb(ad)
        absorb(c)
        y = gmul(longArrayOf(y[0] xor (ad.size.toLong() * 8), y[1] xor (c.size.toLong() * 8)), h)
        return toBytes(y)
    }

    private fun gcmJ0(nonce: ByteArray): ByteArray {
        require(nonce.size == 12) { "GCM nonce of ${nonce.size} bytes" }
        return nonce + byteArrayOf(0, 0, 0, 1)
    }

    fun gcmEncrypt(cipher: BlockCipher128, nonce: ByteArray, ad: ByteArray, plain: ByteArray): ByteArray {
        val h = toLongs(ByteArray(BS).also { cipher.encrypt(ByteArray(BS), 0, it, 0) })
        val j0 = gcmJ0(nonce)
        val c = ctr(cipher, j0.copyOf().also(::inc32), plain, ::inc32)
        val ej0 = ByteArray(BS).also { cipher.encrypt(j0, 0, it, 0) }
        return c + xor(ghash(h, ad, c), ej0)
    }

    fun gcmDecrypt(cipher: BlockCipher128, nonce: ByteArray, ad: ByteArray, sealed: ByteArray): ByteArray {
        if (sealed.size < BS) throw AuthenticationException("GCM data shorter than its tag")
        val c = sealed.copyOfRange(0, sealed.size - BS)
        val h = toLongs(ByteArray(BS).also { cipher.encrypt(ByteArray(BS), 0, it, 0) })
        val j0 = gcmJ0(nonce)
        val ej0 = ByteArray(BS).also { cipher.encrypt(j0, 0, it, 0) }
        if (!xor(ghash(h, ad, c), ej0).contentEquals(sealed.copyOfRange(sealed.size - BS, sealed.size))) throw AuthenticationException("GCM tag mismatch")
        return ctr(cipher, j0.copyOf().also(::inc32), c, ::inc32)
    }

    // ---------------------------------------------------------------- HMAC and HKDF

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val k = if (key.size > 64) Digests.digest(Digests.SHA256, key)!! else key
        val block = k.copyOf(64)
        val ipad = ByteArray(64) { (block[it].toInt() xor 0x36).toByte() }
        val opad = ByteArray(64) { (block[it].toInt() xor 0x5C).toByte() }
        return Digests.digest(Digests.SHA256, opad + Digests.digest(Digests.SHA256, ipad + data)!!)!!
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = hmacSha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        val out = ArrayList<Byte>()
        var t = ByteArray(0)
        var i = 1
        while (out.size < length) {
            t = hmacSha256(prk, t + info + byteArrayOf(i.toByte()))
            t.forEach { out.add(it) }
            i++
        }
        return out.subList(0, length).toByteArray()
    }
}
