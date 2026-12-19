package diw.wallet.core.document.pgp

import diw.wallet.core.crypto.Aes
import diw.wallet.core.crypto.BigNat
import diw.wallet.core.crypto.BlockCipher128
import diw.wallet.core.crypto.BlockModes
import diw.wallet.core.crypto.Curve25519
import diw.wallet.core.crypto.PrimeField
import diw.wallet.core.crypto.WeierstrassCurve
import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.i18n.ct
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.util.Bzip2
import diw.wallet.core.util.ByteSink
import kotlin.io.encoding.Base64

/** ASCII armor (RFC 9580 6.2): the binary content of armored blocks. The CRC-24 line is optional and not enforced. */
internal object OpenPgpArmor {
    private val BLOCK = Regex("-----BEGIN PGP ([A-Z0-9 ,/]+)-----[\\s\\S]*?-----END PGP \\1-----")

    /** The text of each armored block in [data] (a file may hold several), or null when [data] is not armored text. */
    fun armoredBlocks(data: ByteArray): List<String>? {
        val text = runCatching { data.decodeToString(throwOnInvalidSequence = true) }.getOrNull() ?: return null
        if ("-----BEGIN PGP " !in text) return null
        return BLOCK.findAll(text).map { it.value }.toList()
    }

    /** The binary content of each armored block of [data], or [data] itself when it is binary. */
    fun blocks(data: ByteArray): List<ByteArray> =
        armoredBlocks(data)?.mapNotNull { runCatching { decode(it) }.getOrNull() } ?: listOf(data)

    /** The binary content of the first armored block, or [data] itself when it is not armored. */
    fun dearmor(data: ByteArray): ByteArray = blocks(data).firstOrNull() ?: ByteArray(0)

    /** One armored block: header lines up to the blank line, then base64 up to the checksum or the end line. */
    fun decode(block: String): ByteArray {
        val lines = block.lines().map { it.trimEnd('\r', ' ', '\t') }
        var i = 1
        if (i < lines.size && lines[i].isNotEmpty() && HEADER.matches(lines[i])) {
            while (i < lines.size && lines[i].isNotEmpty()) i++
        }
        val body = StringBuilder()
        while (i < lines.size) {
            val l = lines[i].trim()
            if (l.startsWith("-----END PGP ") || (l.startsWith("=") && l.length <= 5)) break
            body.append(l)
            i++
        }
        val clean = body.filter { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }.toString().trimEnd('=')
        val padded = clean + "=".repeat((4 - clean.length % 4) % 4)
        return Base64.decode(padded)
    }

    private val HEADER = Regex("^[A-Za-z0-9-]+: ?.*$")
}

/** A symmetric cipher for OpenPGP CFB: AES or TripleDES. */
internal class PgpCipher(val blockSize: Int, val encryptBlock: (ByteArray) -> ByteArray, val aes: Aes?) {
    companion object {
        fun keySize(alg: Int): Int? = when (alg) { 2 -> 24; 7 -> 16; 8 -> 24; 9 -> 32; else -> null }

        fun of(alg: Int, key: ByteArray): PgpCipher {
            val size = keySize(alg) ?: throw SigningException(ct("core_pgpj_session_failed") + OpenPgp.symmetricName(alg))
            if (key.size != size) throw SigningException(ct("core_pgpj_session_failed") + OpenPgp.symmetricName(alg) + " (${key.size})")
            return if (alg == 2) {
                PgpCipher(8, { b -> DocCrypto.desEdeCbc(true, key, ByteArray(8), b) }, null)
            } else {
                val aes = Aes(key)
                PgpCipher(16, { b -> ByteArray(16).also { aes.encryptBlock(b, 0, it, 0) } }, aes)
            }
        }
    }

    /** CFB with a zero IV and full-block feedback (SEIPD v1, RFC 9580 5.13.1). */
    fun cfb(data: ByteArray, encrypt: Boolean): ByteArray {
        val out = ByteArray(data.size)
        var fr = ByteArray(blockSize)
        var p = 0
        while (p < data.size) {
            val fre = encryptBlock(fr)
            val n = minOf(blockSize, data.size - p)
            val next = ByteArray(blockSize)
            for (i in 0 until n) {
                val o = (data[p + i].toInt() xor fre[i].toInt()).toByte()
                out[p + i] = o
                next[i] = if (encrypt) o else data[p + i]
            }
            fr = next
            p += n
        }
        return out
    }
}

/** Reading, decrypting and encrypting OpenPGP messages (RFC 9580 10.3, LibrePGP AEAD packets). */
internal object PgpMessages {
    /** Literal data larger than this is refused, so a compressed message cannot exhaust memory. */
    const val MAX_LITERAL = 256L * 1024 * 1024

    /** What a (decrypted) message holds: the literal data, the signatures and whether one-pass packets announced them. */
    class Content(val name: String?, val data: ByteArray?, val signatures: List<ByteArray>, val onePass: Boolean)

    /** Decompresses a compressed data packet body (RFC 9580 5.6): uncompressed, ZIP, ZLIB or BZip2. */
    fun decompress(body: ByteArray): ByteArray {
        if (body.isEmpty()) throw PgpFormatException("Empty compressed packet")
        val data = body.copyOfRange(1, body.size)
        return try {
            when (val alg = body[0].toInt() and 0xFF) {
                0 -> data
                1 -> PlatformCrypto.inflate(data, raw = true, maxBytes = MAX_LITERAL.toInt())
                2 -> PlatformCrypto.inflate(data, raw = false, maxBytes = MAX_LITERAL.toInt())
                3 -> Bzip2.decode(data, MAX_LITERAL)
                else -> throw PgpFormatException("Unknown compression algorithm $alg")
            }
        } catch (e: PgpFormatException) {
            throw e
        } catch (e: Exception) {
            if (e.message?.contains("exceeds") == true || e.message?.contains("too large") == true) throw SigningException(ct("core_pgpj_too_large"))
            throw PgpFormatException("Compressed data: " + (e.message ?: e::class.simpleName))
        }
    }

    /** The literal data packet body: format, file name, date and the data. */
    fun literal(body: ByteArray): Pair<String?, ByteArray> {
        if (body.size < 6) throw PgpFormatException("Truncated literal data")
        val n = body[1].toInt() and 0xFF
        if (2 + n + 4 > body.size) throw PgpFormatException("Truncated literal data")
        val name = body.copyOfRange(2, 2 + n).decodeToString().takeIf { it.isNotBlank() && it != "_CONSOLE" }
        val data = body.copyOfRange(2 + n + 4, body.size)
        if (data.size > MAX_LITERAL) throw SigningException(ct("core_pgpj_too_large"))
        return name to data
    }

    /** Walks a (decrypted) packet sequence: decompresses, takes the literal data and collects the signatures. */
    fun read(packets: List<PgpPacket>): Content {
        var name: String? = null
        var data: ByteArray? = null
        val signatures = ArrayList<ByteArray>()
        var onePass = false
        fun walk(list: List<PgpPacket>, depth: Int) {
            if (depth > 4) throw SigningException(ct("core_pgpj_too_deep"))
            for (p in list) when (p.tag) {
                8 -> walk(PgpReader.packets(decompress(p.body), lenient = true), depth + 1)
                11 -> literal(p.body).let { (n, d) -> name = n; data = d }
                2 -> signatures.add(p.body)
                4 -> onePass = true
                else -> {}
            }
        }
        walk(packets, 0)
        return Content(name, data, signatures, onePass)
    }

    fun plaintext(c: Content): OpenPgpPlaintext {
        val detached = if (c.signatures.isEmpty()) null else PgpBytes.concat(c.signatures.map { OpenPgpPackets.packet(2, it) })
        return OpenPgpPlaintext(c.name, c.data ?: throw SigningException(ct("core_pgpj_no_data")), detached)
    }

    // ---------------------------------------------------------------- decryption

    private fun aeadNonceSize(alg: Int): Int = when (alg) {
        1 -> 16
        2 -> 15
        3 -> 12
        else -> throw SigningException(ct("core_pgpj_session_failed") + "AEAD $alg")
    }

    private fun aead(alg: Int, c: BlockCipher128, nonce: ByteArray, ad: ByteArray, data: ByteArray, encrypt: Boolean): ByteArray = when (alg) {
        1 -> if (encrypt) BlockModes.eaxEncrypt(c, nonce, ad, data) else BlockModes.eaxDecrypt(c, nonce, ad, data)
        2 -> if (encrypt) BlockModes.ocbEncrypt(c, nonce, ad, data) else BlockModes.ocbDecrypt(c, nonce, ad, data)
        3 -> if (encrypt) BlockModes.gcmEncrypt(c, nonce, ad, data) else BlockModes.gcmDecrypt(c, nonce, ad, data)
        else -> throw SigningException(ct("core_pgpj_session_failed") + "AEAD $alg")
    }

    /**
     * Decrypts the encrypted data packet of [message] with a session key ([algorithm], 0 for AES-256, and [key]). SEIPD
     * v1 must pass its MDC, SEIPD v2 and the LibrePGP AEAD packet their tags; SED without integrity is refused.
     */
    fun decrypt(message: ByteArray, algorithm: Int, key: ByteArray): OpenPgpPlaintext {
        val packets = PgpReader.packets(OpenPgpArmor.dearmor(message), lenient = true).filter { it.tag != 10 }
        val data = packets.firstOrNull { it.tag in setOf(9, 18, 20) } ?: throw SigningException(ct("core_pgpj_not_encrypted"))
        if (packets.none { it.tag == 1 }) throw SigningException(ct("core_pgpj_no_pk_recipient"))
        if (data.tag == 9) throw SigningException(ct("core_pgpj_sed_refused"))
        val inner = try {
            when {
                data.tag == 18 && data.body.firstOrNull()?.toInt() == 1 -> seipd1(data.body, if (algorithm == 0) 9 else algorithm, key)
                data.tag == 18 && data.body.firstOrNull()?.toInt() == 2 -> seipd2(data.body, key)
                data.tag == 20 && data.body.firstOrNull()?.toInt() == 1 -> aeadPacket(data.body, key)
                else -> throw SigningException(ct("core_pgpj_not_encrypted"))
            }
        } catch (e: diw.wallet.core.crypto.AuthenticationException) {
            throw SigningException(ct("core_pgpj_mdc_failed"), e)
        }
        return plaintext(read(PgpReader.packets(inner, lenient = true)))
    }

    private fun seipd1(body: ByteArray, alg: Int, key: ByteArray): ByteArray {
        val cipher = PgpCipher.of(alg, key)
        val dec = cipher.cfb(body.copyOfRange(1, body.size), encrypt = false)
        val bs = cipher.blockSize
        val mdc = dec.size - 22
        if (mdc < bs + 2 || dec[mdc] != 0xD3.toByte() || dec[mdc + 1] != 0x14.toByte()) throw SigningException(ct("core_pgpj_mdc_failed"))
        val hash = DocCrypto.digest("SHA-1", dec.copyOfRange(0, mdc + 2))
        if (!hash.contentEquals(dec.copyOfRange(mdc + 2, dec.size))) throw SigningException(ct("core_pgpj_mdc_failed"))
        return dec.copyOfRange(bs + 2, mdc)
    }

    private class AeadParams(val sym: Int, val alg: Int, val chunkOctet: Int) {
        val chunkSize: Long get() = 1L shl (chunkOctet + 6)
    }

    private fun params(body: ByteArray): AeadParams {
        if (body.size < 4) throw PgpFormatException("Truncated AEAD packet")
        val p = AeadParams(body[1].toInt() and 0xFF, body[2].toInt() and 0xFF, body[3].toInt() and 0xFF)
        if (p.chunkOctet > 16) throw PgpFormatException("AEAD chunk size ${p.chunkOctet}")
        if (p.sym !in 7..9) throw SigningException(ct("core_pgpj_session_failed") + OpenPgp.symmetricName(p.sym))
        return p
    }

    /** Splits [data] (chunks with their tags, then the final tag) and decrypts chunk by chunk. */
    private fun chunks(
        p: AeadParams, cipher: BlockCipher128, data: ByteArray,
        nonce: (Long) -> ByteArray, ad: (Long) -> ByteArray, finalAd: (Long, Long) -> ByteArray,
    ): ByteArray {
        if (data.size < 16) throw SigningException(ct("core_pgpj_mdc_failed"))
        val sealed = data.size - 16
        val out = ByteSink(maxOf(16, sealed))
        var off = 0
        var index = 0L
        val step = p.chunkSize + 16
        while (off < sealed) {
            val n = minOf(step, (sealed - off).toLong()).toInt()
            if (n < 16) throw SigningException(ct("core_pgpj_mdc_failed"))
            out.write(aead(p.alg, cipher, nonce(index), ad(index), data.copyOfRange(off, off + n), encrypt = false))
            off += n
            index++
        }
        val plain = out.toByteArray()
        aead(p.alg, cipher, nonce(index), finalAd(index, plain.size.toLong()), data.copyOfRange(sealed, data.size), encrypt = false)
        return plain
    }

    /** SEIPD v2 (RFC 9580 5.13.2): HKDF-SHA256 message key, nonce = IV || chunk index. */
    private fun seipd2(body: ByteArray, sessionKey: ByteArray): ByteArray {
        val p = params(body)
        if (body.size < 36) throw PgpFormatException("Truncated SEIPD v2")
        val keySize = PgpCipher.keySize(p.sym)!!
        if (sessionKey.size != keySize) throw SigningException(ct("core_pgpj_session_failed") + OpenPgp.symmetricName(p.sym))
        val nonceSize = aeadNonceSize(p.alg)
        val info = byteArrayOf(0xD2.toByte(), 2, p.sym.toByte(), p.alg.toByte(), p.chunkOctet.toByte())
        val okm = BlockModes.hkdfSha256(sessionKey, body.copyOfRange(4, 36), info, keySize + nonceSize - 8)
        val cipher = BlockCipher128.aes(okm.copyOfRange(0, keySize))
        val iv = okm.copyOfRange(keySize, okm.size)
        return chunks(
            p, cipher, body.copyOfRange(36, body.size),
            nonce = { iv + PgpBytes.u64(it) },
            ad = { info },
            finalAd = { _, total -> info + PgpBytes.u64(total) },
        )
    }

    /** The LibrePGP AEAD encrypted data packet (tag 20, version 1): nonce = IV xor chunk index. */
    private fun aeadPacket(body: ByteArray, sessionKey: ByteArray): ByteArray {
        val p = params(body)
        val nonceSize = aeadNonceSize(p.alg)
        if (body.size < 4 + nonceSize) throw PgpFormatException("Truncated AEAD packet")
        if (sessionKey.size != PgpCipher.keySize(p.sym)) throw SigningException(ct("core_pgpj_session_failed") + OpenPgp.symmetricName(p.sym))
        val iv = body.copyOfRange(4, 4 + nonceSize)
        val head = byteArrayOf(0xD4.toByte(), 1, p.sym.toByte(), p.alg.toByte(), p.chunkOctet.toByte())
        fun nonce(i: Long): ByteArray = iv.copyOf().also { n ->
            val idx = PgpBytes.u64(i)
            for (k in 0 until 8) n[n.size - 8 + k] = (n[n.size - 8 + k].toInt() xor idx[k].toInt()).toByte()
        }
        return chunks(
            p, BlockCipher128.aes(sessionKey), body.copyOfRange(4 + nonceSize, body.size),
            nonce = ::nonce,
            ad = { head + PgpBytes.u64(it) },
            finalAd = { i, total -> head + PgpBytes.u64(i) + PgpBytes.u64(total) },
        )
    }

    // ---------------------------------------------------------------- encryption

    /**
     * Encrypts [data] to [keys] with AES-256: SEIPD v1 with an MDC and v3 PKESKs, or SEIPD v2 with OCB and v6 PKESKs
     * when any recipient key is v6 (RFC 9580 5.1 forbids v3 PKESKs for v6 keys).
     */
    fun encrypt(data: ByteArray, fileName: String, keys: List<PgpKey>, now: Long): ByteArray {
        val sym = 9
        val sessionKey = DocCrypto.randomBytes(32)
        val name = fileName.encodeToByteArray().let { b ->
            if (b.size <= 255) b else {
                var n = 255
                while (n > 0 && (b[n].toInt() and 0xC0) == 0x80) n--
                b.copyOf(n)
            }
        }
        val literal = OpenPgpPackets.packet(11, byteArrayOf('b'.code.toByte(), name.size.toByte()) + name + PgpBytes.u32(now) + data)
        val v6 = keys.any { it.version == 6 }
        val parts = ArrayList<ByteArray>()
        keys.forEach { parts.add(OpenPgpPackets.packet(1, pkesk(it, sym, sessionKey, v6))) }
        parts.add(OpenPgpPackets.packet(18, if (v6) seipd2Encrypt(sym, sessionKey, literal) else seipd1Encrypt(sym, sessionKey, literal)))
        return PgpBytes.concat(parts)
    }

    private fun seipd1Encrypt(sym: Int, key: ByteArray, plain: ByteArray): ByteArray {
        val cipher = PgpCipher.of(sym, key)
        val bs = cipher.blockSize
        val prefix = DocCrypto.randomBytes(bs).let { it + it.copyOfRange(bs - 2, bs) }
        val mdcInput = prefix + plain + byteArrayOf(0xD3.toByte(), 0x14)
        val full = mdcInput + DocCrypto.digest("SHA-1", mdcInput)
        return byteArrayOf(1) + cipher.cfb(full, encrypt = true)
    }

    private fun seipd2Encrypt(sym: Int, sessionKey: ByteArray, plain: ByteArray): ByteArray {
        val alg = 2
        val chunkOctet = 10
        val chunkSize = 1 shl (chunkOctet + 6)
        val salt = DocCrypto.randomBytes(32)
        val info = byteArrayOf(0xD2.toByte(), 2, sym.toByte(), alg.toByte(), chunkOctet.toByte())
        val okm = BlockModes.hkdfSha256(sessionKey, salt, info, 32 + 15 - 8)
        val cipher = BlockCipher128.aes(okm.copyOfRange(0, 32))
        val iv = okm.copyOfRange(32, okm.size)
        val out = ByteSink(plain.size + plain.size / chunkSize * 16 + 96)
        out.write(info, 1, 4)
        out.write(salt)
        var off = 0
        var index = 0L
        while (off < plain.size) {
            val n = minOf(chunkSize, plain.size - off)
            out.write(aead(alg, cipher, iv + PgpBytes.u64(index), info, plain.copyOfRange(off, off + n), encrypt = true))
            off += n
            index++
        }
        out.write(aead(alg, cipher, iv + PgpBytes.u64(index), info + PgpBytes.u64(plain.size.toLong()), ByteArray(0), encrypt = true))
        return out.toByteArray()
    }

    /** The PKESK packet body for [key]: v3 (key ID) or v6 (fingerprint). */
    private fun pkesk(key: PgpKey, sym: Int, sessionKey: ByteArray, v6: Boolean): ByteArray {
        val checksum = (sessionKey.sumOf { it.toInt() and 0xFF } and 0xFFFF).let { PgpBytes.u16(it) }
        val classic = if (v6) sessionKey + checksum else byteArrayOf(sym.toByte()) + sessionKey + checksum
        val fields = when (key.algorithm) {
            1, 2 -> {
                val n = BigNat.of(key.mpis[0])
                val k = (n.bitLength() + 7) / 8
                OpenPgpPackets.mpi(PrimeField(n).pow(BigNat.of(emePkcs1(classic, k)), BigNat.of(key.mpis[1])).toBytes(k))
            }
            16, 20 -> {
                val p = BigNat.of(key.mpis[0])
                val f = PrimeField(p)
                val k = (p.bitLength() + 7) / 8
                val e = BigNat.of(DocCrypto.randomBytes(k + 8)) % (p - BigNat.of(3)) + BigNat.of(2)
                val a = f.pow(BigNat.of(key.mpis[1]), e)
                val b = f.mul(f.pow(BigNat.of(key.mpis[2]), e), BigNat.of(emePkcs1(classic, k)))
                OpenPgpPackets.mpi(a.toBytes(k)) + OpenPgpPackets.mpi(b.toBytes(k))
            }
            18 -> ecdh(key, classic)
            25 -> {
                val recipient = key.point ?: throw SigningException(ct("core_pgpj_algorithm", key.algorithm))
                val eph = DocCrypto.randomBytes(32)
                val ephPub = Curve25519.x25519Public(eph)
                val shared = Curve25519.x25519(eph, recipient)
                val kek = BlockModes.hkdfSha256(ephPub + recipient + shared, ByteArray(0), "OpenPGP X25519".encodeToByteArray(), 16)
                val wrapped = BlockModes.keyWrap(kek, sessionKey)
                val tail = if (v6) wrapped else byteArrayOf(sym.toByte()) + wrapped
                ephPub + byteArrayOf(tail.size.toByte()) + tail
            }
            else -> throw SigningException(ct("core_pgpj_algorithm", OpenPgp.publicKeyAlgorithmName(key.algorithm)))
        }
        val head = if (v6) {
            byteArrayOf(6, (1 + key.fingerprint.size).toByte(), key.version.toByte()) + key.fingerprint
        } else {
            byteArrayOf(3) + key.keyId
        }
        return head + byteArrayOf(key.algorithm.toByte()) + fields
    }

    /** EME-PKCS1-v1_5 (RFC 8017 7.2.1): 00 02, non-zero random padding, 00, the message, [k] bytes in all. */
    private fun emePkcs1(m: ByteArray, k: Int): ByteArray {
        if (m.size > k - 11) throw SigningException(ct("core_pgpj_algorithm", "RSA ${k * 8}"))
        val ps = ByteArray(k - m.size - 3)
        var filled = 0
        while (filled < ps.size) {
            for (b in DocCrypto.randomBytes(ps.size - filled + 16)) {
                if (b != 0.toByte() && filled < ps.size) ps[filled++] = b
            }
        }
        return byteArrayOf(0, 2) + ps + byteArrayOf(0) + m
    }

    /** ECDH (RFC 9580 11.5, RFC 6637): ephemeral key, KDF over the shared secret, AES key wrap of the padded session key. */
    private fun ecdh(key: PgpKey, message: ByteArray): ByteArray {
        val oid = key.curveOid ?: throw SigningException(ct("core_pgpj_algorithm", key.algorithm))
        // KDF parameters after their size octet: reserved 01, hash, key wrap cipher.
        val kdf = key.kdf?.takeIf { it.size >= 3 && it[0].toInt() == 1 } ?: throw SigningException(ct("core_pgpp_no_kdf"))
        val hash = kdf[1].toInt() and 0xFF
        val sym = kdf[2].toInt() and 0xFF
        val kekSize = PgpCipher.keySize(sym)?.takeIf { sym in 7..9 } ?: throw SigningException(ct("core_pgpp_wrap_alg", sym))
        val point = key.point ?: throw SigningException(ct("core_pgpj_algorithm", key.algorithm))
        val oidText = PgpBytes.oidText(oid)
        val ephemeral: ByteArray
        val z: ByteArray
        if (oidText == PgpAlgorithms.CURVE25519_LEGACY) {
            if (point.size != 33 || point[0] != 0x40.toByte()) throw SigningException(ct("core_pgpp_curve"))
            val eph = DocCrypto.randomBytes(32)
            ephemeral = byteArrayOf(0x40) + Curve25519.x25519Public(eph)
            z = Curve25519.x25519(eph, point.copyOfRange(1, 33))
        } else {
            val curve = WeierstrassCurve.byOid(oidText) ?: throw SigningException(ct("core_pgpp_curve"))
            val q = curve.decode(point) ?: throw SigningException(ct("core_pgpp_curve"))
            val d = BigNat.of(DocCrypto.randomBytes(curve.size + 8)) % (curve.n - BigNat.ONE) + BigNat.ONE
            ephemeral = curve.encodeUncompressed(curve.multiply(curve.g, d) ?: throw SigningException(ct("core_pgpp_curve")))
            z = (curve.multiply(q, d) ?: throw SigningException(ct("core_pgpp_curve"))).x.toBytes(curve.size)
        }
        val param = byteArrayOf(oid.size.toByte()) + oid + byteArrayOf(18) + byteArrayOf(kdf.size.toByte()) + kdf +
            "Anonymous Sender    ".encodeToByteArray() + key.fingerprint
        val hashOid = PgpAlgorithms.hashOid(hash) ?: throw SigningException(ct("core_pgpp_hash_unsupported", hash))
        val kek = diw.wallet.core.pki.Digests.digest(hashOid, byteArrayOf(0, 0, 0, 1) + z + param)!!.copyOf(kekSize)
        val pad = 8 - message.size % 8
        val wrapped = BlockModes.keyWrap(kek, message + ByteArray(pad) { pad.toByte() })
        return OpenPgpPackets.mpi(ephemeral) + byteArrayOf(wrapped.size.toByte()) + wrapped
    }
}
