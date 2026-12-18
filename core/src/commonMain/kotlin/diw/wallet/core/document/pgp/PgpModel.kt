package diw.wallet.core.document.pgp

import diw.wallet.core.crypto.BigNat
import diw.wallet.core.crypto.Curve25519
import diw.wallet.core.crypto.PrimeField
import diw.wallet.core.crypto.WeierstrassCurve
import diw.wallet.core.document.DocCrypto
import diw.wallet.core.pki.Digests
import diw.wallet.core.pki.Signatures
import diw.wallet.core.util.ByteSink

/** Malformed OpenPGP data. */
internal class PgpFormatException(message: String) : IllegalArgumentException(message)

/** One OpenPGP packet: its tag and body (partial lengths joined). */
internal class PgpPacket(val tag: Int, val body: ByteArray)

/** The packet grammar of RFC 9580 4.2: old and new headers, partial and indeterminate lengths. */
internal object PgpReader {
    /**
     * The packets of [data]. With [lenient], reading stops at the first malformed packet and returns those before
     * it; otherwise a malformed packet throws [PgpFormatException].
     */
    fun packets(data: ByteArray, lenient: Boolean = false): List<PgpPacket> {
        val out = ArrayList<PgpPacket>()
        var p = 0
        try {
            while (p < data.size) {
                val (packet, next) = next(data, p)
                out.add(packet)
                p = next
            }
        } catch (e: PgpFormatException) {
            if (!lenient) throw e
        }
        return out
    }

    /** The first packet of [data] and nothing else, or null when it does not parse. */
    fun first(data: ByteArray): PgpPacket? = runCatching { next(data, 0).first }.getOrNull()

    private fun next(b: ByteArray, start: Int): Pair<PgpPacket, Int> {
        var p = start
        fun byte(): Int {
            if (p >= b.size) throw PgpFormatException("Truncated packet header")
            return b[p++].toInt() and 0xFF
        }
        fun take(n: Long, sink: ByteSink) {
            if (n < 0 || n > b.size - p) throw PgpFormatException("Truncated packet")
            sink.write(b, p, n.toInt())
            p += n.toInt()
        }
        val h = byte()
        if (h and 0x80 == 0) throw PgpFormatException("Not an OpenPGP packet")
        val body = ByteSink(64)
        val tag: Int
        if (h and 0x40 != 0) {
            tag = h and 0x3F
            while (true) {
                val l1 = byte()
                when {
                    l1 < 192 -> { take(l1.toLong(), body); break }
                    l1 < 224 -> { take((((l1 - 192) shl 8) + byte() + 192).toLong(), body); break }
                    l1 == 255 -> {
                        var n = 0L
                        repeat(4) { n = (n shl 8) or byte().toLong() }
                        take(n, body)
                        break
                    }
                    else -> take(1L shl (l1 and 0x1F), body)
                }
            }
        } else {
            tag = (h shr 2) and 0x0F
            when (h and 0x03) {
                0 -> take(byte().toLong(), body)
                1 -> take(((byte() shl 8) or byte()).toLong(), body)
                2 -> {
                    var n = 0L
                    repeat(4) { n = (n shl 8) or byte().toLong() }
                    take(n, body)
                }
                else -> take((b.size - p).toLong(), body)
            }
        }
        return PgpPacket(tag, body.toByteArray()) to p
    }
}

internal object PgpBytes {
    fun u16(n: Int) = byteArrayOf((n shr 8).toByte(), n.toByte())

    fun u32(n: Long) = byteArrayOf((n shr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())

    fun u64(n: Long) = ByteArray(8) { (n ushr (56 - 8 * it)).toByte() }

    fun readU32(b: ByteArray, off: Int): Long {
        if (off + 4 > b.size) throw PgpFormatException("Truncated field")
        var n = 0L
        for (i in 0 until 4) n = (n shl 8) or (b[off + i].toLong() and 0xFF)
        return n
    }

    fun readU16(b: ByteArray, off: Int): Int {
        if (off + 2 > b.size) throw PgpFormatException("Truncated field")
        return ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
    }

    /** An MPI at [off]: its value bytes and the offset after it. */
    fun mpi(b: ByteArray, off: Int): Pair<ByteArray, Int> {
        val bits = readU16(b, off)
        val n = (bits + 7) / 8
        if (off + 2 + n > b.size) throw PgpFormatException("Truncated MPI")
        return b.copyOfRange(off + 2, off + 2 + n) to off + 2 + n
    }

    fun concat(parts: List<ByteArray>): ByteArray {
        val sink = ByteSink(parts.sumOf { it.size }.coerceAtLeast(16))
        parts.forEach { sink.write(it) }
        return sink.toByteArray()
    }

    fun leftPad(v: ByteArray, size: Int): ByteArray? {
        var start = 0
        while (start < v.size - size && v[start] == 0.toByte()) start++
        val t = v.copyOfRange(start, v.size)
        if (t.size > size) return null
        return ByteArray(size - t.size) + t
    }

    fun hex(b: ByteArray): String = b.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }.uppercase()

    fun oidText(oid: ByteArray): String {
        if (oid.isEmpty()) return ""
        val parts = ArrayList<Long>()
        val first = oid[0].toInt() and 0xFF
        parts.add((first / 40).toLong().coerceAtMost(2))
        parts.add((first - 40 * parts[0]).toLong())
        var v = 0L
        for (i in 1 until oid.size) {
            val c = oid[i].toInt() and 0xFF
            v = (v shl 7) or (c and 0x7F).toLong()
            if (c and 0x80 == 0) { parts.add(v); v = 0 }
        }
        return parts.joinToString(".")
    }
}

/**
 * A public key packet body (tag 6 or 14, or the public part of tag 5 or 7): v3, v4, LibrePGP v5 and v6 keys, with
 * the fingerprint and key ID as RFC 9580 5.5.4 defines them.
 */
internal class PgpKey private constructor(
    /** The public key packet body. */
    val body: ByteArray,
    val version: Int,
    val created: Long,
    val algorithm: Int,
    /** v3 keys only: validity in days, 0 for none. */
    val v3Days: Int,
    /** The algorithm-specific public fields. */
    val material: ByteArray,
) {
    val fingerprint: ByteArray
    val keyId: ByteArray

    init {
        when (version) {
            2, 3 -> {
                val (n, next) = PgpBytes.mpi(material, 0)
                val (e, _) = PgpBytes.mpi(material, next)
                fingerprint = DocCrypto.digest("MD5", n + e)
                keyId = if (n.size >= 8) n.copyOfRange(n.size - 8, n.size) else ByteArray(8 - n.size) + n
            }
            4 -> {
                fingerprint = DocCrypto.digest("SHA-1", byteArrayOf(0x99.toByte()) + PgpBytes.u16(body.size) + body)
                keyId = fingerprint.copyOfRange(12, 20)
            }
            5 -> {
                fingerprint = DocCrypto.digest("SHA-256", byteArrayOf(0x9A.toByte()) + PgpBytes.u32(body.size.toLong()) + body)
                keyId = fingerprint.copyOfRange(0, 8)
            }
            else -> {
                fingerprint = DocCrypto.digest("SHA-256", byteArrayOf(0x9B.toByte()) + PgpBytes.u32(body.size.toLong()) + body)
                keyId = fingerprint.copyOfRange(0, 8)
            }
        }
    }

    /** The key as a signature hashes it (RFC 9580 5.2.4). */
    fun hashed(): ByteArray = when (version) {
        5 -> byteArrayOf(0x9A.toByte()) + PgpBytes.u32(body.size.toLong()) + body
        6 -> byteArrayOf(0x9B.toByte()) + PgpBytes.u32(body.size.toLong()) + body
        else -> byteArrayOf(0x99.toByte()) + PgpBytes.u16(body.size) + body
    }

    /** The MPIs of an RSA, DSA or ElGamal key, in packet order. */
    val mpis: List<ByteArray> by lazy {
        val count = when (algorithm) { 1, 2, 3 -> 2; 16, 20 -> 3; 17 -> 4; else -> 0 }
        val out = ArrayList<ByteArray>()
        var off = 0
        repeat(count) { val (v, next) = PgpBytes.mpi(material, off); out.add(v); off = next }
        out
    }

    /** The curve OID of an ECDH, ECDSA or legacy EdDSA key. */
    val curveOid: ByteArray? by lazy {
        if (algorithm !in setOf(18, 19, 22) || material.isEmpty()) null
        else {
            val n = material[0].toInt() and 0xFF
            if (n == 0 || n == 0xFF || 1 + n > material.size) null else material.copyOfRange(1, 1 + n)
        }
    }

    /** The EC point (MPI value) of an ECDH, ECDSA or legacy EdDSA key, or the native key of 25519 and 448 keys. */
    val point: ByteArray? by lazy {
        when (algorithm) {
            18, 19, 22 -> curveOid?.let { PgpBytes.mpi(material, 1 + it.size).first }
            25, 26, 27, 28 -> material
            else -> null
        }
    }

    /** The ECDH KDF parameters (03 01 hash cipher). */
    val kdf: ByteArray? by lazy {
        if (algorithm != 18) null else curveOid?.let { oid ->
            val after = PgpBytes.mpi(material, 1 + oid.size).second
            if (after >= material.size) null else {
                val n = material[after].toInt() and 0xFF
                if (after + 1 + n > material.size) null else material.copyOfRange(after + 1, after + 1 + n)
            }
        }
    }

    /** Key size in bits: modulus or prime length, or the curve size. */
    val bits: Int by lazy {
        runCatching {
            when (algorithm) {
                1, 2, 3, 16, 17, 20 -> BigNat.of(mpis[0]).bitLength()
                25, 27 -> 255
                26, 28 -> 448
                else -> curveOid?.let { WeierstrassCurve.byOid(PgpBytes.oidText(it))?.n?.bitLength() } ?: 0
            }
        }.getOrDefault(0)
    }

    val canEncryptAlgorithm: Boolean get() = algorithm in ENCRYPTION_ALGORITHMS
    val canSignAlgorithm: Boolean get() = algorithm in SIGNING_ALGORITHMS

    companion object {
        val SIGNING_ALGORITHMS = setOf(1, 3, 17, 19, 22, 27, 28)
        val ENCRYPTION_ALGORITHMS = setOf(1, 2, 16, 20, 18, 21, 25, 26)

        /** A public key packet body. */
        fun parse(body: ByteArray): PgpKey = read(body, false).first

        /** The public key of a secret key packet body (tag 5 or 7), and its public body. */
        fun parseSecret(body: ByteArray): PgpKey = read(body, true).first

        private fun read(b: ByteArray, secret: Boolean): Pair<PgpKey, Int> {
            if (b.isEmpty()) throw PgpFormatException("Empty key packet")
            val version = b[0].toInt() and 0xFF
            return when (version) {
                2, 3 -> {
                    if (b.size < 8) throw PgpFormatException("Truncated v3 key")
                    val created = PgpBytes.readU32(b, 1)
                    val days = PgpBytes.readU16(b, 5)
                    val alg = b[7].toInt() and 0xFF
                    val end = materialEnd(b, 8, alg) ?: throw PgpFormatException("Unknown v3 key algorithm $alg")
                    val pub = b.copyOfRange(0, end)
                    PgpKey(pub, version, created, alg, days, pub.copyOfRange(8, end)) to end
                }
                4 -> {
                    if (b.size < 6) throw PgpFormatException("Truncated v4 key")
                    val created = PgpBytes.readU32(b, 1)
                    val alg = b[5].toInt() and 0xFF
                    val end = materialEnd(b, 6, alg) ?: if (secret) throw PgpFormatException("Unknown key algorithm $alg") else b.size
                    val pub = b.copyOfRange(0, end)
                    PgpKey(pub, 4, created, alg, 0, pub.copyOfRange(6, end)) to end
                }
                5, 6 -> {
                    if (b.size < 10) throw PgpFormatException("Truncated key")
                    val created = PgpBytes.readU32(b, 1)
                    val alg = b[5].toInt() and 0xFF
                    val len = PgpBytes.readU32(b, 6)
                    if (len > b.size - 10) throw PgpFormatException("Truncated key material")
                    val end = 10 + len.toInt()
                    val pub = b.copyOfRange(0, end)
                    PgpKey(pub, version, created, alg, 0, pub.copyOfRange(10, end)) to end
                }
                else -> throw PgpFormatException("Unsupported key version $version")
            }
        }

        /** Where the public fields of algorithm [alg] starting at [off] end; null for an unknown algorithm. */
        private fun materialEnd(b: ByteArray, off: Int, alg: Int): Int? {
            fun mpis(n: Int, from: Int): Int {
                var p = from
                repeat(n) { p = PgpBytes.mpi(b, p).second }
                return p
            }
            fun oid(from: Int): Int {
                if (from >= b.size) throw PgpFormatException("Truncated curve OID")
                val n = b[from].toInt() and 0xFF
                if (n == 0 || n == 0xFF || from + 1 + n > b.size) throw PgpFormatException("Bad curve OID")
                return from + 1 + n
            }
            fun fixed(n: Int): Int = if (off + n > b.size) throw PgpFormatException("Truncated key") else off + n
            return when (alg) {
                1, 2, 3 -> mpis(2, off)
                16, 20 -> mpis(3, off)
                17 -> mpis(4, off)
                19, 22 -> mpis(1, oid(off))
                18 -> {
                    val p = mpis(1, oid(off))
                    if (p >= b.size) throw PgpFormatException("Truncated KDF parameters")
                    val n = b[p].toInt() and 0xFF
                    if (p + 1 + n > b.size) throw PgpFormatException("Truncated KDF parameters")
                    p + 1 + n
                }
                25, 27 -> fixed(32)
                26 -> fixed(56)
                28 -> fixed(57)
                else -> null
            }
        }
    }
}

/** A signature packet (tag 2), v3, v4 or v6, with the subpackets the wallet uses. */
internal class PgpSig private constructor(
    val body: ByteArray,
    val version: Int,
    val type: Int,
    val keyAlgorithm: Int,
    val hashAlgorithm: Int,
    /** Creation time in epoch seconds. */
    val created: Long,
    /** v4 and v6: the hashed part of the packet (version through the hashed subpackets). */
    private val hashedPrefix: ByteArray,
    val hashed: List<Subpacket>,
    val unhashed: List<Subpacket>,
    private val v3KeyId: ByteArray?,
    val salt: ByteArray,
    /** The algorithm-specific signature fields. */
    val material: ByteArray,
) {
    class Subpacket(val type: Int, val critical: Boolean, val data: ByteArray)

    private fun hashedOf(type: Int) = hashed.lastOrNull { it.type == type }?.data

    /** Signature expiration time in seconds after creation, 0 for none. */
    val signatureExpiration: Long get() = hashedOf(3)?.takeIf { it.size >= 4 }?.let { PgpBytes.readU32(it, 0) } ?: 0L

    /** Key expiration time in seconds after key creation; null when the subpacket is absent. */
    val keyExpiration: Long? get() = hashedOf(9)?.takeIf { it.size >= 4 }?.let { PgpBytes.readU32(it, 0) }

    /** Key flags (first two octets), 0 when absent. */
    val keyFlags: Int get() = hashedOf(27)?.let { d -> (d.getOrNull(0)?.toInt()?.and(0xFF) ?: 0) or ((d.getOrNull(1)?.toInt()?.and(0xFF) ?: 0) shl 8) } ?: 0

    /** The reason code of a revocation, or null. */
    val revocationReason: Int? get() = hashedOf(29)?.getOrNull(0)?.toInt()?.and(0xFF)

    /** The issuer fingerprints (subpacket 33), from both areas. */
    val issuerFingerprints: List<ByteArray>
        get() = (hashed + unhashed).filter { it.type == 33 && it.data.size > 1 }.map { it.data.copyOfRange(1, it.data.size) }.distinctBy { it.contentHashCode() }

    /** The issuer key IDs: subpacket 16, the v3 key ID, or derived from an issuer fingerprint. */
    val issuerKeyIds: List<ByteArray>
        get() {
            val ids = ArrayList<ByteArray>()
            v3KeyId?.let { ids.add(it) }
            (hashed + unhashed).filter { it.type == 16 && it.data.size == 8 }.forEach { ids.add(it.data) }
            issuerFingerprints.forEach { f -> ids.add(if (f.size == 20) f.copyOfRange(12, 20) else f.copyOfRange(0, 8)) }
            return ids.distinctBy { it.contentHashCode() }
        }

    /** Signatures embedded in subpacket 32 (primary key binding back-signatures). */
    val embedded: List<PgpSig> get() = (hashed + unhashed).filter { it.type == 32 }.mapNotNull { runCatching { parse(it.data) }.getOrNull() }

    fun issuedBy(key: PgpKey): Boolean {
        val fprs = issuerFingerprints
        return if (fprs.isNotEmpty()) fprs.any { it.contentEquals(key.fingerprint) } else issuerKeyIds.any { it.contentEquals(key.keyId) }
    }

    val isCertification: Boolean get() = type in 0x10..0x13

    /** The digest of this signature over the already prepared [data] (document, key or user ID material). */
    fun digest(data: ByteArray): ByteArray? {
        val oid = PgpAlgorithms.hashOid(hashAlgorithm) ?: return null
        val input = when (version) {
            3 -> data + byteArrayOf(type.toByte()) + PgpBytes.u32(created)
            4 -> data + hashedPrefix + byteArrayOf(4, 0xFF.toByte()) + PgpBytes.u32(hashedPrefix.size.toLong())
            6 -> salt + data + hashedPrefix + byteArrayOf(6, 0xFF.toByte()) + PgpBytes.u32(hashedPrefix.size.toLong())
            else -> return null
        }
        return Digests.digest(oid, input)
    }

    companion object {
        fun parse(b: ByteArray): PgpSig {
            if (b.isEmpty()) throw PgpFormatException("Empty signature")
            val version = b[0].toInt() and 0xFF
            return when (version) {
                2, 3 -> {
                    if (b.size < 19 || b[1].toInt() != 5) throw PgpFormatException("Bad v3 signature")
                    val type = b[2].toInt() and 0xFF
                    val created = PgpBytes.readU32(b, 3)
                    val keyId = b.copyOfRange(7, 15)
                    PgpSig(b, 3, type, b[15].toInt() and 0xFF, b[16].toInt() and 0xFF, created, ByteArray(0), emptyList(), emptyList(), keyId, ByteArray(0), b.copyOfRange(19, b.size))
                }
                4, 6 -> {
                    val wide = version == 6
                    if (b.size < 6) throw PgpFormatException("Truncated signature")
                    val type = b[1].toInt() and 0xFF
                    val pk = b[2].toInt() and 0xFF
                    val hash = b[3].toInt() and 0xFF
                    var p = 4
                    val hLen = if (wide) PgpBytes.readU32(b, p).also { p += 4 } else PgpBytes.readU16(b, p).toLong().also { p += 2 }
                    if (hLen > b.size - p) throw PgpFormatException("Truncated hashed subpackets")
                    val hashedArea = b.copyOfRange(p, p + hLen.toInt())
                    p += hLen.toInt()
                    val prefix = b.copyOfRange(0, p)
                    val uLen = if (wide) PgpBytes.readU32(b, p).also { p += 4 } else PgpBytes.readU16(b, p).toLong().also { p += 2 }
                    if (uLen > b.size - p) throw PgpFormatException("Truncated unhashed subpackets")
                    val unhashedArea = b.copyOfRange(p, p + uLen.toInt())
                    p += uLen.toInt()
                    if (p + 2 > b.size) throw PgpFormatException("Truncated signature")
                    p += 2
                    var salt = ByteArray(0)
                    if (wide) {
                        if (p >= b.size) throw PgpFormatException("Truncated salt")
                        val n = b[p].toInt() and 0xFF
                        if (p + 1 + n > b.size) throw PgpFormatException("Truncated salt")
                        salt = b.copyOfRange(p + 1, p + 1 + n)
                        p += 1 + n
                    }
                    val hashed = subpackets(hashedArea)
                    val created = hashed.lastOrNull { it.type == 2 && it.data.size >= 4 }?.let { PgpBytes.readU32(it.data, 0) }
                        ?: throw PgpFormatException("Signature without creation time")
                    PgpSig(b, version, type, pk, hash, created, prefix, hashed, subpackets(unhashedArea), null, salt, b.copyOfRange(p, b.size))
                }
                else -> throw PgpFormatException("Unsupported signature version $version")
            }
        }

        private fun subpackets(area: ByteArray): List<Subpacket> {
            val out = ArrayList<Subpacket>()
            var p = 0
            while (p < area.size) {
                val l1 = area[p++].toInt() and 0xFF
                val len: Long = when {
                    l1 < 192 -> l1.toLong()
                    l1 < 255 -> {
                        if (p >= area.size) throw PgpFormatException("Truncated subpacket")
                        (((l1 - 192) shl 8) + (area[p++].toInt() and 0xFF) + 192).toLong()
                    }
                    else -> PgpBytes.readU32(area, p).also { p += 4 }
                }
                if (len < 1 || len > area.size - p) throw PgpFormatException("Bad subpacket length")
                val t = area[p].toInt() and 0xFF
                out.add(Subpacket(t and 0x7F, t and 0x80 != 0, area.copyOfRange(p + 1, p + len.toInt())))
                p += len.toInt()
            }
            return out
        }
    }
}

/** Algorithm numbers and the verification of each public-key signature algorithm. */
internal object PgpAlgorithms {
    fun hashOid(id: Int): String? = when (id) {
        1 -> Digests.MD5
        2 -> Digests.SHA1
        8 -> Digests.SHA256
        9 -> Digests.SHA384
        10 -> Digests.SHA512
        11 -> Digests.SHA224
        12 -> Digests.SHA3_256
        14 -> Digests.SHA3_512
        else -> null
    }

    /**
     * Whether [sig] verifies over [hash] with [key]: RSA PKCS#1 v1.5, DSA, ECDSA on the NIST and Brainpool curves,
     * and Ed25519 (legacy EdDSA and RFC 9580). Null when the algorithm or curve is not supported here.
     */
    fun verify(key: PgpKey, sig: PgpSig, hash: ByteArray): Boolean? {
        val m = sig.material
        return when (sig.keyAlgorithm) {
            1, 3 -> {
                if (key.algorithm !in setOf(1, 3)) return false
                val (s, _) = PgpBytes.mpi(m, 0)
                val n = BigNat.of(key.mpis[0])
                val rsa = Signatures.Key.Rsa(n, BigNat.of(key.mpis[1]), n.bitLength())
                Signatures.verifyRsaPkcs1(rsa, hashOid(sig.hashAlgorithm) ?: return null, hash, s)
            }
            17 -> {
                if (key.algorithm != 17) return false
                val (r, next) = PgpBytes.mpi(m, 0)
                val (s, _) = PgpBytes.mpi(m, next)
                dsaVerify(key.mpis, hash, BigNat.of(r), BigNat.of(s))
            }
            19 -> {
                if (key.algorithm != 19) return false
                val curve = WeierstrassCurve.byOid(PgpBytes.oidText(key.curveOid ?: return false)) ?: return null
                val q = curve.decode(key.point ?: return false) ?: return false
                val (r, next) = PgpBytes.mpi(m, 0)
                val (s, _) = PgpBytes.mpi(m, next)
                val raw = (PgpBytes.leftPad(r, curve.size) ?: return false) + (PgpBytes.leftPad(s, curve.size) ?: return false)
                curve.verify(q, hash, raw)
            }
            22 -> {
                if (key.algorithm != 22) return false
                if (PgpBytes.oidText(key.curveOid ?: return false) != ED25519_LEGACY) return null
                val pt = key.point ?: return false
                if (pt.size != 33 || pt[0] != 0x40.toByte()) return false
                val (r, next) = PgpBytes.mpi(m, 0)
                val (s, _) = PgpBytes.mpi(m, next)
                val raw = (PgpBytes.leftPad(r, 32) ?: return false) + (PgpBytes.leftPad(s, 32) ?: return false)
                Curve25519.verify(pt.copyOfRange(1, 33), hash, raw)
            }
            27 -> {
                if (key.algorithm != 27) return false
                if (m.size < 64) return false
                Curve25519.verify(key.point ?: return false, hash, m.copyOfRange(0, 64))
            }
            else -> null
        }
    }

    /** DSA (FIPS 186-4 4.7) with the hash truncated to the bit length of q. */
    private fun dsaVerify(params: List<ByteArray>, hash: ByteArray, r: BigNat, s: BigNat): Boolean {
        val p = BigNat.of(params[0])
        val q = BigNat.of(params[1])
        val g = BigNat.of(params[2])
        val y = BigNat.of(params[3])
        if (r.isZero || s.isZero || r >= q || s >= q || !p.testBit(0) || !q.testBit(0)) return false
        // The group and the key (FIPS 186-4 4.2, SP 800-89 5.3.1): q divides p - 1, g and y lie in the subgroup of
        // order q, neither is 1 or p - 1. With g = 1 or y = 1, r = s = 1 would verify for any message.
        val two = BigNat.ONE + BigNat.ONE
        val pMinus1 = p - BigNat.ONE
        if (q.bitLength() < 2 || q >= p || !(pMinus1 % q).isZero) return false
        if (g < two || g >= pMinus1 || y < two || y >= pMinus1) return false
        val fp = PrimeField(p)
        if (fp.pow(g, q) != BigNat.ONE || fp.pow(y, q) != BigNat.ONE) return false
        val qBits = q.bitLength()
        val hBytes = hash.copyOfRange(0, minOf(hash.size, (qBits + 7) / 8))
        var z = BigNat.of(hBytes)
        val extra = hBytes.size * 8 - qBits
        if (extra > 0) z = shiftRight(z, extra)
        val fq = PrimeField(q)
        val w = fq.inv(s)
        val u1 = fq.mul(z % q, w)
        val u2 = fq.mul(r, w)
        val v = fp.mul(fp.pow(g, u1), fp.pow(y, u2)) % q
        return v == r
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

    const val ED25519_LEGACY = "1.3.6.1.4.1.11591.15.1"
    const val CURVE25519_LEGACY = "1.3.6.1.4.1.3029.1.5.1"

    /**
     * Text as a canonical text signature (type 0x01) hashes it: a line feed not preceded by a carriage return becomes
     * CR LF; CR LF and a lone CR stay as they are, as Bouncy Castle signs and verifies.
     */
    fun canonicalText(data: ByteArray): ByteArray {
        val out = ByteSink(data.size + data.size / 32 + 16)
        var last = 0
        for (b in data) {
            val c = b.toInt() and 0xFF
            if (c == 10 && last != 13) out.write(13)
            out.write(c)
            last = c
        }
        return out.toByteArray()
    }
}
