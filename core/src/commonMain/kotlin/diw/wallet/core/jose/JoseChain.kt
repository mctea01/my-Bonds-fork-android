package diw.wallet.core.jose

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.crypto.CurveOids

/** The JOSE primitives of [PlatformCrypto] on every platform, through the crypto chain ([CryptoChain]). */
internal object JoseChain {
    /** RS256, RS384, RS512 (PKCS #1 v1.5) and PS256, PS384, PS512 (PSS, MGF1 with the same hash, salt = hash size). */
    fun verifyRsa(alg: String, key: VerificationKey.Rsa, data: ByteArray, signature: ByteArray): Boolean {
        val (digest, pss) = when (alg) {
            "RS256" -> "SHA-256" to false
            "RS384" -> "SHA-384" to false
            "RS512" -> "SHA-512" to false
            "PS256" -> "SHA-256" to true
            "PS384" -> "SHA-384" to true
            "PS512" -> "SHA-512" to true
            else -> return false
        }
        val hash = CryptoChain.digest(digest, data)
        val result = if (pss) {
            CryptoChain.rsaPssVerify(key.modulus, key.exponent, digest, digest, hash.size, data, hash, signature)
        } else {
            CryptoChain.rsaPkcs1Verify(key.modulus, key.exponent, digest, data, hash, signature)
        }
        return result == true
    }

    fun sha256(data: ByteArray): ByteArray = CryptoChain.digest("SHA-256", data)

    fun decompressEcPoint(curveName: String, compressed: ByteArray): ByteArray {
        val oid = CurveOids.byName(curveName) ?: throw IllegalArgumentException("Unknown curve $curveName")
        return CryptoChain.ecUncompress(oid, compressed) ?: throw IllegalArgumentException("Invalid point on $curveName")
    }

    /** ECDSA with SHA-256 (raw r || s) for a key given by its affine coordinates. */
    fun verifyEcdsaRaw(curveName: String, x: ByteArray, y: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
        val oid = CurveOids.byName(curveName) ?: return false
        val size = CurveOids.size(oid) ?: return false
        fun pad(b: ByteArray): ByteArray? {
            var s = 0
            while (s < b.size - 1 && b[s].toInt() == 0) s++
            val v = b.copyOfRange(s, b.size)
            return if (v.size > size) null else ByteArray(size - v.size) + v
        }
        val point = byteArrayOf(4) + (pad(x) ?: return false) + (pad(y) ?: return false)
        if (signature.size != 2 * size) return false
        return CryptoChain.ecdsaVerify(oid, point, sha256(data), signature) == true
    }
}
