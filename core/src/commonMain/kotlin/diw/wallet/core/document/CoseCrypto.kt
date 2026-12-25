package diw.wallet.core.document

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.crypto.CurveOids
import diw.wallet.core.document.c2pa.C2paCbor
import diw.wallet.core.document.c2pa.C2paCose
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.Signatures
import diw.wallet.core.x509.Der

/**
 * COSE_Sign1 signature checks shared by C2PA claim signatures and CAWG identity assertions. The key is read from the
 * signer's certificate and the primitive comes from the crypto chain (the Rust library, the maintained Kotlin
 * libraries, then the JVM providers), so every platform reports the same.
 */
internal object CoseCrypto {
    /**
     * Algorithms C2PA 12.3.1 (2.5) allows: ES256/384/512, ESP256/384/512 (RFC 9864), PS256/384/512, Ed25519 and
     * ML-DSA-44/65/87 (RFC 9964).
     */
    val ALLOWED = setOf(-7, -35, -36, -9, -51, -52, -37, -38, -39, -8, -48, -49, -50)

    private val CURVES = mapOf(-9 to CurveOids.P256, -51 to CurveOids.P384, -52 to CurveOids.P521)
    private val ML_DSA = mapOf(-48 to "2.16.840.1.101.3.4.3.17", -49 to "2.16.840.1.101.3.4.3.18", -50 to "2.16.840.1.101.3.4.3.19")
    private val ML_DSA_LEVEL = mapOf(-48 to 44, -49 to 65, -50 to 87)

    /** The key algorithm OID of [signer] and its parameter when that is an OID (the named curve of an EC key). */
    private fun keyAlgorithm(signer: Cert): Pair<String, String?> {
        val alg = Der.parse(signer.spki).children()[0].children()
        return alg[0].oid() to alg.getOrNull(1)?.takeIf { it.isUniversal(Der.OID) }?.oid()
    }

    /**
     * True when the key of [signer] is of the kind [algorithm] needs (C2PA 12.3.1): an EC key for ECDSA, on the
     * algorithm's own curve for ESP256/384/512 (any of P-256/384/521 for ES256/384/512, whose pairing validators may but
     * need not enforce); RSA of at least 2048 bits for PSS; Ed25519 for EdDSA; the same ML-DSA parameter set.
     */
    fun keyFits(algorithm: Int?, signer: Cert): Boolean = runCatching {
        val (oid, curve) = keyAlgorithm(signer)
        when (algorithm) {
            -7, -35, -36 -> oid == Signatures.EC_PUBLIC_KEY && curve in CURVES.values
            -9, -51, -52 -> oid == Signatures.EC_PUBLIC_KEY && curve == CURVES[algorithm]
            -37, -38, -39 -> (oid == Signatures.RSA || oid == Signatures.RSA_PSS) &&
                ((Signatures.key(signer.spki) as? Signatures.Key.Rsa)?.bits ?: 0) >= 2048
            -8 -> oid == Signatures.ED25519
            -48, -49, -50 -> oid == ML_DSA[algorithm]
            else -> false
        }
    }.getOrDefault(false)

    /**
     * Verifies a COSE signature (ECDSA raw r||s, RSASSA-PSS, Ed25519 or ML-DSA) with the key of [signer]; false, never an
     * exception, when the key does not fit the algorithm ([keyFits]), cannot be read, or no backend offers the primitive.
     */
    fun verify(algorithm: Int?, signature: ByteArray, toBeSigned: ByteArray, signer: Cert): Boolean =
        keyFits(algorithm, signer) && runCatching { check(algorithm, signature, toBeSigned, signer) }.getOrDefault(false)

    private fun check(algorithm: Int?, signature: ByteArray, toBeSigned: ByteArray, signer: Cert): Boolean {
        val digest = when (algorithm) {
            -7, -9, -37 -> "SHA-256"
            -35, -51, -38 -> "SHA-384"
            -36, -52, -39 -> "SHA-512"
            else -> null
        }
        return when (algorithm) {
            -7, -9, -35, -51, -36, -52 -> {
                val key = Signatures.key(signer.spki) as? Signatures.Key.Ec ?: return false
                if (signature.size != 2 * key.size || signature.all { it.toInt() == 0 }) return false
                CryptoChain.ecdsaVerify(key.curveOid, key.point, CryptoChain.digest(digest!!, toBeSigned), signature)
            }
            -37, -38, -39 -> {
                val key = Signatures.key(signer.spki) as? Signatures.Key.Rsa ?: return false
                val hash = CryptoChain.digest(digest!!, toBeSigned)
                CryptoChain.rsaPssVerify(key.modulus, key.exponent, digest, digest, hash.size, toBeSigned, hash, signature)
            }
            -8 -> {
                val key = Signatures.key(signer.spki) as? Signatures.Key.Ed25519 ?: return false
                CryptoChain.ed25519Verify(key.publicKey, toBeSigned, signature)
            }
            -48, -49, -50 -> CryptoChain.mlDsaVerify(ML_DSA_LEVEL.getValue(algorithm), signer.publicKeyBits, toBeSigned, signature)
            else -> false
        } == true
    }

    fun algorithmName(alg: Int?): String? = when (alg) {
        -7 -> "ES256"; -35 -> "ES384"; -36 -> "ES512"; -9 -> "ESP256"; -51 -> "ESP384"; -52 -> "ESP512"
        -37 -> "PS256"; -38 -> "PS384"; -39 -> "PS512"; -8 -> "EdDSA"; -48 -> "ML-DSA-44"; -49 -> "ML-DSA-65"; -50 -> "ML-DSA-87"
        else -> alg?.let { "COSE $it" }
    }

    /**
     * What a v2 time stamp (sigTst2) of a COSE signature may cover: the countersignature structure over the CBOR
     * byte string of the signature (C2PA 10.3.2.5, as c2pa-rs writes it), over the bare signature value, or the value.
     */
    fun v2Covered(cose: C2paCose): List<ByteArray> = listOf(
        C2paManifests.counterSigned(cose.protectedBytes, C2paCbor.bstr(cose.signature)),
        C2paManifests.counterSigned(cose.protectedBytes, cose.signature),
        cose.signature,
    )
}
