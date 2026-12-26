package diw.wallet.core.document.sign

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.crypto.CurveOids
import diw.wallet.core.document.CoseCrypto
import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.DerWriter
import diw.wallet.core.pki.Signatures
import diw.wallet.core.x509.Der

/**
 * A [DocumentSigner] over a software key read from a key file ([Pkcs12]): RSA, ECDSA on P-256, P-384 and P-521, SM2,
 * and ML-DSA (COSE signatures only, as on the JVM). Signatures come from the crypto chain (EC and SM2 keys from the Rust library first; RSA keys from the
 * platform's provider, whose private operations are constant time) and each one is checked against the certificate
 * before it is returned.
 */
class SoftwareKeySigner(
    private val key: Pkcs12.PrivateKey,
    override val certificateChain: List<ByteArray>,
    override val source: SignerSource,
) : DocumentSigner {
    private val certificate: Cert = certificateChain.firstOrNull()?.let { Cert.orNull(it) } ?: throw SigningException(ct("core_key_no_certificate"))
    override val keyType: SignerKeyType = typeOf(certificate)

    init {
        val fits = when (key) {
            is Pkcs12.PrivateKey.Rsa -> keyType == SignerKeyType.RSA
            is Pkcs12.PrivateKey.Ec -> CURVES[key.curveOid] == keyType
            is Pkcs12.PrivateKey.MlDsa -> ML_DSA_TYPES[key.level] == keyType
        }
        if (!fits) throw SigningException(ct("core_jds_mismatch"))
    }

    override suspend fun sign(data: ByteArray): ByteArray {
        if (!keyType.general) throw SigningException(ct("core_key_c2pa_only"))
        val (signature, algorithm) = when (keyType) {
            SignerKeyType.RSA -> rsa(data, pss = false) to RSA_SHA256
            SignerKeyType.SM2 -> derSignature(sm2(data)) to SM2_SM3
            else -> derSignature(ecdsa(data, "SHA-256")) to ECDSA_SHA256
        }
        if (Signatures.verify(certificate.spki, DerWriter.algorithm(algorithm), data, signature) != true) throw SigningException(ct("core_jds_mismatch"))
        return signature
    }

    /** PS256: RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt; checked against the certificate. */
    override suspend fun signRsaPss(data: ByteArray): ByteArray? {
        if (keyType != SignerKeyType.RSA) return null
        val signature = rsa(data, pss = true)
        if (!CoseCrypto.verify(-37, signature, data, certificate)) throw SigningException(ct("core_jds_mismatch"))
        return signature
    }

    /** ES256/ESP256 on P-256, ES384/ESP384 on P-384 and ES512/ESP512 on P-521 (raw r||s); null for other pairs. */
    override suspend fun signCose(algorithm: Int, data: ByteArray): ByteArray? {
        if (key is Pkcs12.PrivateKey.MlDsa) {
            // ML-DSA-44, 65 and 87 are COSE -48, -49 and -50 (RFC 9964), pure with an empty context.
            if (algorithm != ML_DSA_COSE[key.level]) return null
            val signature = CryptoChain.mlDsaSign(key.level, key.seed, data, sign = true)
                ?: throw SigningException(ct("core_jds_sign_failed") + "ML-DSA")
            if (!CoseCrypto.verify(algorithm, signature, data, certificate)) throw SigningException(ct("core_jds_mismatch"))
            return signature
        }
        val digest = when {
            keyType == SignerKeyType.EC_P256 && (algorithm == -7 || algorithm == -9) -> "SHA-256"
            keyType == SignerKeyType.EC_P384 && (algorithm == -35 || algorithm == -51) -> "SHA-384"
            keyType == SignerKeyType.EC_P521 && (algorithm == -36 || algorithm == -52) -> "SHA-512"
            else -> return null
        }
        val signature = ecdsa(data, digest)
        if (!CoseCrypto.verify(algorithm, signature, data, certificate)) throw SigningException(ct("core_jds_mismatch"))
        return signature
    }

    private fun rsa(data: ByteArray, pss: Boolean): ByteArray {
        val k = key as Pkcs12.PrivateKey.Rsa
        return CryptoChain.rsaSign(k.pkcs1, "SHA-256", pss, data) ?: throw SigningException(ct("core_jds_sign_failed") + if (pss) "RSASSA-PSS" else "RSA")
    }

    private fun ecdsa(data: ByteArray, digest: String): ByteArray {
        val k = key as Pkcs12.PrivateKey.Ec
        return CryptoChain.ecdsaSign(k.curveOid, k.scalar, digest, data) ?: throw SigningException(ct("core_jds_sign_failed") + "ECDSA")
    }

    private fun sm2(data: ByteArray): ByteArray {
        val k = key as Pkcs12.PrivateKey.Ec
        return CryptoChain.sm2Sign(k.scalar, Signatures.SM2_DEFAULT_ID, data) ?: throw SigningException(ct("core_jds_sign_failed") + "SM2")
    }

    companion object {
        private const val RSA_SHA256 = "1.2.840.113549.1.1.11"
        private const val ECDSA_SHA256 = "1.2.840.10045.4.3.2"
        private const val SM2_SM3 = "1.2.156.10197.1.501"
        private val ML_DSA_TYPES = mapOf(44 to SignerKeyType.ML_DSA_44, 65 to SignerKeyType.ML_DSA_65, 87 to SignerKeyType.ML_DSA_87)
        private val ML_DSA_COSE = mapOf(44 to -48, 65 to -49, 87 to -50)
        private val CURVES = mapOf(
            CurveOids.P256 to SignerKeyType.EC_P256, CurveOids.P384 to SignerKeyType.EC_P384,
            CurveOids.P521 to SignerKeyType.EC_P521, CurveOids.SM2 to SignerKeyType.SM2,
        )

        /** The key type of [certificate]'s public key; other keys are refused with a message. */
        fun typeOf(certificate: Cert): SignerKeyType {
            val alg = Der.parse(certificate.spki).children()[0].children()
            val oid = alg[0].oid()
            val curve = alg.getOrNull(1)?.takeIf { it.isUniversal(Der.OID) }?.oid()
            return when (oid) {
                Signatures.RSA -> SignerKeyType.RSA
                Signatures.EC_PUBLIC_KEY, Signatures.SM2_KEY -> CURVES[curve ?: if (oid == Signatures.SM2_KEY) CurveOids.SM2 else ""]
                    ?: throw SigningException(ct("core_key_curve_unsupported", curve ?: "-"))
                in Pkcs12.ML_DSA -> ML_DSA_TYPES.getValue(Pkcs12.ML_DSA.getValue(oid))
                else -> throw SigningException(ct("core_key_type_unsupported", oid))
            }
        }

        /** An ECDSA or SM2 signature r || s as the DER Ecdsa-Sig-Value (SEC 1, GB/T 35276). */
        fun derSignature(raw: ByteArray): ByteArray {
            val half = raw.size / 2
            return DerWriter.sequence(DerWriter.integer(raw.copyOfRange(0, half)), DerWriter.integer(raw.copyOfRange(half, raw.size)))
        }
    }
}
