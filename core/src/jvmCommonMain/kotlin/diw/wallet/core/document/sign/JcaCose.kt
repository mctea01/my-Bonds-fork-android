package diw.wallet.core.document.sign

import diw.wallet.core.document.Bc
import diw.wallet.core.i18n.ct
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.security.PrivateKey
import java.security.Provider
import java.security.Signature
import java.security.cert.X509Certificate

/**
 * Key types of JCA keys and COSE signatures with them: ECDSA on P-256, P-384 and P-521 (ES and ESP, RFC 9864) and
 * ML-DSA-44, 65 and 87 (RFC 9964, FIPS 204 pure with an empty context), for C2PA and CAWG.
 */
internal object JcaCose {
    private const val RSA = "1.2.840.113549.1.1.1"
    private const val EC = "1.2.840.10045.2.1"
    private val CURVES = mapOf("1.2.840.10045.3.1.7" to SignerKeyType.EC_P256, "1.3.132.0.34" to SignerKeyType.EC_P384, "1.3.132.0.35" to SignerKeyType.EC_P521)
    private val ML_DSA = mapOf(
        "2.16.840.1.101.3.4.3.17" to SignerKeyType.ML_DSA_44,
        "2.16.840.1.101.3.4.3.18" to SignerKeyType.ML_DSA_65,
        "2.16.840.1.101.3.4.3.19" to SignerKeyType.ML_DSA_87,
    )

    /** The key type of a certificate's public key; other keys are refused with a message. */
    fun typeOf(certificate: X509Certificate): SignerKeyType {
        val der = certificate.publicKey.encoded
        if (OfdSigning.isSm2Key(der)) return SignerKeyType.SM2
        val spki = SubjectPublicKeyInfo.getInstance(der)
        val oid = spki.algorithm.algorithm.id
        ML_DSA[oid]?.let { return it }
        return when (oid) {
            RSA -> SignerKeyType.RSA
            EC -> {
                val curve = (spki.algorithm.parameters as? ASN1ObjectIdentifier)?.id
                CURVES[curve] ?: throw SigningException(ct("core_key_curve_unsupported", curve ?: "-"))
            }
            else -> throw SigningException(ct("core_key_type_unsupported", certificate.publicKey.algorithm))
        }
    }

    /** The JCA signature name and raw ECDSA half size (0: not ECDSA) of COSE [algorithm] with a [type] key, or null. */
    private fun jca(type: SignerKeyType, algorithm: Int): Pair<String, Int>? = when {
        type == SignerKeyType.EC_P256 && (algorithm == -7 || algorithm == -9) -> "SHA256withECDSA" to 32
        type == SignerKeyType.EC_P384 && (algorithm == -35 || algorithm == -51) -> "SHA384withECDSA" to 48
        type == SignerKeyType.EC_P521 && (algorithm == -36 || algorithm == -52) -> "SHA512withECDSA" to 66
        type == SignerKeyType.ML_DSA_44 && algorithm == -48 -> "ML-DSA-44" to 0
        type == SignerKeyType.ML_DSA_65 && algorithm == -49 -> "ML-DSA-65" to 0
        type == SignerKeyType.ML_DSA_87 && algorithm == -50 -> "ML-DSA-87" to 0
        else -> null
    }

    /**
     * Signs [data] with [key] for COSE [algorithm], with the key's own [provider] first (a token or the platform
     * keystore), then Bouncy Castle (software keys), and checks the signature against [certificate]. Null when the
     * algorithm does not fit the key.
     */
    fun sign(key: PrivateKey, provider: Provider?, certificate: X509Certificate, type: SignerKeyType, algorithm: Int, data: ByteArray): ByteArray? {
        val (name, half) = jca(type, algorithm) ?: return null
        val makers = listOfNotNull<() -> Signature>(
            provider?.let { p -> { Signature.getInstance(name, p) } },
            { Signature.getInstance(name) },
            { Signature.getInstance(name, Bc.provider) },
        )
        var last: Exception? = null
        for (make in makers) {
            val der = try {
                make().run { initSign(key); update(data); sign() }
            } catch (e: Exception) {
                last = e
                continue
            }
            val ok = runCatching { Signature.getInstance(name, Bc.provider).run { initVerify(certificate.publicKey); update(data); verify(der) } }.getOrDefault(false)
            if (!ok) throw SigningException(ct("core_jds_mismatch"))
            return if (half == 0) der else raw(der, half)
        }
        throw SigningException(ct("core_jds_sign_failed") + (last?.message ?: name), last)
    }

    /** An ECDSA signature as the fixed-length r||s of COSE (RFC 9053 2.1). */
    fun raw(der: ByteArray, half: Int): ByteArray {
        val seq = ASN1Sequence.getInstance(der)
        fun part(i: Int): ByteArray {
            val v = ASN1Integer.getInstance(seq.getObjectAt(i)).positiveValue.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
            if (v.size > half) throw SigningException(ct("core_c2pa_ecdsa_format"))
            return ByteArray(half - v.size) + v
        }
        return part(0) + part(1)
    }
}
