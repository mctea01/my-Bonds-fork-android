package diw.wallet.core.holder

import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.w3c.W3cVcCredential
import kotlinx.io.bytestring.ByteString
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.EcPublicKeyOkp
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey

/**
 * The signature algorithms of device keys, most interoperable first: the one table that key creation, proofs,
 * presentations, DIDs, verification and advertised metadata read, so an algorithm is added here and nowhere else.
 * A credential is bound to one key, so each copy of a credential has exactly one of these.
 *
 * ML-DSA is FIPS 204 in the JOSE and COSE form of RFC 9964 (key type AKP).
 */
enum class KeyAlgorithm(
    /** JOSE name, also used for display and records. */
    val jose: String,
    /** The curve of an elliptic curve key; null for a key type that has none. */
    val curve: EcCurve?,
    /** The fully specified algorithm a secure area creates the key with. */
    val keyAlgorithm: Algorithm,
    /** COSE identifier most issuers and verifiers list, and the fully specified one (RFC 9864). */
    private val cose: Int,
    private val coseFullySpecified: Int,
    /** The fully specified JOSE name, for the one algorithm RFC 9864 gives a second name in JOSE. */
    private val joseFullySpecified: String?,
    /** The COSE name (RFC 9864) of the same algorithm. Not registered for JOSE, but understood in lists that use it there. */
    private val coseName: String?,
    /** Multicodec of the public key in a did:key. */
    val multicodec: Int,
    /** Data Integrity cryptosuite this wallet signs with, when one is defined for the key. */
    val cryptosuite: String?,
) {
    ES256("ES256", EcCurve.P256, Algorithm.ESP256, -7, -9, null, "ESP256", 0x1200, "ecdsa-jcs-2019"),
    ES384("ES384", EcCurve.P384, Algorithm.ESP384, -35, -51, null, "ESP384", 0x1201, "ecdsa-jcs-2019"),
    ES512("ES512", EcCurve.P521, Algorithm.ESP512, -36, -52, null, "ESP512", 0x1202, null),
    EDDSA("EdDSA", EcCurve.ED25519, Algorithm.ED25519, -8, -19, "Ed25519", null, 0xed, "eddsa-jcs-2022"),
    ML_DSA_65("ML-DSA-65", null, Algorithm.ML_DSA_65, -49, -49, null, null, 0x1211, null),
    ML_DSA_87("ML-DSA-87", null, Algorithm.ML_DSA_87, -50, -50, null, null, 0x1212, null),
    ML_DSA_44("ML-DSA-44", null, Algorithm.ML_DSA_44, -48, -48, null, null, 0x1210, null);

    /** Whether the crypto library of this platform implements the algorithm, for verifying and for software keys. */
    val supported: Boolean get() = curve != null || keyAlgorithm in Crypto.supportedMlDsaAlgorithms

    /** True when [identifier], a JOSE name or a COSE number as metadata writes it, names this algorithm. */
    fun matches(identifier: String): Boolean =
        identifier == jose || identifier == joseFullySpecified || identifier == coseName || identifier == cose.toString() || identifier == coseFullySpecified.toString()

    /** The JOSE alg header to send to a party that lists [accepted]: the RFC 9864 name (Ed25519) only when just that one is listed. */
    fun joseHeader(accepted: List<String>): String =
        if (jose !in accepted && joseFullySpecified != null && joseFullySpecified in accepted) joseFullySpecified else jose

    /** The COSE algorithm to sign with for a party that lists [accepted]. */
    fun coseAlgorithm(accepted: List<String>): Algorithm = Algorithm.fromCoseAlgorithmIdentifier(
        if (cose.toString() !in accepted && coseFullySpecified.toString() in accepted) coseFullySpecified else cose,
    )

    /** A key pair outside any secure area, for keys that live as long as one session. */
    suspend fun createPrivateKey(): PrivateKey =
        if (curve != null) Crypto.createEcPrivateKey(curve) else Crypto.createMlDsaPrivateKey(keyAlgorithm)

    /** [key] as a did:key carries it after the multicodec: a compressed point, or the raw key. */
    fun encodePublicKey(key: PublicKey): ByteArray {
        require(of(key) == this) { "Not a key for $jose" }
        return when (key) {
            is EcPublicKeyDoubleCoordinate -> byteArrayOf(if (key.y.last().toInt() and 1 == 0) 0x02 else 0x03) + key.x
            is EcPublicKeyOkp -> key.x
            is MlDsaPublicKey -> key.encoded.toByteArray()
            else -> throw IllegalArgumentException("Unsupported key type for $jose")
        }
    }

    /** The reverse of [encodePublicKey]. */
    fun decodePublicKey(bytes: ByteArray): PublicKey = when (curve) {
        null -> MlDsaPublicKey(keyAlgorithm, ByteString(bytes))
        EcCurve.ED25519 -> EcPublicKeyOkp(curve, bytes)
        else -> EcPublicKeyDoubleCoordinate.fromUncompressedPointEncoding(curve, PlatformCrypto.decompressEcPoint(curve.SECGName, bytes))
    }

    companion object {
        /** The algorithm [key] signs with; null for a key type that is not in the table (RSA, other curves). */
        fun of(key: PublicKey): KeyAlgorithm? = entries.firstOrNull { a ->
            if (a.curve != null) key.curve == a.curve else (key as? MlDsaPublicKey)?.algorithm == a.keyAlgorithm
        }

        fun fromJose(name: String?): KeyAlgorithm? = entries.firstOrNull { it.jose == name }

        fun ofMulticodec(code: Long): KeyAlgorithm? = entries.firstOrNull { it.multicodec.toLong() == code }

        /** JOSE names to advertise for signatures by these keys, with Ed25519 (RFC 9864) next to EdDSA. */
        val joseNames: List<String> by lazy { entries.filter { it.supported }.flatMap { a -> listOfNotNull(a.jose, a.joseFullySpecified) } }

        /** COSE identifiers to advertise, both the common and the fully specified ones. */
        val coseIdentifiers: List<Int> by lazy { entries.filter { it.supported }.flatMap { listOf(it.cose, it.coseFullySpecified) }.distinct() }

        /** JOSE names of [joseNames] and of the RSA signatures that are only verified: what an issuer or a verifier may sign with. */
        val verifiableJoseNames: List<String> by lazy { joseNames + RSA_NAMES }

        /** RSA signatures (RFC 7518) accepted from issuers and verifiers; the wallet holds no RSA device keys. */
        val RSA_NAMES = listOf("RS256", "PS256")
    }
}

/** The algorithm of the device key this credential is bound to; null for a bearer credential or another key type. */
suspend fun Credential.keyAlgorithm(): KeyAlgorithm? = when (this) {
    is SecureAreaBoundCredential -> KeyAlgorithm.of(secureArea.getKeyInfo(alias).publicKey)
    is W3cVcCredential -> holderPublicKey()?.let { KeyAlgorithm.of(it) }
    else -> null
}
