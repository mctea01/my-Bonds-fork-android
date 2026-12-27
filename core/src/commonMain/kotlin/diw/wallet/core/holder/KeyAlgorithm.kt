package diw.wallet.core.holder

import diw.wallet.core.w3c.W3cVcCredential
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve

/**
 * Signature algorithms the wallet can hold device keys for, most interoperable first. A credential is bound to one key,
 * so each copy of a credential has exactly one of these.
 */
enum class KeyAlgorithm(
    /** JOSE name, also used for display and records. */
    val jose: String,
    val curve: EcCurve,
    /** The fully specified algorithm a secure area creates the key with. */
    val keyAlgorithm: Algorithm,
    /** COSE identifier most issuers and verifiers list, and the fully specified one (RFC 9864). */
    private val cose: Int,
    private val coseFullySpecified: Int,
    private val aliases: Set<String>,
    /** Data Integrity cryptosuite this wallet signs with, when there is one for the curve. */
    val cryptosuite: String?,
) {
    ES256("ES256", EcCurve.P256, Algorithm.ESP256, -7, -9, setOf("ESP256"), "ecdsa-jcs-2019"),
    ES384("ES384", EcCurve.P384, Algorithm.ESP384, -35, -51, setOf("ESP384"), "ecdsa-jcs-2019"),
    ES512("ES512", EcCurve.P521, Algorithm.ESP512, -36, -52, setOf("ESP512"), null),
    EDDSA("EdDSA", EcCurve.ED25519, Algorithm.ED25519, -8, -19, setOf("Ed25519"), "eddsa-jcs-2022");

    /** True when [identifier], a JOSE name or a COSE number as metadata writes it, names this algorithm. */
    fun matches(identifier: String): Boolean =
        identifier == jose || identifier in aliases || identifier == cose.toString() || identifier == coseFullySpecified.toString()

    /** The JOSE alg header to send to a party that lists [accepted]: Ed25519 (RFC 9864) only when EdDSA is not listed. */
    fun joseHeader(accepted: List<String>): String =
        if (this == EDDSA && jose !in accepted && "Ed25519" in accepted) "Ed25519" else jose

    /** The COSE algorithm to sign with for a party that lists [accepted]. */
    fun coseAlgorithm(accepted: List<String>): Algorithm = Algorithm.fromCoseAlgorithmIdentifier(
        if (cose.toString() !in accepted && coseFullySpecified.toString() in accepted) coseFullySpecified else cose,
    )

    companion object {
        fun ofCurve(curve: EcCurve): KeyAlgorithm? = entries.firstOrNull { it.curve == curve }

        fun fromJose(name: String?): KeyAlgorithm? = entries.firstOrNull { it.jose == name }
    }
}

/** The algorithm of the device key this credential is bound to; null for a bearer credential or another key type. */
suspend fun Credential.keyAlgorithm(): KeyAlgorithm? = when (this) {
    is SecureAreaBoundCredential -> KeyAlgorithm.ofCurve(secureArea.getKeyInfo(alias).ecPublicKey.curve)
    is W3cVcCredential -> holderPublicKey()?.let { KeyAlgorithm.ofCurve(it.curve) }
    else -> null
}
