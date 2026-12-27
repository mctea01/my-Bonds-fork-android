package diw.wallet.core.oid4vci

import diw.wallet.core.holder.KeyAlgorithm

/** Why the device key algorithm of a configuration can, or cannot, be chosen. */
enum class KeyAlgorithmChoice {
    /** The issuer lists the algorithms it accepts; [KeyAlgorithmOptions.usable] may be chosen from. */
    LISTED,
    /** The credential is not bound to a device key. */
    NO_KEY,
    /** The issuer names no algorithms; ES256 is used. */
    NOT_LISTED,
    /** The issuer takes a key attestation as the proof: its list is about the attestation, not the device key. */
    ATTESTATION_PROOF,
    /** Every credential of the issuer's profile is bound to one wallet key with a fixed algorithm. */
    SHARED_KEY,
}

/**
 * Device key algorithms of one credential configuration. The issuer lists them in proof_signing_alg_values_supported,
 * and the wallet picks one per proof (OpenID4VCI 1.0, Section 12.2.4). The issuer's own signature
 * (credential_signing_alg_values_supported) has no request parameter, so it is only shown.
 */
data class KeyAlgorithmOptions(
    val choice: KeyAlgorithmChoice,
    /** Algorithms as the issuer lists them. */
    val listed: List<String>,
    /** Algorithms both the issuer and this wallet support, the default first. */
    val usable: List<KeyAlgorithm>,
    /** Listed algorithms this wallet has no device key for. */
    val unusable: List<String>,
    /** How many algorithms one request can cover: a batch gives one copy of the credential per key. */
    val maxAlgorithms: Int,
) {
    /** What an issuance uses unless the holder chooses otherwise; null when there is no key or nothing usable. */
    val default: KeyAlgorithm? get() = usable.firstOrNull()

    /** False when the issuer lists only algorithms this wallet has no key for, so the credential cannot be requested. */
    val possible: Boolean get() = choice == KeyAlgorithmChoice.NO_KEY || usable.isNotEmpty()

    companion object {
        internal fun of(config: CredentialConfiguration, sharedKey: Boolean, maxAlgorithms: Int): KeyAlgorithmOptions {
            if (!config.keyBound) return KeyAlgorithmOptions(KeyAlgorithmChoice.NO_KEY, emptyList(), emptyList(), emptyList(), 0)
            val type = config.proofTypeUsed
            val listed = type?.let { config.proofTypes[it] }?.signingAlgorithms.orEmpty()
            fun fixed(choice: KeyAlgorithmChoice) = KeyAlgorithmOptions(choice, listed, listOf(KeyAlgorithm.ES256), emptyList(), 1)
            if (sharedKey) return fixed(KeyAlgorithmChoice.SHARED_KEY)
            if (type == "attestation") return fixed(KeyAlgorithmChoice.ATTESTATION_PROOF)
            if (listed.isEmpty()) return fixed(KeyAlgorithmChoice.NOT_LISTED)
            val dataIntegrity = type == "di_vp" || type == "ldp_vp"
            // A JSON-LD credential is presented with a Data Integrity proof, whatever proof the issuance uses.
            val needsCryptosuite = dataIntegrity || config.format == CredentialFormatId.LDP_VC
            fun accepts(algorithm: KeyAlgorithm, identifier: String) = algorithm.supported &&
                (!needsCryptosuite || algorithm.cryptosuite != null) &&
                (algorithm.matches(identifier) || dataIntegrity && identifier == algorithm.cryptosuite)
            return KeyAlgorithmOptions(
                choice = KeyAlgorithmChoice.LISTED,
                listed = listed,
                usable = KeyAlgorithm.entries.filter { a -> listed.any { accepts(a, it) } },
                unusable = listed.filter { id -> KeyAlgorithm.entries.none { accepts(it, id) } }.distinct(),
                maxAlgorithms = maxAlgorithms.coerceAtLeast(1),
            )
        }
    }
}
