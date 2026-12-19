package diw.wallet.core.zk

/**
 * The OpenAC age proof profiles. [V2] (zkID v6.0.0, Release openac-age-v2) is the wallet's own; [BONDS_V1] (zkID v5.0.0,
 * Bonds' openac-age-v1) is kept, downloaded on request, to answer and check Bonds wallets and verifiers. The two
 * profiles' proofs do not verify against each other's keys. [packageVersion] is the version field of a Bonds age package.
 */
enum class OpenAcProfile(val packageVersion: Int, val group: String, private val assetPrefix: String) {
    BONDS_V1(1, "openac-age-v1", ""),
    V2(2, "openac-age-v2", "age-v2.");

    /** The catalog identifier of a file of this profile, by its base name (e.g. show.r1cs). */
    fun assetId(name: String): String = assetPrefix + name

    companion object {
        val DEFAULT = V2

        /** The profile of a package version, or null for one this wallet does not know. */
        fun ofPackageVersion(version: Int): OpenAcProfile? = entries.firstOrNull { it.packageVersion == version }

        /** The newest profile a request accepts: Bonds' requests name none, so they get [BONDS_V1]. */
        fun forRequest(maxPackageVersion: Int): OpenAcProfile =
            entries.filter { it.packageVersion <= maxPackageVersion }.maxByOrNull { it.packageVersion } ?: BONDS_V1
    }
}

/**
 * One OpenAC age proof: the card's SD-JWT and issuer key, the verifier's nonce, the holder's signature over it and the
 * cutoff date. The private inputs stay on the device; only the two proofs leave it.
 */
class OpenAcAgeInput(
    val sdJwt: String,
    val issuerKeyX: String,
    val issuerKeyY: String,
    val nonce: String,
    /** base64url r||s ES256 signature of the holder's cnf key over the nonce's UTF-8 bytes. */
    val deviceSignature: String,
    /**
     * Names the stored card, so its Prepare proof can be reused: only the reblinds and Show run again, as in Bonds.
     * Null proves from scratch and keeps nothing.
     */
    val cacheKey: String? = null,
    /** The profile to prove with: the request decides (a Bonds verifier only checks [OpenAcProfile.BONDS_V1]). */
    val profile: OpenAcProfile = OpenAcProfile.DEFAULT,
    /** The circuit literal of the cutoff for the card's birth date format (2 ISO, 3 ROC). */
    val cutoff: (claimFormat: Int) -> Long,
)

/** Linked Prepare and Show proofs, re-randomised and verified on this device before they are returned. */
class OpenAcAgeProof(
    val claimName: String,
    val claimFormat: Int,
    val prepareProof: ByteArray,
    val showProof: ByteArray,
    val prepareMs: Long,
    val showMs: Long,
    val profile: OpenAcProfile = OpenAcProfile.DEFAULT,
)

interface OpenAcAgeProver {
    /** Runs on the caller's coroutine; cancelling it stops the native work. [step] names the current stage. */
    suspend fun prove(input: OpenAcAgeInput, step: (String) -> Unit): ZkResult<OpenAcAgeProof>

    /** Drops every reused Prepare state (they hold birth dates), as when the circuit assets are deleted. */
    fun clearCache()
}

/** A posted OpenAC presentation and the statement it must prove: the verifier's nonce and cutoff, the issuer key. */
class OpenAcAgeCheck(
    val prepareProof: ByteArray,
    val showProof: ByteArray,
    val nonce: String,
    val claimName: String,
    val claimFormat: Int,
    val cutoff: Long,
    val issuerKeyX: String,
    val issuerKeyY: String,
    /** The profile the package names; each is checked with its own verifying keys. */
    val profile: OpenAcProfile = OpenAcProfile.DEFAULT,
)

interface OpenAcAgeVerifier {
    /** True when both proofs verify, are linked, and prove [OpenAcAgeCheck]'s statement; false for any other proof. */
    suspend fun verify(check: OpenAcAgeCheck): ZkResult<Boolean>

    /** The newest package version whose verifying keys this verifier has; a request asks for no newer proof. */
    val maxPackageVersion: Int get() = OpenAcProfile.DEFAULT.packageVersion
}
