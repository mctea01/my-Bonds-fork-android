package diw.wallet.core.zk

/**
 * Verifies UltraHonk proofs somewhere else, for a verifier whose native library has no Barretenberg. It is given the
 * proofs, their public inputs and keys and nothing more: what the public inputs mean, which keys count and whom to
 * trust is decided by the caller before it asks, and the answer is only as good as the one who gives it, so the
 * result names them.
 */
fun interface ZkProofChecker {
    /** The answer for all of [proofs]; every one carries its key ([ZkBrowserProof.vk]). Never throws for a failed check. */
    suspend fun check(proofs: List<ZkBrowserProof>): ZkProofCheck
}

sealed interface ZkProofCheck {
    /** Every proof verifies under its key, as [by] says. */
    data class Verified(val by: String) : ZkProofCheck

    /** A proof does not verify, as [by] says; [label] names it when known. */
    data class Rejected(val by: String, val label: String? = null) : ZkProofCheck

    /** Nobody checked the proofs, which says nothing about them: a [code] for programs and [reason] as text. */
    data class Unchecked(val code: String, val reason: String) : ZkProofCheck
}
