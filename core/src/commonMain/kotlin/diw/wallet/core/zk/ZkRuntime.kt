package diw.wallet.core.zk

import diw.wallet.core.i18n.ct
import kotlinx.serialization.Serializable

enum class ZkTier { A, B, C }

@Serializable
enum class ZkBackend { NOIR_ULTRAHONK, TLSN, OPENAC_SPARTAN2, LONGFELLOW }

data class ZkPlatformInfo(
    val abi: String,
    val totalRamMb: Long,
    val availableRamMb: Long,
    val freeDiskMb: Long,
    val isDesktop: Boolean,
)

data class ZkCapability(val tier: ZkTier, val backends: Set<ZkBackend>, val reasons: Map<ZkBackend, String>)

/** Reports actual loaded engines, including engines supplied outside the Rust library. */
data class ZkNativeStatus(
    val backends: Set<ZkBackend>,
    val version: String,
    /** The library checks the statements of zkPDF and zkPassport answers, whether or not it can verify the proofs. */
    val statementChecks: Boolean = false,
)

/** Initial advisory limits; WP1 replaces these with measured limits. Units are MiB. */
object ZkThresholds {
    const val TIER_A_RAM_MB = 8192L
    const val TIER_B_RAM_MB = 6144L
    const val PROVER_AVAILABLE_RAM_MB = 3072L
    const val PROVER_FREE_DISK_MB = 2048L
}

object ZkCapabilities {
    fun evaluate(platform: ZkPlatformInfo, native: ZkNativeStatus?): ZkCapability {
        val abi = platform.abi.lowercase()
        val arm64 = abi in setOf("arm64-v8a", "aarch64", "arm64", "macos-aarch64", "linux-aarch64")
        val supported = arm64 || abi in setOf("x86_64", "amd64", "linux-x86_64", "windows-x86_64")
        val tier = when {
            arm64 && platform.totalRamMb >= ZkThresholds.TIER_A_RAM_MB -> ZkTier.A
            supported && platform.totalRamMb >= ZkThresholds.TIER_B_RAM_MB -> ZkTier.B
            else -> ZkTier.C
        }
        val backends = if (supported) native?.backends.orEmpty().toMutableSet() else mutableSetOf()
        if (abi == "windows-x86_64") backends.remove(ZkBackend.LONGFELLOW)
        val reasons = ZkBackend.entries.associateWith { backend ->
            when {
                !supported -> ct("core_zkr_no_arch")
                abi == "windows-x86_64" && backend == ZkBackend.LONGFELLOW -> ct("core_zkr_no_windows_longfellow")
                native == null -> ct("core_zkr_load_failed")
                backend !in backends -> ct("core_zkr_backend_missing")
                platform.freeDiskMb < ZkThresholds.PROVER_FREE_DISK_MB -> ct("core_zkr_low_storage")
                tier == ZkTier.C || platform.availableRamMb < ZkThresholds.PROVER_AVAILABLE_RAM_MB ->
                    ct("core_zkr_low_memory")
                // Measured 2026-11-06: the phone composition of a real one-page certificate ran past 10 minutes on a
                // phone with a 2.5 GB peak, so zkPDF on any phone is offered with the desktop and self-hosted routes first.
                backend == ZkBackend.NOIR_ULTRAHONK && !platform.isDesktop ->
                    ct("core_zkr_phone_zkpdf")
                else -> ""
            }
        }.filterValues { it.isNotEmpty() }
        return ZkCapability(tier, backends.toSet(), reasons)
    }
}

sealed interface ZkResult<out T> {
    data class Ok<T>(val value: T) : ZkResult<T>
    data class Failed(val reason: String, val retryable: Boolean) : ZkResult<Nothing>
    data object Cancelled : ZkResult<Nothing>
}

/** Backend error details are deliberately not echoed: they may contain private input. Read each time, in the language shown. */
object ZkErrors {
    val invalidInput get() = ZkResult.Failed(ct("core_zkr_bad_input"), false)
    val unsupported get() = ZkResult.Failed(ct("core_zkr_unsupported"), false)
    val resources get() = ZkResult.Failed(ct("core_zkr_resources"), true)
    val internal get() = ZkResult.Failed(ct("core_zkr_failed"), true)
}
