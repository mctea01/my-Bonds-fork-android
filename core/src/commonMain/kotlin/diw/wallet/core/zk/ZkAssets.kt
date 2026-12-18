package diw.wallet.core.zk

import kotlinx.serialization.Serializable

@Serializable
data class ZkAsset(
    val id: String,
    val backend: ZkBackend,
    val role: Set<String>,
    val urls: List<String>,
    val gzipSha256: String,
    val gzipBytes: Long,
    val installedSha256: String,
    val installedBytes: Long,
    val license: String,
    /** The release set the file belongs to (a Release tag, e.g. openac-age-v2): its files are listed and updated together. */
    val group: String = "",
    /** The circuit version shown for [group], e.g. zkID 6.0.0. */
    val version: String = "",
    /** Not needed by the wallet's own proofs; downloaded only when the user asks (the Bonds-compatible age proof). */
    val optional: Boolean = false,
)

/**
 * OUTDATED: a file from an earlier pin is installed under this name (this app version pins a newer one), so an update
 * can be downloaded. CORRUPT: the file does not match the pin it was installed with.
 */
enum class ZkAssetStatus { MISSING, PARTIAL, READY, OUTDATED, CORRUPT }

interface ZkAssetStore {
    suspend fun status(id: String): ZkAssetStatus
    suspend fun download(id: String, onProgress: (Long, Long) -> Unit): ZkResult<Unit>
    fun path(id: String): String?
    suspend fun delete(id: String)
}

/** What a platform supplies for zero-knowledge proofs: its resources, the native engines and the verified assets. */
interface ZkEnvironment {
    suspend fun platformInfo(): ZkPlatformInfo

    /** Loads the native library once; later calls return the same result. */
    suspend fun loadNative(): ZkResult<ZkNativeStatus>

    /** The hash-pinned asset catalog; empty when the manifest is not bundled. */
    val catalog: List<ZkAsset>

    /** Null when the manifest is not bundled. */
    val assets: ZkAssetStore?

    /** The OpenAC age prover over [assets]; null where the platform has none. */
    val ageProver: OpenAcAgeProver? get() = null

    /** Checks posted OpenAC age presentations with the verifying keys in [assets]; null where the platform has none. */
    val ageVerifier: OpenAcAgeVerifier? get() = null

    /** zkPDF segment proofs over [assets]; null where the platform has none. Calls report Unsupported without zkpdf. */
    val pdf: ZkPdfEngine? get() = null

    /** TLSNotary proofs (zkTLS); null where the platform has none. Calls report Unsupported when the library lacks tlsn. */
    val tls: diw.wallet.core.zktls.ZkTlsEngine? get() = null

    /** zkPassport requests verified on this device; null where the platform has none. */
    val zkPassport: diw.wallet.core.zkpassport.ZkPassportVerifier? get() = null

    /** zkPassport requests answered with proofs made on this device (Z3); null where the platform has none. */
    val zkPassportHolder: diw.wallet.core.zkpassport.ZkPassportHolder? get() = null

    /** Barretenberg 5, which verifies zkPassport proofs of circuits before 0.22.0; null where the platform has none. */
    val zkPassportLegacy: ZkComponent? get() = null

    /** Resident memory of this process in MiB, sampled while a proof runs to measure its peak; null where unknown. */
    fun residentMemoryMb(): Long? = null
}
