package diw.wallet.core.zk

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.util.toBase64Url

/**
 * One UltraHonk proof (zero knowledge, Poseidon2 transcript) that a verifier can check again on its own, with the
 * WebAssembly build of the same Barretenberg release ([backend]). Only the cryptographic check is repeated: whether
 * [publicInputs] are the ones the statement needs is decided by the verifier that produced this list (for zkPDF the
 * native policy over the rebuilt statement, for zkPassport the native checker against the request and registries).
 */
class ZkBrowserProof(
    /** [BB6] or [BB5]: the Barretenberg release the proof and its key belong to. */
    val backend: String,
    /** What the proof is, for display: the zkPDF segment or the zkPassport circuit. */
    val label: String,
    /** The pinned asset that holds the key (native/assets.json), when [vk] is not carried. */
    val vkId: String?,
    val vk: ByteArray?,
    val proof: ByteArray,
    /** 32 bytes per field, big-endian. */
    val publicInputs: ByteArray,
) {
    fun json(vk: ByteArray? = this.vk): JsonObject = buildJsonObject {
        put("backend", backend)
        put("label", label)
        vkId?.let { put("vkId", it) }
        vk?.let { put("vk", it.toBase64Url()) }
        put("proof", proof.toBase64Url())
        put("publicInputs", publicInputs.toBase64Url())
    }

    companion object {
        /** Barretenberg 6.0.0 (aztec-packages v6.0.0, 0219f11d): zkPDF and zkPassport circuits from 0.22.0. */
        const val BB6 = "bb-6.0.0"
        /** Barretenberg 5.0.0 (aztec-packages v5.0.0, 7aa2bd61): zkPassport circuits before 0.22.0. */
        const val BB5 = "bb-5.0.0"
    }
}
