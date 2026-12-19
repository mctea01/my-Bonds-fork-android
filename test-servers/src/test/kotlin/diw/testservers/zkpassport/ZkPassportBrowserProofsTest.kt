package diw.testservers.zkpassport

import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zkpassport.ZkPassport
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The proofs of a checked zkPassport answer as a browser checks them again: split as the native checker splits them. */
class ZkPassportBrowserProofsTest {
    private fun field(n: Int) = ByteArray(32).also { it[31] = n.toByte() }
    private fun proofHex(publicCount: Int, bodyFields: Int): String =
        ((1..publicCount).map { field(it) } + (1..bodyFields).map { field(100 + it) })
            .joinToString("") { f -> f.joinToString("") { "%02x".format(it) } }

    private fun proof(name: String, publicCount: Int, version: String? = null, prefix: String = "0x"): JsonObject = buildJsonObject {
        put("name", name)
        put("proof", prefix + proofHex(publicCount, 4))
        version?.let { put("version", it) }
    }

    @Test fun publicInputCountsFollowTheSdk() {
        assertEquals(2, ZkPassport.publicInputCount("sig_check_dsc_tbs_700_rsa_pkcs_4096_sha512", "0.23.0"))
        assertEquals(2, ZkPassport.publicInputCount("sig_check_id_data_tbs_700_ecdsa_nist_p256_sha256", "0.22.0"))
        assertEquals(2, ZkPassport.publicInputCount("data_check_integrity_sa_sha256_dg_sha256", "0.22.0"))
        assertEquals(3, ZkPassport.publicInputCount("data_check_integrity_sa_sha256_dg_sha256", "0.23.0"))
        assertEquals(3, ZkPassport.publicInputCount("data_check_integrity_sa_sha256_dg_sha256", "0.23.1-rc.1"))
        assertEquals(8, ZkPassport.publicInputCount("compare_age_evm", "0.23.0"))
    }

    @Test fun proofsAreSplitWithTheirKeysAndBackend() {
        val vk = ByteArray(64) { it.toByte() }
        val vkeys = mapOf("compare_age" to Base64.encode(vk), "data_check_integrity_sa_sha256_dg_sha256" to Base64.encode(vk))
        val split = ZkPassport.browserProofs(
            listOf(
                proof("compare_age", 8),
                proof("data_check_integrity_sa_sha256_dg_sha256", 3, prefix = ""),
                // No key, not hex, and too short for its public inputs: left out.
                proof("disclose_bytes", 8),
                buildJsonObject { put("name", "compare_age"); put("proof", "0xzz") },
                buildJsonObject { put("name", "compare_age"); put("proof", "0x" + proofHex(8, 0)) },
            ),
            vkeys, "0.23.0",
        )
        assertEquals(2, split.size)
        assertEquals("zkPassport compare_age", split[0].label)
        assertEquals(ZkBrowserProof.BB6, split[0].backend)
        assertContentEquals(vk, split[0].vk)
        assertEquals(8 * 32, split[0].publicInputs.size)
        assertEquals(4 * 32, split[0].proof.size)
        assertEquals(1, split[0].publicInputs[31].toInt())
        assertEquals(101, split[0].proof[31].toInt())
        assertEquals(3 * 32, split[1].publicInputs.size)

        // Circuits before 0.22.0 were keyed by Barretenberg 5; a proof's own version wins over the bundle's.
        val legacy = ZkPassport.browserProofs(listOf(proof("compare_age", 8, version = "0.21.1")), vkeys, "0.23.0").single()
        assertEquals(ZkBrowserProof.BB5, legacy.backend)
        assertTrue(legacy.json().keys.containsAll(listOf("backend", "label", "vk", "proof", "publicInputs")))
    }
}
