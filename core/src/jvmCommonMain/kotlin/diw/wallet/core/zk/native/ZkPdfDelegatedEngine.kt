package diw.wallet.core.zk.native

import diw.wallet.core.zk.ZkBrowserProof
import diw.wallet.core.zk.ZkErrors
import diw.wallet.core.zk.ZkPdfAssets
import diw.wallet.core.zk.ZkPdfCost
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.zk.ZkPdfProofOutput
import diw.wallet.core.zk.ZkPdfSegment
import diw.wallet.core.zk.ZkPdfStatement
import diw.wallet.core.zk.ZkPdfVerifiedOutput
import diw.wallet.core.zk.ZkPdfWitness
import diw.wallet.core.zk.ZkProofCheck
import diw.wallet.core.zk.ZkProofChecker
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.ZkPdfBundle
import diw.wallet.core.zk.native.bindings.ZkPdfSegmentProof
import diw.wallet.core.zk.native.bindings.zkpdfPolicy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * zkPDF verification without Barretenberg: the native library (feature `zkcheck`) holds the bundle's public inputs
 * to the statement here, and only then does [checker] verify the segment proofs under the pinned keys of [store].
 * It never proves.
 */
class ZkPdfDelegatedEngine(private val store: FileZkAssetStore, private val checker: ZkProofChecker) : ZkPdfEngine {
    override fun ready(composition: String, prover: Boolean): Boolean =
        !prover && (ZkPdfAssets.required(composition, false) - ZkPdfAssets.CRS.toSet()).all { store.installedFile(it) != null }

    override suspend fun check(statement: ZkPdfStatement, witness: ZkPdfWitness): ZkResult<ZkPdfCost> = ZkErrors.unsupported

    override suspend fun prove(
        statement: ZkPdfStatement,
        witness: ZkPdfWitness,
        progress: (String, Int, Int) -> Unit,
    ): ZkResult<ZkPdfProofOutput> = ZkErrors.unsupported

    override suspend fun verify(statement: ZkPdfStatement, segments: List<ZkPdfSegment>): ZkResult<ZkPdfVerifiedOutput?> = withContext(Dispatchers.IO) {
        if (!ready(statement.composition, false)) return@withContext ZkPdfNativeEngine.MISSING_ASSETS
        val verified = try {
            zkpdfPolicy(
                ZkPdfNativeEngine.spec(statement),
                ZkPdfBundle(statement.composition, segments.map {
                    require(it.index >= 0)
                    ZkPdfSegmentProof(it.kind, it.index.toUInt(), it.proof, it.publicInputs)
                }),
            )
        } catch (_: ZkException.InvalidInput) {
            // A malformed or non-matching bundle is a rejection, as with the native engine.
            return@withContext ZkResult.Ok(null)
        } catch (e: ZkException) {
            return@withContext ZkNative.failure(e)
        } catch (_: IllegalArgumentException) {
            return@withContext ZkErrors.invalidInput
        }
        val keys = HashMap<String, ByteArray>()
        val proofs = segments.map { s ->
            val id = ZkPdfAssets.vk(statement.composition, s.kind)
            val key = keys.getOrPut(id) { store.path(id)?.let { File(it).readBytes() } ?: return@withContext ZkPdfNativeEngine.MISSING_ASSETS }
            ZkBrowserProof(ZkBrowserProof.BB6, "zkPDF ${s.kind} ${s.index}", id, key, s.proof, s.publicInputs)
        }
        when (val answer = checker.check(proofs)) {
            is ZkProofCheck.Verified -> ZkResult.Ok(ZkPdfVerifiedOutput(verified.midOuts, verified.claimDigests))
            is ZkProofCheck.Rejected -> ZkResult.Ok(null)
            is ZkProofCheck.Unchecked -> ZkResult.Failed(answer.reason, true)
        }
    }
}
