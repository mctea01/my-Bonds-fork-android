package diw.wallet.core.zk.native

import diw.wallet.core.zk.OpenAcAgeCheck
import diw.wallet.core.zk.OpenAcAgeVerifier
import diw.wallet.core.zk.OpenAcProfile
import diw.wallet.core.zk.ZkErrors
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.verifyAgePresentation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.IOException
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * Checks posted OpenAC age presentations as Bonds' web verifier does: only the two verifying keys are linked into a
 * scratch tree under [workDirectory], with the posted proofs beside them. One check at a time, since each loads the
 * 432 MB Prepare verifying key. The package's profile picks the keys (zkID v6 or the Bonds-compatible zkID v5); the
 * native library tells the profiles apart by the linked keys and checks each key's hash.
 */
@OptIn(ExperimentalUuidApi::class)
class OpenAcAgeNativeVerifier(
    private val store: FileZkAssetStore,
    work: ZkDir,
) : OpenAcAgeVerifier {
    private val workDirectory = zkDirPath(work)
    private val lock = Mutex()

    /** The newest profile whose verifying keys are installed, so a server never asks for a proof it cannot check. */
    override val maxPackageVersion: Int
        get() = OpenAcProfile.entries.filter { p -> KEYS.all { store.installedPath(p.assetId(it)) != null } }
            .maxOfOrNull { it.packageVersion } ?: OpenAcProfile.DEFAULT.packageVersion

    override suspend fun verify(check: OpenAcAgeCheck): ZkResult<Boolean> = lock.withLock {
        withContext(Dispatchers.IO) {
            val keys = KEYS.associateWith {
                store.installedPath(check.profile.assetId(it)) ?: return@withContext OpenAcAgeNativeProver.missingAssets(check.profile)
            }
            ZkFiles.list(workDirectory).forEach(ZkFs::deleteRecursively)
            val root = ZkFiles.path(workDirectory, Uuid.random().toString())
            val documents = ZkFiles.path(root, "circom")
            try {
                keys.forEach { (id, file) -> link(file, ZkFiles.path(documents, "keys/$id")) }
                ZkFiles.writeBytes(ZkFiles.path(documents, "keys/prepare_proof.bin"), check.prepareProof)
                ZkFiles.writeBytes(ZkFiles.path(documents, "keys/show_proof.bin"), check.showProof)
                val path = ZkFiles.absolute(documents)
                ZkNativeCalls.cancellable { token ->
                    ZkResult.Ok(
                        verifyAgePresentation(path, check.nonce, check.claimName, check.claimFormat.toUByte(),
                            check.cutoff.toULong(), check.issuerKeyX, check.issuerKeyY, token),
                    )
                }
            } catch (e: ZkException) {
                // A malformed proof is a rejection, not an engine failure.
                if (e is ZkException.InvalidInput) ZkResult.Ok(false) else ZkNativeCalls.failure(e)
            } catch (_: IOException) {
                ZkErrors.resources
            } finally {
                ZkFs.deleteRecursively(root)
            }
        }
    }

    companion object {
        val KEYS = listOf("prepare_verifying.key", "show_verifying.key")
    }
}
