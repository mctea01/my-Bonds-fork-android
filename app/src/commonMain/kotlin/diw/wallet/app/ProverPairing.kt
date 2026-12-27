package diw.wallet.app

import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.core.zk.ZkPairedProver
import diw.wallet.core.zkpassport.ZkPassportAnswerFailure
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

/**
 * The temporary prover this wallet is paired with (diw-server prover on a computer of the holder), in memory only and
 * gone with the app. It takes part in zkPassport answers, zkPDF proofs and zkTLS queries, as far as it offers them.
 */
class ProverPairing(private val model: WalletModel) {
    val paired = MutableStateFlow<ZkPairedProver?>(null)

    /** The paired prover when it offers [feature] ([ZkPairedProver.ZKPASSPORT], ZKPDF or ZKTLS). */
    fun offering(feature: String): ZkPairedProver? = paired.value?.takeIf { feature in it.features }

    /**
     * Pairs with a temporary prover from its one-time code. Nothing about a document is sent here: the screen before
     * each proof names where it is made.
     */
    fun pair(link: String) {
        val holder = model.platform.zk?.zkPassportHolder ?: run {
            model.message.value = tr(Res.string.zkp_answer_no_engine)
            return
        }
        model.scope.launch {
            try {
                val prover = holder.pair(link)
                paired.value?.let { old -> runCatching { old.end() } }
                paired.value = prover
                model.message.value = tr(Res.string.prover_paired, prover.url, offers(prover))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                model.message.value = tr(Res.string.zkp_pair_failed, ZkPassportFlow.answerFailure((e as? ZkPassportAnswerFailure)?.code ?: "other"))
            }
        }
    }

    /** Ends the session with the temporary prover. */
    fun end() {
        val prover = paired.value ?: return
        paired.value = null
        model.scope.launch { runCatching { prover.end() } }
    }

    /** What [prover] offers, by the names the proofs have everywhere. */
    fun offers(prover: ZkPairedProver): String = NAMES.filterKeys { it in prover.features }.values.joinToString(tr(Res.string.sep_list))

    private companion object {
        val NAMES = mapOf(ZkPairedProver.ZKPASSPORT to "zkPassport", ZkPairedProver.ZKPDF to "zkPDF", ZkPairedProver.ZKTLS to "zkTLS")
    }
}
