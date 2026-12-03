package diw.wallet.core.document

import diw.wallet.core.document.c2pa.C2paExternal
import diw.wallet.core.document.c2pa.C2paExternalRef
import diw.wallet.core.document.c2pa.C2paFetch
import diw.wallet.core.document.c2pa.C2paFormat
import diw.wallet.core.document.c2pa.C2paStatus
import diw.wallet.core.document.c2pa.C2paStore
import diw.wallet.core.document.c2pa.C2paInfo
import diw.wallet.core.document.c2pa.C2paLive
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.i18n.ct
import kotlin.time.Instant

/**
 * Validates a live media stream (C2PA 2.5 chapter 15): each part's manifest store with the general rules of chapter 14
 * ([C2paSignatures], the same trust as any content credential), then the live rules of [C2paLive.Validator] over the
 * initialization segment and the media segments in order. The content credentials shown are the initialization
 * segment's (the first segment's when there is none); a failed part makes their claim signature fail as well, and the
 * weakest signer of any part (untrusted, expired or revoked) sets the trust and certificate validity of the whole.
 */
internal class C2paLiveInspection(pki: PkiSupport, checks: CmsChecks, trust: DocumentTrustSource) {
    private val signatures = C2paSignatures(pki, checks, trust)

    suspend fun inspect(stream: C2paLive.Stream, now: Instant, external: C2paFetch? = null): Pair<C2paInfo, SignatureInfo?> {
        var main: Pair<C2paInfo, SignatureInfo?>? = null
        val parts = ArrayList<SignatureInfo>()
        // One retrieval budget for the whole file: every part's external data and the manifests at manifestUri.
        val budget = intArrayOf(C2paExternal.MAX_OPERATIONS)
        suspend fun check(store: C2paStore): C2paLive.ManifestCheck? {
            val active = store.active ?: return null
            // Each part's external data (14.10.5), like any content credential; failures that reject join its statuses.
            val result = signatures.inspect(store, now).let { (info, sig) -> C2paExternal.apply(store, info, external, budget) to sig }
            if (main == null) main = result
            result.second?.let { parts += it }
            val info = result.first.manifests.firstOrNull { it.label == active.label } ?: return null
            return C2paLive.ManifestCheck(store, active, info.statuses, info.signer)
        }
        suspend fun check(bytes: ByteArray): C2paLive.ManifestCheck? = runCatching { C2paManifests.read(bytes) }.getOrNull()?.let { check(it) }
        // A manifest store at a segment's manifestUri (C2PA 15.5.5): compared like external data (14.10.5.2), its hard
        // binding checked over the initialization segment.
        val remote: (suspend (C2paExternalRef) -> Pair<C2paLive.ManifestCheck?, List<C2paStatus>>)? = external?.let { fetch ->
            remote@{ ref ->
                if (budget[0] <= 0) return@remote null to listOf(C2paStatus("manifest.inaccessible", null, false,
                    ct("core_c2pa_ext_budget", C2paExternal.MAX_OPERATIONS), informational = true, resourceUrl = ref.url))
                budget[0]--
                val o = C2paExternal.obtain(ref, fetch)
                val data = o.data
                when {
                    data == null -> null to listOf(C2paStatus(if (o.problem == C2paExternal.Problem.INACCESSIBLE) "manifest.inaccessible" else "assertion.hashedURI.mismatch",
                        null, false, o.detail, informational = o.problem == C2paExternal.Problem.INACCESSIBLE, resourceUrl = ref.url))
                    else -> {
                        val read = runCatching { C2paManifests.read(data) }.getOrNull()
                        val store = read?.let { C2paStore(it.container, it.root, it.manifests, stream.init ?: stream.segments.firstOrNull(), C2paFormat.BMFF) }
                        val ok = C2paStatus("assertion.hashedURI.match", null, true, o.detail, resourceUrl = ref.url)
                        if (store == null) null to listOf(ok, C2paStatus("manifest.inaccessible.malformed", null, false, ct("core_c2pa_live_remote_malformed"), resourceUrl = ref.url))
                        else check(store) to listOf(ok)
                    }
                }
            }
        }
        val validator = C2paLive.Validator(now, remote)
        stream.init?.let { validator.init(it, check(it)) }
        stream.segments.forEachIndexed { i, s -> validator.segment(i + 1, s, check(s)) }
        val live = validator.info()
        val (info, signature) = main ?: (C2paInfo(null, emptyList(), C2paFormat.BMFF.title) to null)
        val failed = live.failedParts
        var marked = if (signature != null && failed > 0) {
            signature.copy(integrity = Check.FAIL, problems = signature.problems + ct("core_c2pa_live_failed", failed, live.parts.size))
        } else signature
        val weakest = parts.minByOrNull { rank(it) }
        if (marked != null && weakest != null && rank(weakest) < rank(marked)) {
            val who = weakest.signer?.commonName ?: weakest.signer?.subject ?: "-"
            marked = marked.copy(trust = weakest.trust, certificateValidity = weakest.certificateValidity, problems = marked.problems + ct("core_c2pa_live_weaker_signer", who))
        }
        val signers = parts.mapNotNull { it.signer?.der }.distinct().size
        if (marked != null && signers > 1) marked = marked.copy(notes = marked.notes + ct("core_c2pa_live_signers", signers))
        return info.copy(live = live) to marked
    }

    /** How a part's signer stands, from untrusted or invalid certificates up (integrity is the live rules' own). */
    private fun rank(s: SignatureInfo): Int {
        val t = s.copy(integrity = Check.PASS, coversWholeDocument = true, laterChanges = null)
        return when (t.verdict) {
            DocumentVerdict.INVALID -> 0
            DocumentVerdict.PARTIAL -> 1
            else -> 2
        }
    }
}
