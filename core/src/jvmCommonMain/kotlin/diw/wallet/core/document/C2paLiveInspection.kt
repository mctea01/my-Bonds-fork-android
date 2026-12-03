package diw.wallet.core.document

import diw.wallet.core.document.c2pa.C2paFormat
import diw.wallet.core.document.c2pa.C2paInfo
import diw.wallet.core.document.c2pa.C2paLive
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.i18n.ct
import kotlin.time.Instant

/**
 * Validates a live media stream (C2PA 2.5 chapter 15): each part's manifest store with the general rules of chapter 14
 * ([C2paSignatures], the same trust as any content credential), then the live rules of [C2paLive.Validator] over the
 * initialization segment and the media segments in order. The content credentials shown are the initialization
 * segment's (the first segment's when there is none); a failed part makes their claim signature fail as well.
 */
internal class C2paLiveInspection(pki: PkiSupport, checks: CmsChecks, trust: DocumentTrustSource) {
    private val signatures = C2paSignatures(pki, checks, trust)

    suspend fun inspect(stream: C2paLive.Stream, now: Instant): Pair<C2paInfo, SignatureInfo?> {
        val validator = C2paLive.Validator(now)
        var main: Pair<C2paInfo, SignatureInfo?>? = null
        suspend fun check(bytes: ByteArray): C2paLive.ManifestCheck? {
            val store = runCatching { C2paManifests.read(bytes) }.getOrNull() ?: return null
            val active = store.active ?: return null
            val result = signatures.inspect(store, now)
            if (main == null) main = result
            val info = result.first.manifests.firstOrNull { it.label == active.label } ?: return null
            return C2paLive.ManifestCheck(store, active, info.statuses, info.signer)
        }
        stream.init?.let { validator.init(it, check(it)) }
        stream.segments.forEachIndexed { i, s -> validator.segment(i + 1, s, check(s)) }
        val live = validator.info()
        val (info, signature) = main ?: (C2paInfo(null, emptyList(), C2paFormat.BMFF.title) to null)
        val failed = live.failedParts
        val marked = if (signature != null && failed > 0) {
            signature.copy(integrity = Check.FAIL, problems = signature.problems + ct("core_c2pa_live_failed", failed, live.parts.size))
        } else signature
        return info.copy(live = live) to marked
    }
}
