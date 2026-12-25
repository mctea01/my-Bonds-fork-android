package diw.wallet.core.document

import diw.wallet.core.document.c2pa.AiProvenanceReader
import diw.wallet.core.document.c2pa.C2paContainers
import diw.wallet.core.document.c2pa.C2paExternal
import diw.wallet.core.document.c2pa.C2paFetch
import diw.wallet.core.document.c2pa.C2paLive
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.document.c2pa.C2paStore
import diw.wallet.core.i18n.ct
import kotlin.time.Instant

/** The content credentials of a file, checked by the common code on every platform. */
internal object C2paInspection {
    /**
     * Adds the C2PA manifest store of a file (any container of C2paContainers, or a sidecar .c2pa file), when it has
     * one, and what the file declares about AI generation and watermarks (C2PA actions, soft bindings, XMP), which is
     * read without detecting anything. A file of another format without a store is returned unchanged.
     */
    suspend fun contentCredentials(
        b: ByteArray, report: DocumentReport, pki: PkiCore, checks: CmsCore, trust: DocumentTrustSource, now: Instant,
        /** The file a sidecar manifest was made for, when the holder has it: the data hash is checked over it. */
        sidecarAsset: ByteArray? = null,
        external: C2paFetch? = null,
        /** The media type by the file name: the comment syntax structured text may use around its manifest. */
        mediaType: String? = null,
    ): DocumentReport {
        // A live media stream (an initialization segment and media segments, or one segment): every part is checked.
        val stream = if (sidecarAsset != null) null else runCatching { C2paLive.split(b) }.getOrNull()?.takeIf { C2paLive.isLive(it) }
        if (stream != null) {
            val (info, signature) = C2paLiveInspection(pki, checks, trust).inspect(stream, now, external)
            val live = info.live!!
            val note = ct("core_c2pa_live_present", live.parts.count { !it.init }, live.failedParts)
            val problems = if (signature == null && live.failedParts > 0) listOf(ct("core_c2pa_live_failed", live.failedParts, live.parts.size)) else emptyList()
            return report.copy(c2pa = info, signatures = report.signatures + listOfNotNull(signature), title = report.title ?: info.manifests.firstOrNull()?.title,
                notes = report.notes + note, problems = report.problems + problems)
        }
        val store = runCatching { C2paManifests.read(b, mediaType) }.getOrNull()?.let { s ->
            if (s.asset == null && sidecarAsset != null) C2paStore(s.container, s.root, s.manifests, sidecarAsset, C2paContainers.detect(sidecarAsset)) else s
        }
        if (store == null) {
            // A manifest store kept elsewhere (an HTML link, a text manifest block or checkpoint with a URI) is not fetched.
            C2paContainers.externalReference(b)?.let { return report.copy(notes = report.notes + ct("core_c2pa_external_reference", it)) }
            if (report.format != DocumentFormat.IMAGE) return report
            val ai = if (report.format == DocumentFormat.IMAGE) runCatching { AiProvenanceReader.read(b, null) }.getOrNull() else null
            return report.copy(aiProvenance = ai)
        }
        val (checked, checkedSignature) = C2paSignatures(pki, checks, trust).inspect(store, now)
        val info = C2paExternal.apply(store, checked, external)
        // Retrieved cloud data that does not match its label or fails as an embedded assertion rejects the claim.
        val before = checked.manifests.firstOrNull { it.active }?.statuses.orEmpty().toSet()
        val rejected = info.manifests.firstOrNull { it.active }?.statuses.orEmpty().any { it.failsIntegrity && it !in before }
        val signature = if (rejected && checkedSignature != null) {
            checkedSignature.copy(integrity = Check.FAIL, problems = checkedSignature.problems + ct("core_c2pa_ext_rejected"))
        } else checkedSignature
        val signed = info.manifests.filter { m -> m.statuses.any { it.code == "claimSignature.validated" } }.map { it.label }.toSet()
        val ai = runCatching { AiProvenanceReader.read(store.asset, store, signed) }.getOrNull()
        val note = ct("core_c2pa_present", info.manifests.size, store.container)
        return report.copy(c2pa = info, aiProvenance = ai, signatures = report.signatures + listOfNotNull(signature), title = report.title ?: info.manifests.firstOrNull()?.title, notes = report.notes + note)
    }

}
