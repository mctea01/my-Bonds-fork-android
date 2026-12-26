package diw.wallet.core.document

import diw.wallet.core.document.derived.ChinaInvoice
import diw.wallet.core.document.ofd.OfdPackage
import diw.wallet.core.document.ofd.OfdStamp
import diw.wallet.core.document.ofd.OfdText
import diw.wallet.core.i18n.ct
import kotlin.time.Instant

/** The report of an OFD package (GB/T 33190): its signatures and seals, pages, title and attachments, on every platform. */
internal object OfdInspection {
    suspend fun report(files: Map<String, ByteArray>, base: DocumentReport, checks: CmsCore, now: Instant): DocumentReport {
        val ofd = OfdSignatures(files, checks)
        val pkg = runCatching { OfdPackage.read(files) }.getOrNull()
        val doc = pkg?.documents?.firstOrNull()
        val title = ofd.title() ?: doc?.let { d -> ChinaInvoice.parse(OfdText.extract(pkg, 1), d.tagValues())?.kind }
        val attachments = pkg?.documents.orEmpty().flatMap { it.attachments }
        val notes = buildList {
            if (attachments.isNotEmpty()) add(ct("core_ofd_attachments", attachments.joinToString(ct("core_sep_list")) { it.name }))
            if (pkg != null && pkg.documents.size > 1) add(ct("core_ofd_documents", pkg.documents.size))
            if (pkg != null && pkg.pages.any { it.repaired }) add(ct("core_ofd_repaired"))
        }
        return base.copy(
            format = DocumentFormat.OFD, title = title, pages = pkg?.pageCount ?: ofd.pageCount(), signatures = ofd.verify(now),
            entries = files.keys.toList(), signaturePlacements = pkg?.let { placements(it, ofd.stamps()) }.orEmpty(), notes = notes,
        )
    }

    /** The seals of the OFD package [files], or none when it is not one. */
    fun stamps(files: Map<String, ByteArray>): List<OfdStamp> = if ("OFD.xml" !in files) emptyList() else OfdSignatures(files).stamps()

    /** Each seal's place on its page, as fractions of the page (origin top left), for the frames over the preview. */
    private fun placements(pkg: OfdPackage, stamps: List<OfdStamp>): List<SignaturePlacementInfo> {
        val pages = pkg.documents.firstOrNull()?.pages.orEmpty()
        return stamps.mapNotNull { st ->
            val page = pages.firstOrNull { it.id == st.pageId } ?: pages.getOrNull(st.pageId.toIntOrNull()?.minus(1) ?: -1) ?: return@mapNotNull null
            val b = page.box
            SignaturePlacementInfo(
                st.label, page.index,
                ((st.boundary.x - b.x) / b.w).toFloat().coerceIn(0f, 1f), ((st.boundary.y - b.y) / b.h).toFloat().coerceIn(0f, 1f),
                ((st.boundary.x + st.boundary.w - b.x) / b.w).toFloat().coerceIn(0f, 1f), ((st.boundary.y + st.boundary.h - b.y) / b.h).toFloat().coerceIn(0f, 1f),
                true,
            )
        }
    }
}
