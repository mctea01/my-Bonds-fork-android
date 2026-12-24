package diw.wallet.core.document.derived

import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.mrtd.Lds
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.mrtd.Mrz
import diw.wallet.core.i18n.ct
import kotlin.time.Instant

/**
 * The names the wallet gives the credentials it issues itself, so two of them can be told apart in the list and in
 * a picker: what the document is (its kind, read from its content) and what sets it apart from another of the same
 * kind (the issuing state and expiry of a travel document, the period a record covers, the date and signer of a
 * signed document). A file name is never used: it is the holder's label for the file, often a server's number, and
 * says nothing about the credential. Document numbers are never used either, since names are kept in the history
 * and shown in system pickers.
 */
object DerivedNames {
    /** What the travel document read from a chip is, from its zone. */
    fun travelKind(mrz: Mrz): String = when {
        mrz.format == Mrz.Format.CN_PERMIT && mrz.documentCode == "CT" -> ct("core_doc_permit_taiwan")
        mrz.format == Mrz.Format.CN_PERMIT -> ct("core_doc_permit")
        mrz.documentCode.startsWith("P") -> ct("core_doc_passport")
        mrz.documentCode.startsWith("V") -> ct("core_doc_visa")
        mrz.documentCode.firstOrNull() in setOf('I', 'A', 'C') -> ct("core_doc_id_card")
        else -> ct("core_doc_travel")
    }

    /** A travel document: its kind, issuing state and expiry ("Passport (TWN, valid until 2031-05-12)"). */
    fun travelDocument(mrz: Mrz, currentYear: Int): String {
        val state = mrz.issuingState.replace("<", "")
        val expiry = TravelDocumentFields.date(mrz.expiryDate, true, currentYear).takeIf { it.length == 10 && '?' !in it }
        return when {
            expiry != null && state.isNotEmpty() -> ct("core_name_travel", travelKind(mrz), state, expiry)
            expiry != null -> ct("core_name_dated", travelKind(mrz), ct("core_name_valid_until", expiry))
            state.isNotEmpty() -> ct("core_name_dated", travelKind(mrz), state)
            else -> travelKind(mrz)
        }
    }

    /** [travelDocument] of the zone in [dump], null when its DG1 cannot be read. */
    fun travelDocument(dump: MrtdDump, currentYear: Int): String? =
        dump.file(LdsFile.DG1)?.let { runCatching { Lds.dg1(it) }.getOrNull() }?.let { travelDocument(it, currentYear) }

    private fun join(vararg parts: String?): String = parts.filterNotNull().map { it.trim() }.filter { it.isNotEmpty() }.distinct().joinToString(ct("core_name_sep"))

    private fun dated(name: String, detail: String?): String = if (detail.isNullOrBlank()) name else ct("core_name_dated", name, detail)

    private fun period(name: String, from: Any?, to: Any?): String = when {
        from != null && to != null -> ct("core_name_period", name, from.toString(), to.toString())
        from != null || to != null -> dated(name, (from ?: to).toString())
        else -> name
    }

    private fun day(epochSeconds: Long?): String? = epochSeconds?.let { Instant.fromEpochSeconds(it).toString().take(10) }

    /**
     * A credential derived from a document: the structure the wallet reads from its [text] (an entry and exit
     * record with the period it covers, a permit association with its query date, a student status proof with its
     * school, an invoice with its seller and date), else an OpenCerts certificate, a MyData item ([source], with its
     * [period]), the title the document prints, or as a last resort the generic name; with the signer and the signing
     * date when they tell it apart. [addedAt] dates a document that gives no date of its own.
     */
    fun document(text: String?, report: DocumentReport?, source: String?, period: String?, addedAt: Long?): String {
        val sig = report?.let { DerivedCredentials.mainSignature(it) }
        val signer = sig?.signer?.commonName ?: sig?.signerName
        val signedOn = day(sig?.timestamp?.takeIf { it.trusted }?.time ?: sig?.claimedTime)
        text?.let { t ->
            when (val r = runCatching { MovementRecord.parse(t) }.getOrNull()) {
                is MainlandEntryExitRecord -> return period(ct("core_name_mainland_movements"), r.periodFrom, r.coveredUntil)
                is EntryExitCertificate -> return period(ct("core_bundle_kind_taiwan_entry_exit"), r.periodFrom, r.periodTo ?: r.issueDate)
                null -> {}
            }
            when (val c = runCatching { ParsedCertificate.parse(t) }.getOrNull()) {
                is MainlandPermitLink -> return dated(ct("core_bundle_kind_permit_link"), c.queryDate?.toString())
                is StudentStatusProof -> return dated(join(c.title, c.school), c.printDate?.toString())
                is ChinaInvoice -> return dated(join(c.kind, c.sellerName), c.issueDate?.toString())
                null -> {}
            }
        }
        report?.openCert?.name?.takeIf { it.isNotBlank() }?.let { return dated(it, signedOn) }
        val item = source?.takeIf { it.startsWith("MyData") }?.substringAfter('・')?.substringBefore('（')?.trim()?.takeIf { it.isNotEmpty() }
        if (item != null) return dated(item, period ?: signedOn ?: day(addedAt))
        val title = report?.title?.takeIf { it.isNotBlank() } ?: text?.let { DocumentFields.titleFromText(it) }
        if (title != null) return dated(join(title, signer), signedOn ?: period ?: day(addedAt))
        return dated(join(ct("core_name_document"), signer), signedOn ?: day(addedAt))
    }
}
