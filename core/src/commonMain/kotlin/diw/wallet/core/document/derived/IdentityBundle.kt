package diw.wallet.core.document.derived

import diw.wallet.core.profile.bonds.HolderHint
import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.mrtd.Lds
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.mrtd.Mrz
import diw.wallet.core.i18n.ct
import diw.wallet.core.profile.bonds.MoicaVerification
import diw.wallet.core.profile.bonds.MoicaSignedCredential
import diw.wallet.core.profile.bonds.MyDataText
import diw.wallet.core.profile.bonds.RocDate
import diw.wallet.core.util.str
import diw.wallet.core.util.strList
import diw.wallet.core.w3c.SdJwtDisclosures
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlin.time.Instant

/**
 * A credential that gathers what several of the holder's documents say about them, on the model of the Bonds national
 * ID card (docs/design/zkpassport.md 5.4 item 7). Any stored document can be the base or a source, so a holder from
 * anywhere can use it: a travel document chip of any state, a national ID card signed with the citizen certificate,
 * documents read as a structure (permit associations, entry and exit records) and any other document whose text gives a
 * name, a birth date and document numbers. Linking is by number, followed through every source. Sources whose content is
 * signed as a whole (chips, the national ID card, documents with a valid signature that chains to a trusted anchor) also
 * link by the same birth date and name; with the same birth date but names that cannot be compared (simplified and
 * traditional characters, two romanisations) the holder must confirm. A source whose birth date differs from the base's
 * is never merged. Signed, trusted sources are recommended and their values come first; each claim keeps the source it
 * came from, the evidence lists the sources (and those a link goes through) with what the wallet found about each, and
 * the whole credential is only as strong as its weakest source. Chip claims keep the names of [TravelDocumentFields], so
 * passive authentication can still be repeated.
 */
object IdentityBundle {
    const val VCT = "urn:diw-wallet:vct:identity-bundle:1"
    const val EVIDENCE = "IdentityBundleSources"

    const val NAME = "name"
    const val FULL_NAME = "fullName"
    const val ENGLISH_NAME = "englishName"
    const val NATIONAL_ID_NUMBER = "nationalIdNumber"
    const val HOUSEHOLD_ADDRESS = "householdAddress"
    const val PLACE_OF_BIRTH = "placeOfBirth"
    const val PERSONAL_NUMBER = "personalNumber"
    const val PASSPORT_NUMBER = "passportNumber"
    const val PASSPORT_EXPIRY = "passportExpiryDate"
    const val TRAVEL_PERMIT_NUMBER = "travelPermitNumber"
    const val TRAVEL_PERMIT_EXPIRY = "travelPermitValidUntil"
    const val RESIDENCE_PERMIT_NUMBER = "residencePermitNumber"
    const val RESIDENCE_PERMIT_EXPIRY = "residencePermitValidUntil"
    const val OTHER_DOCUMENT_NUMBER = "otherTravelDocumentNumber"
    const val OTHER_DOCUMENT_EXPIRY = "otherTravelDocumentExpiryDate"
    const val OTHER_ID_NUMBER = "otherIdNumber"
    const val BIRTH_DATE = TravelDocumentFields.BIRTH_DATE

    /** The tier of a verified national ID card: its citizen certificate chains to the built-in GPKI anchors. */
    const val NATIONAL_ID_TIER = "T2"

    /** [Candidate.via] of a source linked by birth date and name, or by the holder's confirmation. */
    const val VIA_NAME = "nameAndBirthDate"
    const val VIA_HOLDER = "holderConfirmed"

    /** Where a claim can come from, in the order a value is taken when two sources give one. */
    enum class Kind(private val key: String) {
        NATIONAL_ID("core_bundle_kind_national_id"),
        TRAVEL_DOCUMENT("core_bundle_kind_travel_document"),
        TAIWAN_ENTRY_EXIT("core_bundle_kind_taiwan_entry_exit"),
        PERMIT_LINK("core_bundle_kind_permit_link"),
        MAINLAND_ENTRY_EXIT("core_bundle_kind_mainland_entry_exit"),
        OTHER_DOCUMENT("core_bundle_kind_other");

        /** The kind in the app's language. */
        val label: String get() = ct(key)
    }

    /**
     * One document as a source: its [numbers] (normalized) link it to others, [birthDate] (YYYY-MM-DD) is compared
     * with the chip's, [claims] are what it adds. [names] (normalized, see [nameKey]) link the signed sources by name.
     * [verdict] and [trustTier] are what the wallet found about the file ([trustTier] already lowered by a failed
     * check, see [effectiveTier]). [permits] are the numbers among [numbers] that are mainland travel permit numbers,
     * the only ones that match with the issue count appended.
     */
    data class Source(
        val id: String,
        val kind: Kind,
        val title: String,
        val sha256: String,
        val numbers: Set<String>,
        val birthDate: String?,
        val claims: List<DerivedClaim>,
        val verdict: String?,
        val trustTier: String?,
        val checkedAt: Long?,
        val names: Set<String> = emptySet(),
        val permits: Set<String> = emptySet(),
    ) {
        /** A valid signature that chains to a trusted anchor (T1 or T2): the sources the wallet recommends. */
        val endorsed: Boolean get() = verdict == "VALID" && (trustTier == "T1" || trustTier == "T2")

        /** A chip, or content whose signature the wallet trusts (the checked national ID card, an endorsed document), so a birth date and name can link it. */
        val strong: Boolean get() = kind == Kind.TRAVEL_DOCUMENT || endorsed

        /** Endorsed sources first, then by trust tier, then by kind. */
        internal val rank: Int get() = (if (endorsed) 0 else 10) + when (trustTier) { "T1" -> 1; "T2" -> 2; "T3" -> 3; "T4" -> 4; else -> 5 }
    }

    /**
     * [NEEDS_CONFIRMATION]: a chip or national ID card with the chip's birth date whose name cannot be compared; the
     * holder confirms it is theirs before it is merged or links anything further.
     */
    enum class LinkStatus { LINKED, BIRTH_DATE_DIFFERS, NEEDS_CONFIRMATION }

    /**
     * A source linked to the chip: [via] is the claim name of the number that linked it, null for the chip itself.
     * [path] lists the sources the link goes through (the chip itself left out): the credential depends on them too,
     * so they count in its trust even when none of their claims is kept.
     */
    data class Candidate(val source: Source, val status: LinkStatus, val via: String?, val path: List<Source> = emptyList()) {
        val usable: Boolean get() = status == LinkStatus.LINKED && source.claims.isNotEmpty()
    }

    /** Two sources that give different values for the same claim; [kept] is the one the credential carries. */
    data class Conflict(val name: String, val kept: String, val other: String, val otherSource: Source)

    /** The claims of a bundle: the chip's, then each source's in order, with the source of each added claim. */
    data class Merged(val claims: List<DerivedClaim>, val sourceOf: Map<String, Source>, val conflicts: List<Conflict>, val sources: List<Candidate>)

    private val labelKeys: Map<String, String> = mapOf(
        NAME to "core_bundle_name", FULL_NAME to "core_bundle_full_name", ENGLISH_NAME to "core_bundle_english_name",
        NATIONAL_ID_NUMBER to "core_bundle_national_id_number", HOUSEHOLD_ADDRESS to "core_bundle_household_address",
        PLACE_OF_BIRTH to "core_bundle_place_of_birth", PERSONAL_NUMBER to "core_bundle_personal_number",
        PASSPORT_NUMBER to "core_bundle_passport_number", PASSPORT_EXPIRY to "core_bundle_passport_expiry",
        TRAVEL_PERMIT_NUMBER to "core_bundle_travel_permit_number", TRAVEL_PERMIT_EXPIRY to "core_bundle_travel_permit_expiry",
        RESIDENCE_PERMIT_NUMBER to "core_bundle_residence_permit_number", RESIDENCE_PERMIT_EXPIRY to "core_bundle_residence_permit_expiry",
        OTHER_DOCUMENT_NUMBER to "core_bundle_other_document_number", OTHER_DOCUMENT_EXPIRY to "core_bundle_other_document_expiry",
        "hkMacaoTravelPermitNumber" to "core_bundle_hk_macao_travel_permit_number",
        "hkMacaoResidencePermitNumber" to "core_bundle_hk_macao_residence_permit_number",
        "permanentResidenceIdNumber" to "core_bundle_permanent_residence_id_number",
        "residentIdNumber" to "core_bundle_resident_id_number",
        OTHER_ID_NUMBER to "core_bundle_other_id_number", BIRTH_DATE to "core_bundle_birth_date",
        VIA_NAME to "core_bundle_via_name", VIA_HOLDER to "core_bundle_via_holder",
    )

    /** Readable names of the claims sources add, in the app's language. */
    val labels: Map<String, String> get() = labelKeys.filterKeys { it != VIA_NAME && it != VIA_HOLDER }.mapValues { ct(it.value) }

    /** The readable name of a claim, or of how a source was linked ([VIA_NAME], [VIA_HOLDER]). */
    fun labelOf(name: String): String = labelKeys[name]?.let { ct(it) } ?: TravelDocumentFields.labels[name] ?: name

    /** A name for comparing: letters only, upper case, full-width forms folded. */
    fun nameKey(name: String): String = MyDataText.halfWidth(name).uppercase().filter { it.isLetter() }

    /**
     * The keys a name links by: its letters in order, and its words in sorted order, so that "SURNAME GIVEN" from a
     * zone matches "Given Surname" from another document. Keys shorter than two letters are left out.
     */
    fun nameKeys(name: String): Set<String> {
        val upper = MyDataText.halfWidth(name).uppercase()
        val words = upper.map { if (it.isLetter()) it else ' ' }.joinToString("").split(' ').filter { it.isNotEmpty() }.sorted().joinToString(" ")
        return setOf(nameKey(name), words).filter { it.count(Char::isLetter) >= 2 }.toSet()
    }

    private val taiwanId = Regex("^[A-Z][1289]\\d{8}$")

    /** Upper case letters and digits only, full-width forms folded. */
    fun normalize(number: String): String = MyDataText.halfWidth(number).uppercase().filter { it in 'A'..'Z' || it in '0'..'9' }

    /** A Taiwan national ID or resident certificate number in [raw], or null. */
    fun taiwanIdIn(raw: String?): String? = raw?.let { normalize(it) }?.takeIf { taiwanId.matches(it) }

    /**
     * Whether two normalized numbers name the same document: equal, or, when both are mainland travel permit numbers
     * ([permits]), the eight digit number and the same printed with its two digit issue count appended.
     */
    fun sameNumber(a: String, b: String, permits: Boolean = false): Boolean {
        if (a.length < 6 || b.length < 6) return false
        if (a == b) return true
        if (!permits) return false
        val (short, long) = if (a.length <= b.length) a to b else b to a
        return short.length == 8 && long.length == 10 && long.all { it.isDigit() } && long.startsWith(short)
    }

    private fun claim(name: String, value: String) = DerivedClaim(name, value, labelKeys[name]?.let { ct(it) })

    private fun cjk(s: String) = s.any { it in '\u4e00'..'\u9fff' }

    private fun signature(report: DocumentReport?): Triple<String?, String?, Long?> {
        if (report == null) return Triple(null, null, null)
        return Triple(report.verdict.name, effectiveTier(report.verdict.name, report.signatures.firstNotNullOfOrNull { it.trust?.tier }), report.checkedAt)
    }

    /**
     * The tier a source counts at: the chain's [tier] only when the check passed ([verdict] VALID). A failed check
     * (content changed, certificate revoked, chip data groups not matching) is T4 whatever the chain; a partly valid
     * file counts at T3 at best; an unsigned file has none.
     */
    fun effectiveTier(verdict: String?, tier: String?): String? = when (verdict) {
        "VALID" -> tier
        "INVALID" -> "T4"
        "PARTIAL" -> listOfNotNull(tier, "T3").max()
        else -> null
    }

    /**
     * A travel document chip as a source. For the [primary] chip (the one the credential is made from) only what its
     * zone claims do not already carry is added: the national ID number some passports keep in the optional data,
     * and the DG11 details. Another chip adds its number and expiry under the claim of its kind.
     */
    fun fromChip(id: String, title: String, sha256: String, dump: MrtdDump, report: DocumentReport?, primary: Boolean, currentYear: Int): Source? {
        val mrz = dump.file(LdsFile.DG1)?.let { runCatching { Lds.dg1(it) }.getOrNull() } ?: return null
        val dg11 = dump.file(LdsFile.DG11)?.let { runCatching { Lds.dg11(it) }.getOrNull() }
        val number = normalize(mrz.documentNumber)
        val claims = buildList {
            if (!primary) {
                val (n, e) = when {
                    mrz.format == Mrz.Format.CN_PERMIT -> TRAVEL_PERMIT_NUMBER to TRAVEL_PERMIT_EXPIRY
                    mrz.documentCode.startsWith("P") -> PASSPORT_NUMBER to PASSPORT_EXPIRY
                    else -> OTHER_DOCUMENT_NUMBER to OTHER_DOCUMENT_EXPIRY
                }
                add(claim(n, number))
                add(claim(e, TravelDocumentFields.date(mrz.expiryDate, true, currentYear)))
            }
            (taiwanIdIn(mrz.optionalData) ?: taiwanIdIn(mrz.optionalData2))?.let { add(claim(NATIONAL_ID_NUMBER, it)) }
            dg11?.fullName?.let { raw ->
                // DG11 writes the separator of name parts as a comma; a Chinese name is written without one.
                val v = raw.replace('<', ' ').trim().let { if (cjk(it)) it.filterNot { c -> c == ',' || c.isWhitespace() } else it }
                if (v.isNotEmpty()) add(claim(if (cjk(v)) NAME else FULL_NAME, v))
            }
            dg11?.placeOfBirth?.replace('<', ' ')?.trim()?.takeIf { it.isNotEmpty() }?.let { add(claim(PLACE_OF_BIRTH, it)) }
            dg11?.personalNumber?.let { p ->
                val tw = taiwanIdIn(p)
                if (tw != null) add(claim(NATIONAL_ID_NUMBER, tw))
                else normalize(p).takeIf { it.length >= 4 }?.let { add(claim(PERSONAL_NUMBER, it)) }
            }
        }.distinctBy { it.name }
        val birth = dg11?.fullBirthDate?.takeIf { it.length == 8 && it.all(Char::isDigit) }?.let { "${it.take(4)}-${it.substring(4, 6)}-${it.substring(6)}" }
            ?: TravelDocumentFields.date(mrz.birthDate, false, currentYear).takeIf { it.length == 10 && '?' !in it }
        val numbers = setOf(number) + claims.filter { it.name.endsWith("Number") }.map { normalize(it.value) }
        val names = (listOf(mrz.primaryIdentifier + " " + mrz.secondaryIdentifier) + claims.filter { it.name == NAME || it.name == FULL_NAME }.map { it.value })
            .flatMap { nameKeys(it) }.toSet()
        val (verdict, tier, at) = signature(report)
        val permits = if (mrz.format == Mrz.Format.CN_PERMIT) setOf(number) else emptySet()
        return Source(id, Kind.TRAVEL_DOCUMENT, title, sha256, numbers.filter { it.length >= 6 }.toSet(), birth, claims, verdict, tier, at, names, permits)
    }

    /**
     * The Bonds national ID card made from a MyData national ID PDF, as a source. Its claims are signed by the card,
     * not by the PDF, so the card's own check decides: [verification] is the result of [MoicaSignedCredential.verify]
     * (the citizen certificate chains to MOICA under GRCA, so T2), null when it failed; the PDF is only the file the
     * card was read from.
     */
    fun fromNationalIdCard(id: String, title: String, sha256: String, card: MoicaSignedCredential, verification: MoicaVerification?, checkedAt: Long): Source? {
        val values = verification?.claims ?: card.disclosures.mapNotNull { d ->
            runCatching { SdJwtDisclosures.decode(d) }.getOrNull()?.let { dis ->
                val name = dis.name ?: return@let null
                (dis.value as? JsonPrimitive)?.takeIf { it.isString }?.content?.let { name to it }
            }
        }.toMap()
        val unifiedNo = values["unifiedNo"]?.let { normalize(it) } ?: return null
        val claims = listOfNotNull(
            values["name"]?.replace(" ", "")?.takeIf { it.isNotEmpty() }?.let { claim(NAME, it) },
            claim(NATIONAL_ID_NUMBER, unifiedNo),
            values["addressOfHousehold"]?.trim()?.takeIf { it.isNotEmpty() }?.let { claim(HOUSEHOLD_ADDRESS, it) },
        )
        val birth = values["birthdate"]?.let { RocDate.parse(it)?.gregorian?.toString() }
        val withBirth = claims + listOfNotNull(birth?.let { claim(BIRTH_DATE, it) })
        val verdict = if (verification != null) "VALID" else "INVALID"
        val tier = if (verification != null) NATIONAL_ID_TIER else null
        val names = values["name"]?.let { nameKeys(it) }.orEmpty()
        return Source(id, Kind.NATIONAL_ID, title, sha256, setOf(unifiedNo), birth, withBirth, verdict, tier, checkedAt, names)
    }

    /**
     * A document read from its text as a source: a permit association, a mainland China entry and exit record or a
     * Taiwan entry and exit certificate; null for anything else.
     */
    fun fromText(id: String, title: String, sha256: String, text: String, report: DocumentReport?, holders: List<HolderHint> = emptyList()): Source? {
        val (verdict, tier, at) = signature(report)
        MainlandPermitLink.parse(text)?.let { p ->
            val claims = buildList {
                p.name?.let { add(claim(NAME, it)) }
                p.travelPermit?.let { t ->
                    add(claim(TRAVEL_PERMIT_NUMBER, normalize(t.number)))
                    t.validUntil?.let { add(claim(TRAVEL_PERMIT_EXPIRY, it.toString())) }
                }
                p.residencePermit?.let { r ->
                    add(claim(RESIDENCE_PERMIT_NUMBER, normalize(r.number)))
                    r.validUntil?.let { add(claim(RESIDENCE_PERMIT_EXPIRY, it.toString())) }
                }
            }
            val permits = setOfNotNull(p.travelPermit?.let { normalize(it.number) })
            return Source(id, Kind.PERMIT_LINK, title, sha256, p.permits.map { normalize(it.number) }.toSet(), p.birthDate?.toString(), claims, verdict, tier, at, p.name?.let { nameKeys(it) }.orEmpty(), permits)
        }
        MainlandEntryExitRecord.parse(text)?.let { r ->
            val kind = MainlandEntryExitRecord.documentKind(r.documentLabel)
            val claims = buildList {
                r.name?.let { add(claim(NAME, it)) }
                if (kind != null && r.documentNumber != null) add(DerivedClaim(kind.claim, normalize(r.documentNumber), labelKeys[kind.claim]?.let { ct(it) } ?: kind.label))
            }
            val numbers = (listOfNotNull(r.documentNumber) + r.movements.mapNotNull { it.documentNumber }).map { normalize(it) }.toSet()
            val permits = if (kind?.claim == TRAVEL_PERMIT_NUMBER) numbers else emptySet()
            return Source(id, Kind.MAINLAND_ENTRY_EXIT, title, sha256, numbers, r.birthDate?.toString(), claims, verdict, tier, at, r.name?.let { nameKeys(it) }.orEmpty(), permits)
        }
        EntryExitCertificate.parse(text)?.let { c ->
            val claims = buildList {
                c.name?.let { add(claim(NAME, it)) }
                c.englishName?.let { add(claim(ENGLISH_NAME, it)) }
                taiwanIdIn(c.idNumber)?.let { add(claim(NATIONAL_ID_NUMBER, it)) }
            }
            val names = listOfNotNull(c.name, c.englishName).flatMap { nameKeys(it) }.toSet()
            return Source(id, Kind.TAIWAN_ENTRY_EXIT, title, sha256, setOfNotNull(c.idNumber?.let { normalize(it) }), c.birthDate?.toString(), claims, verdict, tier, at, names)
        }
        // A household record lists every person: only the block matched to the holder speaks for them, else nothing.
        DocumentFields.householdHolder(text, holders)?.let { own -> return if (own.isEmpty()) null else fromClaims(id, title, sha256, own, report) }
        val claims = ParsedCertificate.parse(text)?.claims() ?: DocumentFields.fromText(text)
        return fromClaims(id, title, sha256, claims, report)
    }

    private val nameLabels = listOf("姓名", "名字", "持證人", "持有人", "NAME", "FULL NAME")
    private val birthLabels = listOf("出生日期", "出生年月日", "生日", "BIRTH")
    private val numberLabels = listOf("身分證", "身份證", "身份证", "統一編號", "統號", "證號", "证号", "證件號碼", "证件号码", "護照", "护照",
        "公民身份", "居留", "PASSPORT", "ID NO", "IDNUMBER", "PERMIT NO", "PERSONNUMMER", "IDENTITY", "DOCUMENT NO", "DOCUMENTNUMBER", "PERMITNUMBER", "PERSONAL NO", "NATIONAL ID")
    private val dateLabels = listOf("日期", "效期", "有效", "期限", "DATE", "EXPIR", "VALID")
    private val notPersonal = setOf(DerivedCredentials.CLAIM_FILE_NAME, DerivedCredentials.CLAIM_TITLE, DerivedCredentials.CLAIM_SIGNER, DerivedCredentials.CLAIM_SOURCE)

    private fun labelled(c: DerivedClaim, words: List<String>): Boolean {
        if (c.name in notPersonal) return false
        val key = MyDataText.halfWidth((c.label ?: "") + " " + c.name).uppercase()
        return words.any { it in key }
    }

    /** A birth date in the forms documents print it (2001-02-03, 2001/2/3, 2001年2月3日, 民國 090年02月03日, 03.02.2001), as YYYY-MM-DD. */
    fun birthDateOf(raw: String): String? {
        RocDate.parse(raw)?.takeIf { "民國" in raw || raw.trim().length <= 12 && Regex("^\\s*\\d{2,3}\\s*年").containsMatchIn(raw) }?.gregorian?.let { return it.toString() }
        val t = MyDataText.halfWidth(raw)
        fun date(y: String, m: String, d: String) = runCatching { kotlinx.datetime.LocalDate(y.toInt(), m.toInt(), d.toInt()).toString() }.getOrNull()
        Regex("(\\d{4})\\s*[-/.年]\\s*(\\d{1,2})\\s*[-/.月]\\s*(\\d{1,2})").find(t)?.let { return date(it.groupValues[1], it.groupValues[2], it.groupValues[3]) }
        Regex("(\\d{1,2})\\s*[./-]\\s*(\\d{1,2})\\s*[./-]\\s*(\\d{4})").find(t)?.let { return date(it.groupValues[3], it.groupValues[2], it.groupValues[1]) }
        return null
    }

    /**
     * Any other document as a source, from the claims read from its content: a name, a birth date and the numbers
     * labelled as identity or document numbers (a Taiwan national ID number by its form, else the first one as
     * [OTHER_ID_NUMBER]; every one links). Null when nothing identifies a person.
     */
    fun fromClaims(id: String, title: String, sha256: String, claims: List<DerivedClaim>, report: DocumentReport?): Source? {
        val name = claims.firstOrNull { labelled(it, nameLabels) && it.value.isNotBlank() && it.value.length <= 60 }?.value?.trim()
        val birth = claims.filter { labelled(it, birthLabels) }.firstNotNullOfOrNull { birthDateOf(it.value) }
        val numbers = claims.filter { labelled(it, numberLabels) && !labelled(it, dateLabels) }.map { normalize(it.value) }
            .filter { n -> n.length in 6..20 && n.count { it.isDigit() } >= 2 }.distinct()
        if (numbers.isEmpty() && (name == null || birth == null)) return null
        val tw = numbers.firstOrNull { taiwanId.matches(it) }
        val other = numbers.firstOrNull { it != tw }
        val label = other?.let { o -> claims.first { labelled(it, numberLabels) && !labelled(it, dateLabels) && normalize(it.value) == o }.let { it.label ?: it.name } }
        val out = listOfNotNull(
            name?.let { claim(NAME, it) },
            birth?.let { claim(BIRTH_DATE, it) },
            tw?.let { claim(NATIONAL_ID_NUMBER, it) },
            other?.let { DerivedClaim(OTHER_ID_NUMBER, it, label) },
        )
        val (verdict, tier, at) = signature(report)
        val names = name?.let { nameKeys(it) }.orEmpty()
        return Source(id, Kind.OTHER_DOCUMENT, title, sha256, numbers.toSet(), birth, out, verdict, tier, at, names)
    }

    /**
     * The sources linked to [primary], following numbers from source to source, and for chips and endorsed sources
     * (the checked national ID card among them) the birth date with a name ([confirmed] lists the ids of those the
     * holder confirmed). A source whose birth date differs from the base's, or that waits for confirmation, is listed
     * but links nothing further.
     */
    fun link(primary: Source, others: List<Source>, confirmed: Set<String> = emptySet()): List<Candidate> {
        // Each known number with the source that brought it in (null for the chip), to record the path of a link.
        val known = LinkedHashMap<String, Source?>().apply { primary.numbers.forEach { put(it, null) } }
        val knownPermits = primary.permits.toMutableSet()
        val strong = mutableListOf(primary)
        val linked = LinkedHashMap<String, Candidate>()
        fun pathThrough(parent: Source?): List<Source> =
            if (parent == null || parent.id == primary.id) emptyList() else linked[parent.id]?.path.orEmpty() + parent
        var changed = true
        while (changed) {
            changed = false
            for (s in others) {
                if (s.id == primary.id || linked[s.id]?.status == LinkStatus.LINKED || linked[s.id]?.status == LinkStatus.BIRTH_DATE_DIFFERS) continue
                val hit = s.numbers.firstNotNullOfOrNull { n -> known.keys.firstOrNull { k -> sameNumber(k, n, k in knownPermits && n in s.permits) }?.let { n to it } }
                val candidate = if (hit != null) {
                    val (number, match) = hit
                    val differs = primary.birthDate != null && s.birthDate != null && primary.birthDate != s.birthDate
                    val permit = number in s.permits
                    val via = s.claims.firstOrNull { it.name.endsWith("Number") && sameNumber(normalize(it.value), number, permit) }?.name
                        ?: primary.claims.firstOrNull { it.name.endsWith("Number") && sameNumber(normalize(it.value), number, permit) }?.name
                        ?: TravelDocumentFields.DOCUMENT_NUMBER
                    Candidate(s, if (differs) LinkStatus.BIRTH_DATE_DIFFERS else LinkStatus.LINKED, via, pathThrough(known[match]))
                } else if (s.strong && s.birthDate != null && s.birthDate == primary.birthDate) {
                    val byName = strong.firstOrNull { it.names.intersect(s.names).isNotEmpty() }
                    when {
                        byName != null -> Candidate(s, LinkStatus.LINKED, VIA_NAME, pathThrough(byName))
                        s.id in confirmed -> Candidate(s, LinkStatus.LINKED, VIA_HOLDER)
                        else -> Candidate(s, LinkStatus.NEEDS_CONFIRMATION, null)
                    }
                } else null
                if (candidate == null || linked[s.id] == candidate) continue
                linked[s.id] = candidate
                if (candidate.status == LinkStatus.LINKED) {
                    s.numbers.forEach { if (it !in known) known[it] = s }
                    knownPermits += s.permits
                    if (s.strong) strong += s
                    changed = true
                }
            }
        }
        return linked.values.sortedWith(compareBy({ it.status.ordinal }, { it.source.rank }, { it.source.kind.ordinal }))
    }

    private fun same(a: String, b: String) = MyDataText.halfWidth(a).uppercase().filterNot { it.isWhitespace() } == MyDataText.halfWidth(b).uppercase().filterNot { it.isWhitespace() }

    /**
     * The claims of the chip ([chipClaims]) followed by those of [chosen] in the order of [Kind]: the first source to
     * give a claim decides its value, and a different value from a later source is reported as a conflict. Sources
     * that are not [Candidate.usable] are skipped.
     */
    fun merge(chipClaims: List<DerivedClaim>, chosen: List<Candidate>): Merged {
        val taken = chipClaims.associateBy { it.name }.toMutableMap()
        val added = ArrayList<DerivedClaim>()
        val sourceOf = LinkedHashMap<String, Source>()
        val conflicts = ArrayList<Conflict>()
        val used = chosen.filter { it.usable }.sortedWith(compareBy({ it.source.rank }, { it.source.kind.ordinal }))
        for (c in used) {
            for (claim in c.source.claims) {
                val existing = taken[claim.name]
                if (existing == null) {
                    taken[claim.name] = claim
                    added += claim
                    sourceOf[claim.name] = c.source
                } else if (!same(existing.value, claim.value)) {
                    conflicts += Conflict(claim.name, existing.value, claim.value, c.source)
                }
            }
        }
        val contributing = used.filter { c -> sourceOf.values.any { it.id == c.source.id } }
        return Merged(chipClaims + added, sourceOf, conflicts, contributing)
    }

    /** The weakest of the trust tiers ("T1" strongest); "none" when any source has no trusted signature. */
    fun weakestTier(tiers: List<String?>): String = if (tiers.any { it == null }) "none" else tiers.filterNotNull().maxOrNull() ?: "none"

    /**
     * The sources of [merged] that supplied one of [names] (the claims the holder kept), and the sources their links go
     * through, as evidence. Numbers are never written here, only the name of the claim that linked each source, since
     * evidence is always visible.
     */
    fun evidence(primary: Source, merged: Merged, names: Set<String>, now: Instant): JsonObject? {
        val bySource = merged.sourceOf.filterKeys { it in names }.entries.groupBy({ it.value.id }, { it.key })
        val giving = merged.sources.filter { it.source.id in bySource }
        if (giving.isEmpty()) return null
        val through = giving.flatMap { it.path }.distinctBy { it.id }.filter { p -> giving.none { it.source.id == p.id } }
        return buildJsonObject {
            put("type", EVIDENCE)
            put("checkedAt", now.toString())
            put("weakestTier", weakestTier(listOf(primary.trustTier) + giving.map { it.source.trustTier } + through.map { it.trustTier }))
            putJsonArray("sources") {
                giving.forEach { c -> add(sourceEntry(c.source, c.via, bySource[c.source.id].orEmpty(), c.path)) }
                through.forEach { p -> add(sourceEntry(p, merged.sources.firstOrNull { it.source.id == p.id }?.via, emptyList(), emptyList(), linkOnly = true)) }
            }
        }
    }

    private fun sourceEntry(s: Source, via: String?, claims: List<String>, path: List<Source>, linkOnly: Boolean = false) = buildJsonObject {
        put("kind", s.kind.name)
        put("sha256", s.sha256.lowercase())
        s.verdict?.let { put("verdict", it) }
        s.trustTier?.let { put("trustTier", it) }
        s.checkedAt?.let { put("checkedAt", Instant.fromEpochSeconds(it).toString()) }
        via?.let { put("linkedBy", it) }
        if (path.isNotEmpty()) putJsonArray("linkedThrough") { path.forEach { add(JsonPrimitive(it.sha256.lowercase())) } }
        if (linkOnly) put("linkOnly", true)
        putJsonArray("claims") { claims.forEach { add(JsonPrimitive(it)) } }
    }

    private fun verdictText(v: String?) = when (v) {
        "VALID" -> ct("core_bundle_verdict_valid")
        "PARTIAL" -> ct("core_bundle_verdict_partial")
        "INVALID" -> ct("core_bundle_verdict_invalid")
        "UNSIGNED" -> ct("core_bundle_verdict_unsigned")
        else -> ct("core_bundle_verdict_none")
    }

    /**
     * Verifier side of [evidence]: the wallet's statement about each source whose claims are disclosed (every source
     * for the holder's own view) and the sources their links go through, and the weakest tier, which applies to the
     * whole credential.
     */
    fun verify(e: JsonObject, disclosed: Map<String, JsonElement>, own: Boolean): List<EvidenceResult> {
        val sources = (e["sources"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        val giving = if (own || disclosed.isEmpty()) sources else sources.filter { s -> s.strList("claims").any { it in disclosed } }
        val through = giving.flatMap { it.strList("linkedThrough") }.toSet()
        val shown = sources.filter { it in giving || it.str("sha256") in through }
        val results = shown.map { s ->
            val kind = runCatching { Kind.valueOf(s.str("kind") ?: "") }.getOrNull()
            val claims = s.strList("claims").filter { own || disclosed.isEmpty() || it in disclosed }.joinToString("、") { labelOf(it) }
            val at = s.str("checkedAt")?.take(10) ?: ct("core_bundle_date_unknown")
            val verdict = verdictText(s.str("verdict"))
            val detail = (if (own) ct("core_bundle_checked_own", at, verdict) else ct("core_bundle_checked_other", at, verdict)) +
                (s.str("trustTier")?.let { ct("core_bundle_tier", it) } ?: "") +
                (if (claims.isEmpty()) ct("core_bundle_link_only") else ct("core_bundle_gives", claims)) +
                (s.str("linkedBy")?.let { ct("core_bundle_linked", labelOf(it)) } ?: "") +
                if (own) "" else ct("core_bundle_statement")
            EvidenceResult(EVIDENCE, ct("core_bundle_source_title", kind?.label ?: ct("core_bundle_other_kind")), Check.NOT_CHECKED, detail)
        }
        val hidden = sources.size - shown.size
        val weakest = when (val w = e.str("weakestTier")) {
            null, "none" -> ct("core_bundle_untrusted")
            else -> w
        }
        val summary = EvidenceResult(
            EVIDENCE, ct("core_bundle_summary_title"), Check.NOT_CHECKED,
            ct("core_bundle_summary", sources.size, weakest) + if (hidden > 0) ct("core_bundle_hidden", hidden) else "",
        )
        return listOf(summary) + results
    }
}
