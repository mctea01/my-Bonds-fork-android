package diw.wallet.core.document.derived

import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.mrtd.Lds
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.mrtd.Mrz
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
 * ID card (docs/design/zkpassport.md 5.4 item 7): the travel document chip read here is the base, and documents that name the
 * same person by a document number add claims (the national ID card's number and household address, the Chinese name
 * and place of birth of DG11, the mainland travel permit and residence permit numbers of a permit association, the
 * number a mainland entry and exit record was queried with). Linking is by number, followed through every source (a
 * passport that holds the national ID number reaches the national ID card, a travel permit chip reaches the records
 * queried with it). Chips and the national ID card, whose content is signed, also link by the same birth date and
 * name; with the same birth date but names that cannot be compared (simplified and traditional characters, two
 * romanisations) the holder must confirm. A source whose birth date differs from the chip's is never merged. Each
 * claim keeps the
 * source it came from, and the evidence lists the sources with what the wallet found about each, so the whole
 * credential is only as strong as its weakest source. The chip claims keep the names of [TravelDocumentFields], so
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

    /** [Candidate.via] of a source linked by birth date and name, or by the holder's confirmation. */
    const val VIA_NAME = "nameAndBirthDate"
    const val VIA_HOLDER = "holderConfirmed"

    /** Where a claim can come from, in the order a value is taken when two sources give one. */
    enum class Kind(val label: String) {
        NATIONAL_ID("身分證自發卡（自然人憑證簽署）"),
        TRAVEL_DOCUMENT("旅行證件晶片"),
        TAIWAN_ENTRY_EXIT("入出國日期證明書"),
        PERMIT_LINK("通行證與居住證關聯查詢結果"),
        MAINLAND_ENTRY_EXIT("出入境記錄查詢結果"),
    }

    /**
     * One document as a source: its [numbers] (normalized) link it to others, [birthDate] (YYYY-MM-DD) is compared
     * with the chip's, [claims] are what it adds. [names] (normalized, see [nameKey]) link the signed sources by name.
     * [verdict] and [trustTier] are what the wallet found about the file.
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
    ) {
        /** A chip or the national ID card: content signed as a whole, so a birth date and name can link it. */
        val strong: Boolean get() = kind == Kind.TRAVEL_DOCUMENT || kind == Kind.NATIONAL_ID
    }

    /**
     * [NEEDS_CONFIRMATION]: a chip or national ID card with the chip's birth date whose name cannot be compared; the
     * holder confirms it is theirs before it is merged or links anything further.
     */
    enum class LinkStatus { LINKED, BIRTH_DATE_DIFFERS, NEEDS_CONFIRMATION }

    /** A source linked to the chip: [via] is the claim name of the number that linked it, null for the chip itself. */
    data class Candidate(val source: Source, val status: LinkStatus, val via: String?) {
        val usable: Boolean get() = status == LinkStatus.LINKED && source.claims.isNotEmpty()
    }

    /** Two sources that give different values for the same claim; [kept] is the one the credential carries. */
    data class Conflict(val name: String, val kept: String, val other: String, val otherSource: Source)

    /** The claims of a bundle: the chip's, then each source's in order, with the source of each added claim. */
    data class Merged(val claims: List<DerivedClaim>, val sourceOf: Map<String, Source>, val conflicts: List<Conflict>, val sources: List<Candidate>)

    /** Readable names of the claims sources add. */
    val labels: Map<String, String> = mapOf(
        NAME to "姓名", FULL_NAME to "全名（晶片）", ENGLISH_NAME to "英文姓名",
        NATIONAL_ID_NUMBER to "身分證統一編號", HOUSEHOLD_ADDRESS to "戶籍地址", PLACE_OF_BIRTH to "出生地",
        PERSONAL_NUMBER to "個人號碼（晶片）", PASSPORT_NUMBER to "護照號碼", PASSPORT_EXPIRY to "護照效期截止日",
        TRAVEL_PERMIT_NUMBER to "台灣居民來往大陸通行證號碼", TRAVEL_PERMIT_EXPIRY to "通行證有效期至",
        RESIDENCE_PERMIT_NUMBER to "台灣居民居住證號碼", RESIDENCE_PERMIT_EXPIRY to "居住證有效期至",
        OTHER_DOCUMENT_NUMBER to "其他旅行證件號碼", OTHER_DOCUMENT_EXPIRY to "其他旅行證件效期截止日",
    ) + MainlandEntryExitRecord.documentKinds.associate { it.claim to it.label }.filterKeys { it != PASSPORT_NUMBER }

    fun labelOf(name: String): String = when (name) {
        VIA_NAME -> "姓名與出生日期"
        VIA_HOLDER -> "持有人確認（出生日期相符）"
        else -> labels[name] ?: TravelDocumentFields.labels[name] ?: name
    }

    /** A name for comparing: letters only, upper case, full-width forms folded. */
    fun nameKey(name: String): String = MyDataText.halfWidth(name).uppercase().filter { it.isLetter() }

    private val taiwanId = Regex("^[A-Z][1289]\\d{8}$")

    /** Upper case letters and digits only, full-width forms folded. */
    fun normalize(number: String): String = MyDataText.halfWidth(number).uppercase().filter { it in 'A'..'Z' || it in '0'..'9' }

    /** A Taiwan national ID or resident certificate number in [raw], or null. */
    fun taiwanIdIn(raw: String?): String? = raw?.let { normalize(it) }?.takeIf { taiwanId.matches(it) }

    /**
     * Whether two normalized numbers name the same document: equal, or a mainland travel permit number of eight
     * digits printed with its two digit issue count appended.
     */
    fun sameNumber(a: String, b: String): Boolean {
        if (a.length < 6 || b.length < 6) return false
        if (a == b) return true
        val (short, long) = if (a.length <= b.length) a to b else b to a
        return short.length == 8 && long.length == 10 && long.all { it.isDigit() } && long.startsWith(short)
    }

    private fun claim(name: String, value: String) = DerivedClaim(name, value, labels[name])

    private fun cjk(s: String) = s.any { it in '\u4e00'..'\u9fff' }

    private fun signature(report: DocumentReport?): Triple<String?, String?, Long?> {
        if (report == null) return Triple(null, null, null)
        return Triple(report.verdict.name, report.signatures.firstNotNullOfOrNull { it.trust?.tier }, report.checkedAt)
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
        val names = (listOf(mrz.primaryIdentifier + mrz.secondaryIdentifier) + claims.filter { it.name == NAME || it.name == FULL_NAME }.map { it.value })
            .map { nameKey(it) }.filter { it.length >= 2 }.toSet()
        val (verdict, tier, at) = signature(report)
        return Source(id, Kind.TRAVEL_DOCUMENT, title, sha256, numbers.filter { it.length >= 6 }.toSet(), birth, claims, verdict, tier, at, names)
    }

    /** The Bonds national ID card made from a MyData national ID PDF, as a source: its signed disclosures. */
    fun fromNationalIdCard(id: String, title: String, sha256: String, card: MoicaSignedCredential, report: DocumentReport?): Source? {
        val values = card.disclosures.mapNotNull { d ->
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
        val (verdict, tier, at) = signature(report)
        val names = setOfNotNull(values["name"]?.let { nameKey(it) }?.takeIf { it.length >= 2 })
        return Source(id, Kind.NATIONAL_ID, title, sha256, setOf(unifiedNo), birth, claims, verdict, tier, at, names)
    }

    /**
     * A document read from its text as a source: a permit association, a mainland China entry and exit record or a
     * Taiwan entry and exit certificate; null for anything else.
     */
    fun fromText(id: String, title: String, sha256: String, text: String, report: DocumentReport?): Source? {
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
            return Source(id, Kind.PERMIT_LINK, title, sha256, p.permits.map { normalize(it.number) }.toSet(), p.birthDate?.toString(), claims, verdict, tier, at)
        }
        MainlandEntryExitRecord.parse(text)?.let { r ->
            val kind = MainlandEntryExitRecord.documentKind(r.documentLabel)
            val claims = buildList {
                r.name?.let { add(claim(NAME, it)) }
                if (kind != null && r.documentNumber != null) add(DerivedClaim(kind.claim, normalize(r.documentNumber), labels[kind.claim] ?: kind.label))
            }
            val numbers = (listOfNotNull(r.documentNumber) + r.movements.mapNotNull { it.documentNumber }).map { normalize(it) }.toSet()
            return Source(id, Kind.MAINLAND_ENTRY_EXIT, title, sha256, numbers, r.birthDate?.toString(), claims, verdict, tier, at)
        }
        EntryExitCertificate.parse(text)?.let { c ->
            val claims = buildList {
                c.name?.let { add(claim(NAME, it)) }
                c.englishName?.let { add(claim(ENGLISH_NAME, it)) }
                taiwanIdIn(c.idNumber)?.let { add(claim(NATIONAL_ID_NUMBER, it)) }
            }
            return Source(id, Kind.TAIWAN_ENTRY_EXIT, title, sha256, setOfNotNull(c.idNumber?.let { normalize(it) }), c.birthDate?.toString(), claims, verdict, tier, at)
        }
        return null
    }

    /**
     * The sources linked to [primary], following numbers from source to source, and for chips and the national ID
     * card the birth date with a name ([confirmed] lists the ids of those the holder confirmed). A source whose birth
     * date differs from the chip's, or that waits for confirmation, is listed but links nothing further.
     */
    fun link(primary: Source, others: List<Source>, confirmed: Set<String> = emptySet()): List<Candidate> {
        val known = primary.numbers.toMutableSet()
        val strong = mutableListOf(primary)
        val linked = LinkedHashMap<String, Candidate>()
        var changed = true
        while (changed) {
            changed = false
            for (s in others) {
                if (s.id == primary.id || linked[s.id]?.status == LinkStatus.LINKED || linked[s.id]?.status == LinkStatus.BIRTH_DATE_DIFFERS) continue
                val hit = s.numbers.firstOrNull { n -> known.any { sameNumber(it, n) } }
                val candidate = if (hit != null) {
                    val differs = primary.birthDate != null && s.birthDate != null && primary.birthDate != s.birthDate
                    val via = s.claims.firstOrNull { it.name.endsWith("Number") && sameNumber(normalize(it.value), hit) }?.name
                        ?: primary.claims.firstOrNull { it.name.endsWith("Number") && sameNumber(normalize(it.value), hit) }?.name
                        ?: TravelDocumentFields.DOCUMENT_NUMBER
                    Candidate(s, if (differs) LinkStatus.BIRTH_DATE_DIFFERS else LinkStatus.LINKED, via)
                } else if (s.strong && s.birthDate != null && s.birthDate == primary.birthDate) {
                    when {
                        strong.any { it.names.intersect(s.names).isNotEmpty() } -> Candidate(s, LinkStatus.LINKED, VIA_NAME)
                        s.id in confirmed -> Candidate(s, LinkStatus.LINKED, VIA_HOLDER)
                        else -> Candidate(s, LinkStatus.NEEDS_CONFIRMATION, null)
                    }
                } else null
                if (candidate == null || linked[s.id] == candidate) continue
                linked[s.id] = candidate
                if (candidate.status == LinkStatus.LINKED) {
                    known += s.numbers
                    if (s.strong) strong += s
                    changed = true
                }
            }
        }
        return linked.values.sortedBy { it.source.kind.ordinal }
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
        val used = chosen.filter { it.usable }.sortedBy { it.source.kind.ordinal }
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
     * The sources of [merged] that supplied one of [names] (the claims the holder kept), as evidence. Numbers are
     * never written here, only the name of the claim that linked each source, since evidence is always visible.
     */
    fun evidence(primary: Source, merged: Merged, names: Set<String>, now: Instant): JsonObject? {
        val bySource = merged.sourceOf.filterKeys { it in names }.entries.groupBy({ it.value.id }, { it.key })
        val sources = merged.sources.filter { it.source.id in bySource }
        if (sources.isEmpty()) return null
        return buildJsonObject {
            put("type", EVIDENCE)
            put("checkedAt", now.toString())
            put("weakestTier", weakestTier(listOf(primary.trustTier) + sources.map { it.source.trustTier }))
            putJsonArray("sources") {
                sources.forEach { c ->
                    val s = c.source
                    add(buildJsonObject {
                        put("kind", s.kind.name)
                        put("sha256", s.sha256.lowercase())
                        s.verdict?.let { put("verdict", it) }
                        s.trustTier?.let { put("trustTier", it) }
                        s.checkedAt?.let { put("checkedAt", Instant.fromEpochSeconds(it).toString()) }
                        c.via?.let { put("linkedBy", it) }
                        putJsonArray("claims") { bySource[s.id].orEmpty().forEach { add(JsonPrimitive(it)) } }
                    })
                }
            }
        }
    }

    private fun verdictText(v: String?) = when (v) {
        "VALID" -> "簽章有效"
        "PARTIAL" -> "簽章部分通過"
        "INVALID" -> "簽章無效"
        "UNSIGNED" -> "文件未簽章"
        else -> "沒有檢查結果"
    }

    /**
     * Verifier side of [evidence]: the wallet's statement about each source whose claims are disclosed (every source
     * for the holder's own view), and the weakest tier, which applies to the whole credential.
     */
    fun verify(e: JsonObject, disclosed: Map<String, JsonElement>, own: Boolean): List<EvidenceResult> {
        val sources = (e["sources"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        val shown = if (own || disclosed.isEmpty()) sources else sources.filter { s -> s.strList("claims").any { it in disclosed } }
        val results = shown.map { s ->
            val kind = runCatching { Kind.valueOf(s.str("kind") ?: "") }.getOrNull()
            val claims = s.strList("claims").filter { own || disclosed.isEmpty() || it in disclosed }.joinToString("、") { labelOf(it) }
            val at = s.str("checkedAt")?.take(10) ?: "未知日期"
            val who = if (own) "產生憑證時（$at）檢查此文件" else "出示者的錢包於 $at 檢查此文件"
            val detail = who + "：" + verdictText(s.str("verdict")) + (s.str("trustTier")?.let { "，簽署者信任等級 $it" } ?: "") +
                "；提供：" + claims + (s.str("linkedBy")?.let { "；以「${labelOf(it)}」與證件關聯" } ?: "") +
                if (own) "" else "。這是出示者錢包的聲明，查驗方沒有原檔無法重新檢查。"
            EvidenceResult(EVIDENCE, "彙整來源：" + (kind?.label ?: "其他文件"), Check.NOT_CHECKED, detail)
        }
        val hidden = sources.size - shown.size
        val summary = EvidenceResult(
            EVIDENCE, "彙整身分憑證", Check.NOT_CHECKED,
            "欄位來自 ${sources.size} 份文件，整份憑證的可信度以最弱的來源為準：" + when (val w = e.str("weakestTier")) {
                null, "none" -> "至少一份來源沒有受信任的簽章"
                else -> w
            } + if (hidden > 0) "；另有 $hidden 份來源的欄位這次沒有出示" else "",
        )
        return listOf(summary) + results
    }
}
