package diw.wallet.core.document.derived

import diw.wallet.core.profile.bonds.HolderHint
import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.mrtd.Lds
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdCrypto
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
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * The identity bundle credential: a credential of its own (not a document-derived credential) that gathers what
 * several of the holder's sources say about them, on the model of the Bonds national ID card (docs/design/zkpassport.md
 * 5.4 item 7). A source is any of three kinds ([Origin]): a credential the wallet holds, a signed file (a travel
 * document chip of any state, a national ID card signed with the citizen certificate, a document with a signature) or
 * an unsigned file whose text gives a name, a birth date and document numbers. As with the Bonds national ID card,
 * the base is the holder's personal information ([person]: name, birth date, ID numbers), not a document; the sources
 * link to it by number, followed through every source. Sources whose content is signed as a whole (chips,
 * the national ID card, signed documents and credentials whose issuer chains to a trusted anchor) also link by the same
 * birth date and name; with the same birth date but names that cannot be compared (simplified and traditional
 * characters, two romanisations) the holder must confirm. A source whose birth date differs from the base's is never
 * merged. The personal information only says who the holder is: every claim comes from a source. Trusted sources are recommended and their values come first. Every claim keeps the source it came from and is
 * labelled with that source's trust tier ([FieldTrust]); the evidence lists the fields with their sources' tiers and the
 * sources (and those a link goes through) with what the wallet found about each, and the whole credential is only as
 * strong as its weakest source.
 *
 * Names and places of birth are kept in every script the sources write them in ([NAME_NATIVE], [NAME_LATIN],
 * [PLACE_OF_BIRTH_NATIVE], [PLACE_OF_BIRTH_LATIN]): a document in the holder's own script and a chip in Latin letters
 * do not contradict each other, so neither is dropped. Each of these claims is a JSON array of every distinct value,
 * the most trusted source's first, so a holder with several names in one script, or documents in more than two
 * languages, keeps them all; a holder whose names are written in Latin letters only has no native claim.
 *
 * Document and identity numbers ([NUMBERS]) are kept the same way, one claim per kind of document so that a verifier
 * asking for a passport is not given every other number: each is a JSON array of objects with the number, the issuing
 * country (ISO 3166-1 alpha-2) where known, the name of the number or document, a scheme where the wallet knows which
 * national number it is, and the expiry where the document has one. [NATIONAL_ID_NUMBER] is any state's national
 * identity number (Taiwan, the mainland, a chip's personal number, an EU PID's personal administrative number), not
 * only Taiwan's. Numbers whose collection the issuing state's law limits to statutory procedures (Japan's My Number,
 * Korea's resident registration number, Japan's health insurance and pension numbers) only link sources
 * ([LINK_ONLY_NUMBER]) and never enter the credential. Social insurance and health insurance numbers
 * ([SOCIAL_INSURANCE_NUMBER]) and expired documents are left out of a new bundle until the holder ticks them ([optIn],
 * [pick]).
 */
object IdentityBundle {
    /** Its own credential, every claim taken from a source and labelled with that source's trust. */
    const val VCT = "urn:diw-wallet:vct:identity-bundle:2"

    /** The first version, whose name and place of birth were single values ([NAME], [FULL_NAME], [PLACE_OF_BIRTH]). */
    const val VCT_V1 = "urn:diw-wallet:vct:identity-bundle:1"
    const val EVIDENCE = "IdentityBundleSources"

    /** Whether [vct] is an identity bundle. */
    fun isBundle(vct: String?): Boolean = vct == VCT || vct == VCT_V1

    /** Every name in a script other than Latin letters (Han characters, kana, Hangul, Cyrillic, Arabic and so on). */
    const val NAME_NATIVE = "nameNative"

    /** Every name in Latin letters (a machine readable zone, a romanised name, a name in a Latin-script language). */
    const val NAME_LATIN = "nameLatin"
    const val PLACE_OF_BIRTH_NATIVE = "placeOfBirthNative"
    const val PLACE_OF_BIRTH_LATIN = "placeOfBirthLatin"

    /** Claims of the first version ([VCT_V1]), read only to show its credentials. */
    const val NAME = "name"
    const val FULL_NAME = "fullName"
    const val ENGLISH_NAME = "englishName"

    /** Every national identity number of any state, as an array of objects (number, country, name, scheme). */
    const val NATIONAL_ID_NUMBER = "nationalIdNumber"
    const val HOUSEHOLD_ADDRESS = "householdAddress"
    const val PLACE_OF_BIRTH = "placeOfBirth"
    const val NATIONALITY = "nationality"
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

    /** Every driving licence, each with its issuing country and, where a state or province issues it, its jurisdiction. */
    const val DRIVING_LICENCE_NUMBER = "drivingLicenceNumber"

    /** Every visa, its country the state that issued the visa. */
    const val VISA_NUMBER = "visaNumber"

    /**
     * Every residence permit a state issues to foreign nationals (an EU residence permit, a Taiwan resident
     * certificate, a Japanese residence card). The mainland's residence permit for Hong Kong, Macao and Taiwan
     * residents is no permission to stay but a card of residence, so it stays [RESIDENCE_PERMIT_NUMBER].
     */
    const val FOREIGN_RESIDENCE_PERMIT_NUMBER = "foreignResidencePermitNumber"

    /**
     * Every social insurance, social security or health insurance number (a US Social Security number, a Taiwan
     * National Health Insurance card, a mainland social security number, a UK National Insurance number). The holder
     * ticks each before it enters a bundle ([optIn]); Japan's health insurance and pension numbers only link sources.
     */
    const val SOCIAL_INSURANCE_NUMBER = "socialInsuranceNumber"

    /**
     * A number that links sources but never enters a credential: one whose collection the issuing state's law limits
     * to statutory procedures ([linkOnlyCountries]: Japan's My Number, Korea's resident registration number).
     */
    const val LINK_ONLY_NUMBER = "linkOnlyNumber"

    /** The [scheme][numberClaim] values the wallet writes for the national numbers it knows. */
    const val SCHEME_TW_ID = "TW_NATIONAL_ID"
    const val SCHEME_TW_RESIDENT = "TW_RESIDENT_ID"
    const val SCHEME_CN_ID = "CN_RESIDENT_ID"
    const val SCHEME_US_SSN = "US_SSN"
    const val SCHEME_TW_NHI = "TW_NHI"
    const val SCHEME_CN_SOCIAL = "CN_SOCIAL_SECURITY"
    const val SCHEME_CN_SOCIAL_CARD = "CN_SOCIAL_SECURITY_CARD"
    const val SCHEME_GB_NINO = "GB_NINO"
    const val SCHEME_CA_SIN = "CA_SIN"
    const val SCHEME_PID_PAN = "PID_PERSONAL_ADMINISTRATIVE_NUMBER"
    const val SCHEME_ICAO_PERSONAL = "ICAO_PERSONAL_NUMBER"

    /** National numbers whose collection the issuing state's law limits to statutory procedures. */
    private val linkOnlyCountries = setOf("JP", "KR")

    /**
     * What a number identifies ([numberClaim]'s "identifies"): the person, for life (a national number, a Social
     * Security number, a mainland travel permit's eight digit number, kept through every renewal), or one document,
     * changed when it is issued again (a passport, a driving licence, a Taiwan health insurance card).
     */
    const val IDENTIFIES_PERSON = "person"
    const val IDENTIFIES_DOCUMENT = "document"
    private val personClaims = setOf(NATIONAL_ID_NUMBER, TRAVEL_PERMIT_NUMBER, RESIDENCE_PERMIT_NUMBER, "hkMacaoTravelPermitNumber", "hkMacaoResidencePermitNumber",
        "residentIdNumber", "permanentResidenceIdNumber")
    private val documentClaims = setOf(PASSPORT_NUMBER, DRIVING_LICENCE_NUMBER, VISA_NUMBER, FOREIGN_RESIDENCE_PERMIT_NUMBER, OTHER_DOCUMENT_NUMBER)
    private val personSchemes = setOf(SCHEME_TW_ID, SCHEME_TW_RESIDENT, SCHEME_CN_ID, SCHEME_US_SSN, SCHEME_GB_NINO, SCHEME_CA_SIN, SCHEME_CN_SOCIAL, SCHEME_PID_PAN, SCHEME_ICAO_PERSONAL)
    private val documentSchemes = setOf(SCHEME_TW_NHI, SCHEME_CN_SOCIAL_CARD)

    /** Claims whose every value the holder ticks before it enters a new bundle. */
    private val optInClaims = setOf(SOCIAL_INSURANCE_NUMBER)
    const val FORMER_NAME = DocumentFields.FORMER_NAME
    const val BIRTH_DATE = TravelDocumentFields.BIRTH_DATE

    /** Names and places, told apart by the script they are written in. */
    val SCRIPTED: Set<String> = setOf(NAME_NATIVE, NAME_LATIN, PLACE_OF_BIRTH_NATIVE, PLACE_OF_BIRTH_LATIN)

    /** Document and identity numbers, each value an object with the number, its country, its name and its expiry. */
    val NUMBERS: Set<String> = setOf(
        NATIONAL_ID_NUMBER, PASSPORT_NUMBER, DRIVING_LICENCE_NUMBER, VISA_NUMBER, FOREIGN_RESIDENCE_PERMIT_NUMBER, SOCIAL_INSURANCE_NUMBER, TRAVEL_PERMIT_NUMBER, RESIDENCE_PERMIT_NUMBER, OTHER_DOCUMENT_NUMBER, OTHER_ID_NUMBER,
        PERSONAL_NUMBER, "hkMacaoTravelPermitNumber", "hkMacaoResidencePermitNumber", "permanentResidenceIdNumber", "residentIdNumber",
    )

    /** Claims holding every distinct value their sources give, as a JSON array, the most trusted source's first. */
    val MULTI: Set<String> = SCRIPTED + NUMBERS

    /** Claims earlier bundles wrote and new ones do not: read only to show those credentials. */
    val LEGACY: Set<String> = setOf(NAME, FULL_NAME, ENGLISH_NAME, PLACE_OF_BIRTH, PERSONAL_NUMBER, PASSPORT_EXPIRY, TRAVEL_PERMIT_EXPIRY, RESIDENCE_PERMIT_EXPIRY, OTHER_DOCUMENT_EXPIRY)

    /** Documents issued by the mainland authorities, whose numbers are given the country CN. */
    private val mainlandIssued = setOf(TRAVEL_PERMIT_NUMBER, RESIDENCE_PERMIT_NUMBER, "hkMacaoTravelPermitNumber", "hkMacaoResidencePermitNumber", "permanentResidenceIdNumber", "residentIdNumber")

    /** The claims a source names the holder by. */
    private val nameClaimNames = setOf(NAME_NATIVE, NAME_LATIN, NAME, FULL_NAME, ENGLISH_NAME)

    /** The tier of a verified national ID card: its citizen certificate chains to the built-in GPKI anchors. */
    const val NATIONAL_ID_TIER = "T2"

    /** [Candidate.via] of a source linked by birth date and name, or by the holder's confirmation. */
    const val VIA_NAME = "nameAndBirthDate"
    const val VIA_HOLDER = "holderConfirmed"

    /** What a source is, in the order a value is taken when two sources of the same trust give one. */
    enum class Kind(private val key: String) {
        /** The holder's personal information, the base every source links to; it gives no claim of its own. */
        PERSON("core_bundle_kind_person"),
        NATIONAL_ID("core_bundle_kind_national_id"),
        CREDENTIAL("core_bundle_kind_credential"),
        TRAVEL_DOCUMENT("core_bundle_kind_travel_document"),
        TAIWAN_ENTRY_EXIT("core_bundle_kind_taiwan_entry_exit"),
        PERMIT_LINK("core_bundle_kind_permit_link"),
        MAINLAND_ENTRY_EXIT("core_bundle_kind_mainland_entry_exit"),
        OTHER_DOCUMENT("core_bundle_kind_other");

        /** The kind in the app's language. */
        val label: String get() = ct(key)
    }

    /** The three kinds of source a bundle takes. */
    enum class Origin(private val key: String) {
        /** A credential the wallet holds, trusted as its issuer is. */
        CREDENTIAL("core_bundle_origin_credential"),

        /** A file with a signature (a chip, a signed document, the national ID card signed by its card). */
        SIGNED_FILE("core_bundle_origin_signed"),

        /** A file without a signature: only the holder's word. */
        UNSIGNED_FILE("core_bundle_origin_unsigned");

        val label: String get() = ct(key)

        companion object {
            fun of(name: String?): Origin? = entries.firstOrNull { it.name == name }
        }
    }

    /**
     * One source: its [numbers] (normalized) link it to others, [birthDate] (YYYY-MM-DD) is compared with the base's,
     * [claims] are what it gives. [names] (normalized, see [nameKey]) link the trusted sources by name. [verdict] and
     * [trustTier] are what the wallet found about it ([trustTier] already lowered by a failed check, see
     * [effectiveTier]). [permits] are the numbers among [numbers] that are mainland travel permit numbers, the only
     * ones that match with the issue count appended.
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
        /** A valid signature (or credential) that chains to a trusted anchor (T1 or T2): the sources the wallet recommends. */
        val endorsed: Boolean get() = verdict == "VALID" && (trustTier == "T1" || trustTier == "T2")

        /** A chip, or content whose signature the wallet trusts, so a birth date and name can link it. */
        val strong: Boolean get() = kind == Kind.TRAVEL_DOCUMENT || kind == Kind.PERSON || endorsed

        /** Which of the three kinds of source this is. */
        val origin: Origin get() = when {
            kind == Kind.CREDENTIAL -> Origin.CREDENTIAL
            verdict == null || verdict == "UNSIGNED" -> Origin.UNSIGNED_FILE
            else -> Origin.SIGNED_FILE
        }

        /** Endorsed sources first, then by trust tier, then by kind. */
        internal val rank: Int get() = (if (endorsed) 0 else 10) + when (trustTier) { "T1" -> 1; "T2" -> 2; "T3" -> 3; "T4" -> 4; else -> 5 }
    }

    /**
     * [NEEDS_CONFIRMATION]: a trusted source with the base's birth date whose name cannot be compared; the holder
     * confirms it is theirs before it is merged or links anything further.
     */
    enum class LinkStatus { LINKED, BIRTH_DATE_DIFFERS, NEEDS_CONFIRMATION }

    /**
     * A source linked to the base: [via] is the claim name of the number that linked it, null for the base itself.
     * [path] lists the sources the link goes through (the base left out): the credential depends on them too, so they
     * count in its trust even when none of their claims is kept.
     */
    data class Candidate(val source: Source, val status: LinkStatus, val via: String?, val path: List<Source> = emptyList()) {
        val usable: Boolean get() = status == LinkStatus.LINKED && source.claims.isNotEmpty()
    }

    /** Two sources that give different values for the same claim; [kept] is the one the credential carries. */
    data class Conflict(val name: String, val kept: String, val other: String, val otherSource: Source)

    /**
     * The claims of a bundle in the order given, with the source of each, the conflicts and the sources used.
     * [alsoFrom] lists, for each claim, the other sources that give the same value (the claim's value and trust still
     * come from [sourceOf]); [confirming] are the sources that only give such values.
     */
    data class Merged(
        val claims: List<DerivedClaim>,
        val sourceOf: Map<String, Source>,
        val conflicts: List<Conflict>,
        val sources: List<Candidate>,
        val alsoFrom: Map<String, List<Source>> = emptyMap(),
        val confirming: List<Candidate> = emptyList(),
        val valueSources: Map<String, List<Source>> = emptyMap(),
    ) {
        /** The sources a claim's values came from: one per value of a [MULTI] claim, else the one source. */
        fun giversOf(name: String): List<Source> = valueSources[name] ?: listOfNotNull(sourceOf[name])
    }

    /**
     * The source a claim of the bundle came from, and the trust the claim is labelled with; [alsoFrom] are the other
     * sources that give the same value.
     */
    data class FieldTrust(val name: String, val source: Source, val alsoFrom: List<Source> = emptyList(), val values: List<Source> = emptyList()) {
        val trustTier: String? get() = source.trustTier
        val origin: Origin get() = source.origin
    }

    private val labelKeys: Map<String, String> = mapOf(
        NAME_NATIVE to "core_bundle_name_native", NAME_LATIN to "core_bundle_name_latin",
        PLACE_OF_BIRTH_NATIVE to "core_bundle_place_of_birth_native", PLACE_OF_BIRTH_LATIN to "core_bundle_place_of_birth_latin",
        NAME to "core_bundle_name", FULL_NAME to "core_bundle_full_name", ENGLISH_NAME to "core_bundle_english_name",
        NATIONAL_ID_NUMBER to "core_bundle_national_id_number", HOUSEHOLD_ADDRESS to "core_bundle_household_address",
        PLACE_OF_BIRTH to "core_bundle_place_of_birth", NATIONALITY to "core_bundle_nationality", PERSONAL_NUMBER to "core_bundle_personal_number",
        PASSPORT_NUMBER to "core_bundle_passport_number", PASSPORT_EXPIRY to "core_bundle_passport_expiry",
        TRAVEL_PERMIT_NUMBER to "core_bundle_travel_permit_number", TRAVEL_PERMIT_EXPIRY to "core_bundle_travel_permit_expiry",
        RESIDENCE_PERMIT_NUMBER to "core_bundle_residence_permit_number", RESIDENCE_PERMIT_EXPIRY to "core_bundle_residence_permit_expiry",
        OTHER_DOCUMENT_NUMBER to "core_bundle_other_document_number", OTHER_DOCUMENT_EXPIRY to "core_bundle_other_document_expiry",
        "hkMacaoTravelPermitNumber" to "core_bundle_hk_macao_travel_permit_number",
        "hkMacaoResidencePermitNumber" to "core_bundle_hk_macao_residence_permit_number",
        "permanentResidenceIdNumber" to "core_bundle_permanent_residence_id_number",
        "residentIdNumber" to "core_bundle_resident_id_number",
        OTHER_ID_NUMBER to "core_bundle_other_id_number", DRIVING_LICENCE_NUMBER to "core_bundle_driving_licence_number", VISA_NUMBER to "core_bundle_visa_number", FOREIGN_RESIDENCE_PERMIT_NUMBER to "core_bundle_foreign_residence_permit_number", SOCIAL_INSURANCE_NUMBER to "core_bundle_social_insurance_number", LINK_ONLY_NUMBER to "core_bundle_link_only_number", FORMER_NAME to "core_bundle_former_name", BIRTH_DATE to "core_bundle_birth_date",
        VIA_NAME to "core_bundle_via_name", VIA_HOLDER to "core_bundle_via_holder",
    )

    /** Readable names of the claims sources give, in the app's language. */
    val labels: Map<String, String> get() = labelKeys.filterKeys { it != VIA_NAME && it != VIA_HOLDER && it != LINK_ONLY_NUMBER }.mapValues { ct(it.value) }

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

    /**
     * A number claim of a source: its value is the normalized number (sources link by it), and what the credential
     * carries is an object with the number, the issuing [country] (ISO 3166-1 alpha-2), the [scheme] of a national
     * number the wallet knows, the number's or document's readable [title], the document's expiry and, for a document a
     * state or province issues (a US state's driving licence or ID card), its [jurisdiction] (ISO 3166-2, US-CA).
     */
    private fun numberClaim(
        name: String, number: String, country: String? = null, scheme: String? = null, title: String? = null, validUntil: String? = null,
        jurisdiction: String? = null,
    ): DerivedClaim {
        val n = normalize(number)
        val region = jurisdiction?.trim()?.uppercase()?.takeIf { Regex("^[A-Z]{2}-[A-Z0-9]{1,3}$").matches(it) }
        val o = buildJsonObject {
            put("number", n)
            (country ?: region?.take(2))?.takeIf { it.length == 2 }?.let { put("country", it.uppercase()) }
            region?.let { put("jurisdiction", it) }
            when {
                scheme in personSchemes || name in personClaims -> put("identifies", IDENTIFIES_PERSON)
                scheme in documentSchemes || name in documentClaims -> put("identifies", IDENTIFIES_DOCUMENT)
            }
            scheme?.let { put("scheme", it) }
            title?.trim()?.takeIf { it.isNotEmpty() }?.let { put("name", it) }
            validUntil?.takeIf { it.length == 10 && '?' !in it }?.let { put("validUntil", it) }
        }
        return DerivedClaim(name, n, labelKeys[name]?.let { ct(it) }, o)
    }

    private fun schemeName(scheme: String?): String? = when (scheme) {
        SCHEME_TW_ID -> ct("core_bundle_scheme_tw_id")
        SCHEME_TW_RESIDENT -> ct("core_bundle_scheme_tw_resident")
        SCHEME_CN_ID -> ct("core_bundle_scheme_cn_id")
        SCHEME_US_SSN -> ct("core_bundle_scheme_ssn")
        SCHEME_TW_NHI -> ct("core_bundle_scheme_tw_nhi")
        SCHEME_CN_SOCIAL -> ct("core_bundle_scheme_cn_social")
        SCHEME_CN_SOCIAL_CARD -> ct("core_bundle_scheme_cn_social_card")
        SCHEME_GB_NINO -> ct("core_bundle_scheme_gb_nino")
        SCHEME_CA_SIN -> ct("core_bundle_scheme_ca_sin")
        SCHEME_PID_PAN -> ct("core_bundle_scheme_pan")
        SCHEME_ICAO_PERSONAL -> ct("core_bundle_personal_number")
        else -> null
    }

    /** A national identity number of [country]; one the state's law keeps out of credentials only links sources. */
    private fun nationalClaim(number: String, country: String?, scheme: String? = null, title: String? = null): DerivedClaim =
        if (country?.uppercase() in linkOnlyCountries) DerivedClaim(LINK_ONLY_NUMBER, normalize(number), ct("core_bundle_link_only_number"))
        else numberClaim(NATIONAL_ID_NUMBER, number, country, scheme, title ?: schemeName(scheme))

    private fun taiwanClaim(n: String): DerivedClaim = nationalClaim(n, "TW", if (n.getOrNull(1) in setOf('8', '9')) SCHEME_TW_RESIDENT else SCHEME_TW_ID)

    private val cnId = Regex("^\\d{17}[\\dX]$")

    /** A mainland resident identity card number with a valid check character (GB 11643). */
    fun mainlandIdValid(n: String): Boolean {
        if (!cnId.matches(n)) return false
        val w = intArrayOf(7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
        return "10X98765432"[(0 until 17).sumOf { (n[it] - '0') * w[it] } % 11] == n[17]
    }

    private val myNumberLabels = listOf("マイナンバー", "個人番号", "MY NUMBER", "MYNUMBER", "INDIVIDUAL NUMBER")
    private val rrnLabels = listOf("주민등록번호", "住民登録番号", "RESIDENT REGISTRATION")
    private val ssnLabel = Regex("SOCIAL SECURITY|\\bSSN\\b")
    private val nhiLabel = Regex("健保|健康保險|全民健康|\\bNHI\\b")
    private val cnSocialLabels = listOf("社会保障", "社會保障", "社保")
    private val jpInsuranceLabels = listOf("被保険者", "保険者番号", "保険証", "基礎年金", "年金番号")
    private val healthLabels = listOf("HEALTH INSURANCE", "MEDICARE", "EHIC", "醫療保險", "医疗保险", "醫療保障", "医疗保障", "건강보험", "SOCIAL INSURANCE")

    private fun social(n: String, country: String?, scheme: String?, title: String? = null) =
        numberClaim(SOCIAL_INSURANCE_NUMBER, n, country, scheme, title ?: schemeName(scheme))
    private val mainlandIdLabels = listOf("公民身份", "居民身份", "身份证号", "身份證號", "身分證號")

    /**
     * The claim of a national or otherwise known number [n] whose label (with its claim name, upper case) is [key]:
     * a Taiwan national ID or resident certificate number by its form, a My Number or Korean resident registration
     * number (link only), a US Social Security number, a mainland resident ID number by its label and check character,
     * else null.
     */
    private fun knownIdClaim(key: String, n: String, label: String? = null): DerivedClaim? = when {
        taiwanId.matches(n) -> taiwanClaim(n)
        myNumberLabels.any { it in key } -> nationalClaim(n, "JP")
        rrnLabels.any { it in key } -> nationalClaim(n, "KR")
        // Japan's health insurance and pension numbers may not be asked for outside statutory purposes either.
        jpInsuranceLabels.any { it in key } -> nationalClaim(n, "JP")
        "NATIONAL INSURANCE" in key -> social(n, "GB", SCHEME_GB_NINO)
        "SOCIAL INSURANCE NUMBER" in key -> social(n, "CA", SCHEME_CA_SIN)
        ssnLabel.containsMatchIn(key) -> social(n, "US", SCHEME_US_SSN)
        nhiLabel.containsMatchIn(key) -> social(n, "TW", SCHEME_TW_NHI)
        // A mainland social security card carries its card number and the social security number, which is the person's.
        cnSocialLabels.any { it in key } -> social(n, "CN", if ("卡号" in key || "卡號" in key) SCHEME_CN_SOCIAL_CARD else SCHEME_CN_SOCIAL)
        healthLabels.any { it in key } -> social(n, null, null, label)
        mainlandIdLabels.any { it in key } && mainlandIdValid(n) -> nationalClaim(n, "CN", SCHEME_CN_ID)
        else -> null
    }

    /** One value of a claim as text: a name or place, or a number with its country, name and expiry. */
    fun elementText(e: JsonElement): String = when (e) {
        is JsonObject -> {
            val number = e.str("number").orEmpty()
            val details = listOfNotNull(e.str("jurisdiction") ?: e.str("country"), e.str("name") ?: schemeName(e.str("scheme")), e.str("validUntil")?.let { ct("core_name_valid_until", it) })
            if (details.isEmpty()) number else ct("core_bundle_number_value", number, details.joinToString(ct("core_name_sep")))
        }
        is JsonPrimitive -> e.content
        else -> e.toString()
    }

    /**
     * Whether two values of the claim [name] are the same: names and places by [valueKey]; numbers by their digits and
     * letters (a travel permit also with its issue count appended), and only when their issuing country and jurisdiction
     * do not differ, since a number is not unique across states (two states' licences may both be D1234567). The scheme
     * is not compared: the same person number reaches the bundle as a chip personal number and as a PID field.
     */
    private fun sameElement(name: String, a: JsonElement, b: JsonElement): Boolean {
        if (name !in NUMBERS) return elementKey(a) == elementKey(b)
        val oa = a as? JsonObject
        val ob = b as? JsonObject
        for (k in listOf("country", "jurisdiction")) {
            val x = oa?.str(k)
            val y = ob?.str(k)
            if (x != null && y != null && x != y) return false
        }
        val na = normalize(oa?.str("number") ?: elementText(a))
        val nb = normalize(ob?.str("number") ?: elementText(b))
        return na == nb || sameNumber(na, nb, permits = name == TRAVEL_PERMIT_NUMBER)
    }

    /** What one value of a claim is compared by: a number's own digits and letters, else [valueKey]. */
    private fun elementKey(e: JsonElement): String {
        val o = e as? JsonObject
        val n = o?.str("number") ?: return valueKey(elementText(e))
        // Two states may issue the same number, so a number's key carries its issuing country and jurisdiction.
        return listOf(normalize(n), o.str("country").orEmpty(), o.str("jurisdiction").orEmpty()).joinToString("\u0000")
    }

    /** The elements of a claim: each of a [MULTI] claim's array, else its one value. */
    private fun elementsOf(claim: DerivedClaim): List<JsonElement> = (claim.json as? JsonArray)?.toList() ?: listOf(claim.element)

    /** Keys of the values of [claim], in the order of [valuesOf], for the holder to leave a value out ([pick]). */
    fun valueKeys(claim: DerivedClaim): List<String> = elementsOf(claim).map { claim.name + "\u0000" + elementKey(it) }

    /**
     * Whether each value of [claim] is one the holder must tick to include: a number not to be shown unless wanted (a
     * US Social Security number) or a document expired before [today] (YYYY-MM-DD), such as an old passport.
     */
    fun optIn(claim: DerivedClaim, today: String = Clock.System.now().toString().take(10)): List<Boolean> = elementsOf(claim).map { e ->
        val o = e as? JsonObject
        claim.name in optInClaims || o?.str("validUntil")?.let { it < today } == true
    }

    /** The keys ([valueKeys]) of the values of [merged] left out until the holder ticks them. */
    fun optInKeys(merged: Merged, today: String = Clock.System.now().toString().take(10)): Set<String> =
        merged.claims.flatMap { c -> valueKeys(c).zip(optIn(c, today)).filter { it.second }.map { it.first } }.toSet()

    /**
     * [merged] without the values whose keys ([valueKeys]) are [dropped]: a claim left with no value goes, and a claim
     * whose first value went takes the source of its new first value.
     */
    fun pick(merged: Merged, dropped: Set<String>): Merged {
        if (dropped.isEmpty()) return merged
        val valueSources = merged.valueSources.toMutableMap()
        val sourceOf = merged.sourceOf.toMutableMap()
        val claims = merged.claims.mapNotNull { c ->
            val arr = c.json as? JsonArray
            if (c.name !in MULTI || arr == null) return@mapNotNull c
            val keys = valueKeys(c)
            val keep = arr.indices.filter { keys[it] !in dropped }
            if (keep.size == arr.size) return@mapNotNull c
            val sources = merged.valueSources[c.name].orEmpty()
            if (keep.isEmpty()) {
                valueSources.remove(c.name)
                sourceOf.remove(c.name)
                return@mapNotNull null
            }
            if (sources.size == arr.size) {
                valueSources[c.name] = keep.map { sources[it] }
                sourceOf[c.name] = sources[keep.first()]
            }
            val els = keep.map { arr[it] }
            DerivedClaim(c.name, els.joinToString(ct("core_sep_list")) { elementText(it) }, c.label, JsonArray(els))
        }
        val names = claims.map { it.name }.toSet()
        // A source that confirmed only values now left out confirms nothing in the claim any more.
        val alsoFrom = merged.alsoFrom.filterKeys { it in names }.mapValues { (n, list) ->
            val kept = claims.first { it.name == n }
            val els = (kept.json as? JsonArray)?.toList()
            if (n !in MULTI || els == null) list
            else list.filter { s -> s.claims.any { c -> c.name == n && els.any { sameElement(n, it, c.element) } } }
        }.filterValues { it.isNotEmpty() }
        val confirming = merged.confirming.filter { c -> alsoFrom.values.any { l -> l.any { it.id == c.source.id } } }
        return merged.copy(claims = claims, sourceOf = sourceOf.filterKeys { it in names }, valueSources = valueSources.filterKeys { it in names }, alsoFrom = alsoFrom, confirming = confirming)
    }

    private fun cjk(s: String) = s.any { it in '\u4e00'..'\u9fff' }

    /** The writing systems names and places are told apart by, for showing a value; [LATIN] is never native. */
    enum class Script(private val key: String) {
        LATIN("core_script_latin"), HAN("core_script_han"), KANA("core_script_kana"), HANGUL("core_script_hangul"),
        CYRILLIC("core_script_cyrillic"), GREEK("core_script_greek"), ARABIC("core_script_arabic"), HEBREW("core_script_hebrew"),
        THAI("core_script_thai"), DEVANAGARI("core_script_devanagari"), OTHER("core_script_other");

        val label: String get() = ct(key)
    }

    private fun latinLetter(c: Char): Boolean = c in 'A'..'Z' || c in 'a'..'z' ||
        c.code in 0xC0..0x24F && c.code != 0xD7 && c.code != 0xF7 || c.code in 0x1E00..0x1EFF || c.code in 0x2C60..0x2C7F || c.code in 0xA720..0xA7FF

    /** The script of [value]: kana or Hangul when it has any (a Japanese or Korean name may mix in Han characters), else its letters' own. */
    fun scriptOf(value: String): Script {
        val letters = MyDataText.halfWidth(value).filter { it.isLetter() }
        fun any(range: IntRange) = letters.any { it.code in range }
        return when {
            letters.isEmpty() -> Script.OTHER
            letters.all { latinLetter(it) } -> Script.LATIN
            any(0x3040..0x30FF) || any(0x31F0..0x31FF) || any(0xFF66..0xFF9F) -> Script.KANA
            any(0xAC00..0xD7AF) || any(0x1100..0x11FF) || any(0x3130..0x318F) -> Script.HANGUL
            any(0x4E00..0x9FFF) || any(0x3400..0x4DBF) || any(0xF900..0xFAFF) || any(0x20000..0x3FFFF) -> Script.HAN
            any(0x0400..0x052F) -> Script.CYRILLIC
            any(0x0370..0x03FF) -> Script.GREEK
            any(0x0600..0x06FF) || any(0x0750..0x077F) -> Script.ARABIC
            any(0x0590..0x05FF) -> Script.HEBREW
            any(0x0E00..0x0E7F) -> Script.THAI
            any(0x0900..0x097F) -> Script.DEVANAGARI
            else -> Script.OTHER
        }
    }

    /** Whether [value] is written in Latin letters only (accented letters included); a value with no letters is not. */
    fun isLatin(value: String): Boolean = scriptOf(value) == Script.LATIN

    /** A name as a source gives it: a Han name loses the spaces some documents put between characters. */
    private fun nameClaim(raw: String): DerivedClaim? {
        val v = raw.replace('<', ' ').trim().replace(Regex("\\s+"), " ").let { if (cjk(it) && !isLatin(it)) it.replace(" ", "") else it }
        if (v.none { it.isLetter() }) return null
        return claim(if (isLatin(v)) NAME_LATIN else NAME_NATIVE, v)
    }

    private fun birthPlaceClaim(raw: String): DerivedClaim? {
        val v = raw.replace('<', ' ').trim().replace(Regex("\\s+"), " ")
        if (v.none { it.isLetter() }) return null
        return claim(if (isLatin(v)) PLACE_OF_BIRTH_LATIN else PLACE_OF_BIRTH_NATIVE, v)
    }

    /**
     * What two values of a [MULTI] claim are compared by: letters and digits in upper case, words in sorted order
     * (WANG HSIAO MING, HSIAO MING WANG and WANG, HSIAO-MING are one name) and the variant 臺 written as 台.
     */
    fun valueKey(value: String): String =
        MyDataText.halfWidth(value).uppercase().replace('臺', '台').map { if (it.isLetterOrDigit()) it else ' ' }.joinToString("")
            .split(' ').filter { it.isNotEmpty() }.sorted().joinToString(" ")

    /** [claims] without repeats: one claim per name, except [MULTI] claims, kept once per value. */
    private fun distinctClaims(claims: List<DerivedClaim>): List<DerivedClaim> =
        claims.distinctBy { if (it.name in MULTI || it.name == LINK_ONLY_NUMBER) it.name + "\u0000" + elementKey(it.element) else it.name }

    private fun signature(report: DocumentReport?): Triple<String?, String?, Long?> {
        if (report == null) return Triple(null, null, null)
        return Triple(report.verdict.name, effectiveTier(report.verdict.name, report.signatures.firstNotNullOfOrNull { it.trust?.tier }), report.checkedAt)
    }

    /**
     * The tier a source counts at: the chain's [tier] only when the check passed ([verdict] VALID). A failed check
     * (content changed, certificate revoked, chip data groups not matching, a revoked or expired credential) is T4
     * whatever the chain; a partly valid file counts at T3 at best; an unsigned file has none.
     */
    fun effectiveTier(verdict: String?, tier: String?): String? = when (verdict) {
        "VALID" -> tier
        "INVALID" -> "T4"
        "PARTIAL" -> listOfNotNull(tier, "T3").max()
        else -> null
    }

    /**
     * The base of a bundle: the holder's personal information, as the holder states it (prefilled from the national ID
     * card and the ID number saved in the settings). It only links sources: it gives no claim, is not listed as a source
     * in the evidence and has no trust of its own. [names] link trusted sources with [birthDate]; [numbers] link any.
     */
    fun person(names: List<String>, birthDate: String?, numbers: List<String>): Source {
        val normalized = numbers.map { normalize(it) }.filter { it.length >= 6 }.toSet()
        return Source(
            PERSON_ID, Kind.PERSON, ct("core_bundle_kind_person"), "", normalized, birthDate?.let { birthDateOf(it) ?: it },
            emptyList(), null, null, null, names.filter { it.isNotBlank() }.flatMap { nameKeys(it) }.toSet(),
        )
    }

    /** [Source.id] of the holder's personal information. */
    const val PERSON_ID = "person"

    /**
     * A travel document chip as a source: its number and expiry under the claim of its kind, the name (DG11, else
     * the zone), the birth date, the nationality, and the DG11 place of birth and personal number (a Taiwan national
     * ID number some passports keep in the optional data or DG11 is given as such).
     */
    fun fromChip(id: String, title: String, sha256: String, dump: MrtdDump, report: DocumentReport?, currentYear: Int): Source? {
        val mrz = dump.file(LdsFile.DG1)?.let { runCatching { Lds.dg1(it) }.getOrNull() } ?: return null
        val dg11 = dump.file(LdsFile.DG11)?.let { runCatching { Lds.dg11(it) }.getOrNull() }
        val number = normalize(mrz.documentNumber)
        val birth = dg11?.fullBirthDate?.takeIf { it.length == 8 && it.all(Char::isDigit) }?.let { "${it.take(4)}-${it.substring(4, 6)}-${it.substring(6)}" }
            ?: TravelDocumentFields.date(mrz.birthDate, false, currentYear).takeIf { it.length == 10 && '?' !in it }
        val zoneName = (mrz.primaryIdentifier + " " + mrz.secondaryIdentifier).replace('<', ' ').trim().replace(Regex("\\s+"), " ")
        val state = mrz.issuingState.replace("<", "")
        val country = MrtdCrypto.alpha2(state) ?: state.takeIf { it.length == 2 }
        val claims = buildList {
            val expiry = TravelDocumentFields.date(mrz.expiryDate, true, currentYear)
            when {
                mrz.format == Mrz.Format.CN_PERMIT -> add(numberClaim(TRAVEL_PERMIT_NUMBER, number, country, validUntil = expiry))
                mrz.documentCode.startsWith("P") -> add(numberClaim(PASSPORT_NUMBER, number, country, validUntil = expiry))
                mrz.documentCode.startsWith("V") -> add(numberClaim(VISA_NUMBER, number, country, validUntil = expiry))
                // A residence permit in the ID card format (the EU's IR and AR).
                mrz.documentCode.length >= 2 && mrz.documentCode[0] in "IAC" && mrz.documentCode[1] == 'R' ->
                    add(numberClaim(FOREIGN_RESIDENCE_PERMIT_NUMBER, number, country, validUntil = expiry))
                else -> add(numberClaim(OTHER_DOCUMENT_NUMBER, number, country, title = DerivedNames.travelKind(mrz), validUntil = expiry))
            }
            (taiwanIdIn(mrz.optionalData) ?: taiwanIdIn(mrz.optionalData2))?.let { add(taiwanClaim(it)) }
            // DG11 writes the separator of name parts as a comma; a Chinese name is written without one. Its other
            // names (5F0F) are names of the holder too, in whatever script the state writes them.
            (listOfNotNull(dg11?.fullName) + dg11?.otherNames.orEmpty()).forEach { raw ->
                val v = raw.replace('<', ' ').trim().let { if (cjk(it) && !isLatin(it)) it.filterNot { c -> c == ',' || c.isWhitespace() } else it }
                nameClaim(v)?.let { add(it) }
            }
            if (zoneName.isNotEmpty()) add(claim(NAME_LATIN, zoneName))
            birth?.let { add(claim(BIRTH_DATE, it)) }
            mrz.nationality.replace("<", "").takeIf { it.isNotEmpty() }?.let { add(claim(NATIONALITY, it)) }
            dg11?.placeOfBirth?.let { birthPlaceClaim(it) }?.let { add(it) }
            // The personal number of DG11 is a number of the issuing state's own choosing, mostly its national identity
            // number; a mainland travel permit's is not the holder's state's, so it stays an other number.
            dg11?.personalNumber?.let { p ->
                val n = normalize(p)
                when {
                    taiwanId.matches(n) -> add(taiwanClaim(n))
                    n.length < 4 -> Unit
                    mrz.format == Mrz.Format.CN_PERMIT -> add(numberClaim(OTHER_ID_NUMBER, n, country, title = ct("core_bundle_personal_number")))
                    else -> add(nationalClaim(n, country, SCHEME_ICAO_PERSONAL))
                }
            }
        }.let { distinctClaims(it) }
        val numbers = setOf(number) + claims.filter { it.name.endsWith("Number") }.map { normalize(it.value) }
        val names = (listOf(zoneName) + claims.filter { it.name in nameClaimNames }.map { it.value }).flatMap { nameKeys(it) }.toSet()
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
            values["name"]?.let { nameClaim(it) },
            if (taiwanId.matches(unifiedNo)) taiwanClaim(unifiedNo) else numberClaim(NATIONAL_ID_NUMBER, unifiedNo, "TW", SCHEME_TW_ID, schemeName(SCHEME_TW_ID)),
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
     * A document read from its text as a source: a permit association, a mainland China entry and exit record, a
     * Taiwan entry and exit certificate, the holder's own block of a household record ([holders] pick it) or any other
     * document read as claims ([fromClaims]); null when nothing identifies a person.
     */
    fun fromText(id: String, title: String, sha256: String, text: String, report: DocumentReport?, holders: List<HolderHint> = emptyList()): Source? {
        val (verdict, tier, at) = signature(report)
        MainlandPermitLink.parse(text)?.let { p ->
            val claims = buildList {
                p.name?.let { nameClaim(it) }?.let { add(it) }
                p.birthDate?.let { add(claim(BIRTH_DATE, it.toString())) }
                p.travelPermit?.let { t -> add(numberClaim(TRAVEL_PERMIT_NUMBER, t.number, "CN", validUntil = t.validUntil?.toString())) }
                p.residencePermit?.let { r -> add(numberClaim(RESIDENCE_PERMIT_NUMBER, r.number, "CN", validUntil = r.validUntil?.toString())) }
            }
            val permits = setOfNotNull(p.travelPermit?.let { normalize(it.number) })
            return Source(id, Kind.PERMIT_LINK, title, sha256, p.permits.map { normalize(it.number) }.toSet(), p.birthDate?.toString(), claims, verdict, tier, at, p.name?.let { nameKeys(it) }.orEmpty(), permits)
        }
        MainlandEntryExitRecord.parse(text)?.let { r ->
            val kind = MainlandEntryExitRecord.documentKind(r.documentLabel)
            val claims = buildList {
                r.name?.let { nameClaim(it) }?.let { add(it) }
                r.birthDate?.let { add(claim(BIRTH_DATE, it.toString())) }
                if (kind != null && r.documentNumber != null) {
                    val n = normalize(r.documentNumber)
                    add(when {
                        kind.claim == "residentIdNumber" -> nationalClaim(n, "CN", SCHEME_CN_ID.takeIf { mainlandIdValid(n) }, kind.label)
                        kind.claim in labelKeys -> numberClaim(kind.claim, n, if (kind.claim in mainlandIssued) "CN" else null)
                        else -> numberClaim(OTHER_ID_NUMBER, n, title = kind.label)
                    })
                }
            }
            val numbers = (listOfNotNull(r.documentNumber) + r.movements.mapNotNull { it.documentNumber }).map { normalize(it) }.toSet()
            val permits = if (kind?.claim == TRAVEL_PERMIT_NUMBER) numbers else emptySet()
            return Source(id, Kind.MAINLAND_ENTRY_EXIT, title, sha256, numbers, r.birthDate?.toString(), claims, verdict, tier, at, r.name?.let { nameKeys(it) }.orEmpty(), permits)
        }
        EntryExitCertificate.parse(text)?.let { c ->
            val claims = buildList {
                c.name?.let { nameClaim(it) }?.let { add(it) }
                c.englishName?.let { nameClaim(it) }?.let { add(it) }
                c.birthDate?.let { add(claim(BIRTH_DATE, it.toString())) }
                taiwanIdIn(c.idNumber)?.let { add(taiwanClaim(it)) }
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
    private val birthLabels = listOf("出生日期", "出生年月日", "生日", "DATE OF BIRTH", "BIRTH DATE", "BIRTHDATE")
    private val romanLabels = listOf("羅馬", "罗马", "拼音", "ROMAN", "ENGLISH NAME", "英文姓名", "英文名")
    private val birthPlaceLabels = listOf("出生地", "PLACE OF BIRTH", "BIRTHPLACE")
    private val numberLabels = listOf("身分證", "身份證", "身份证", "統一編號", "統號", "證號", "证号", "證件號碼", "证件号码", "護照", "护照",
        "公民身份", "居留", "簽證", "签证", "VISA", "通行證", "通行证", "台胞", "臺胞", "居住證", "居住证",
        "マイナンバー", "個人番号", "주민등록번호", "PASSPORT", "ID NO", "IDNUMBER", "PERMIT NO", "PERSONNUMMER", "IDENTITY", "DOCUMENT NO",
        "DOCUMENTNUMBER", "PERMITNUMBER", "PERSONAL NO", "NATIONAL ID", "MY NUMBER", "SOCIAL SECURITY", " SSN", "RESIDENT REGISTRATION",
        "健保", "健康保險", "社会保障", "社會保障", "社保", "被保険者", "保険証", "年金番号", "건강보험", "NATIONAL INSURANCE", "SOCIAL INSURANCE",
        "HEALTH INSURANCE", "MEDICARE", "EHIC", " NHI", "在留", "체류", "RESIDENCE PERMIT", "RESIDENCE CARD")
    private val dateLabels = listOf("日期", "效期", "有效", "期限", "DATE", "EXPIR", "VALID")

    /**
     * Labels that name someone other than the holder: a household block lists the parents, the spouse, the head of
     * the household and others with their names, numbers and birth dates, none of which speaks for the holder.
     */
    private val relativeLabels = listOf("父", "母", "配偶", "夫", "妻", "戶長", "户长", "監護", "监护", "祖", "兄", "弟", "姊", "姐", "妹",
        "子女", "養", "养", "繼", "继", "親", "亲", "代理人", "法定代理", "申請人", "申请人", "聯絡人", "联络人",
        "FATHER", "MOTHER", "SPOUSE", "PARENT", "GUARDIAN", "HUSBAND", "WIFE", "CHILD", "SIBLING", "CONTACT")

    /** Labels of a mainland travel permit, a residence permit and a passport number, which name the claim they give. */
    private val permitLabels = listOf("通行證", "通行证", "台胞", "臺胞", "PERMIT TO MAINLAND")
    private val residenceLabels = listOf("居住證", "居住证")
    private val foreignResidenceLabels = listOf("居留證", "居留证", "居留許可", "居留许可", "在留カード", "체류", "RESIDENCE PERMIT", "RESIDENCE CARD", "RESIDENT CARD")
    private val visaLabels = listOf("簽證", "签证", "ビザ", "査証", "비자", "VISA")
    private val passportLabels = listOf("護照", "护照", "PASSPORT")
    private val notPersonal = setOf(DerivedCredentials.CLAIM_FILE_NAME, DerivedCredentials.CLAIM_TITLE, DerivedCredentials.CLAIM_SIGNER, DerivedCredentials.CLAIM_SOURCE)

    private fun key(c: DerivedClaim) = MyDataText.halfWidth((c.label ?: "") + " " + c.name).uppercase()

    private fun labelled(c: DerivedClaim, words: List<String>): Boolean {
        if (c.name in notPersonal) return false
        val key = key(c)
        if (relativeLabels.any { it in key }) return false
        return words.any { it in key }
    }

    /**
     * A birth date in the forms documents print it (2001-02-03, 2001/2/3, 2001年2月3日, 民國 090年02月03日, 03.02.2001,
     * and the seven digit Republic of China form 0900203 a credential may carry), as YYYY-MM-DD.
     */
    fun birthDateOf(raw: String): String? {
        RocDate.parse(raw)?.takeIf { "民國" in raw || raw.trim().length <= 12 && Regex("^\\s*\\d{2,3}\\s*年").containsMatchIn(raw) }?.gregorian?.let { return it.toString() }
        val t = MyDataText.halfWidth(raw)
        fun date(y: String, m: String, d: String) = runCatching { kotlinx.datetime.LocalDate(y.toInt(), m.toInt(), d.toInt()).toString() }.getOrNull()
        Regex("(\\d{4})\\s*[-/.年]\\s*(\\d{1,2})\\s*[-/.月]\\s*(\\d{1,2})").find(t)?.let { return date(it.groupValues[1], it.groupValues[2], it.groupValues[3]) }
        Regex("(\\d{1,2})\\s*[./-]\\s*(\\d{1,2})\\s*[./-]\\s*(\\d{4})").find(t)?.let { return date(it.groupValues[3], it.groupValues[2], it.groupValues[1]) }
        Regex("^\\s*(\\d{8})\\s*$").find(t)?.let { m -> val s = m.groupValues[1]; return date(s.take(4), s.substring(4, 6), s.substring(6)) }
        Regex("^\\s*(\\d{7})\\s*$").find(t)?.let { m ->
            val s = m.groupValues[1]
            return runCatching { kotlinx.datetime.LocalDate(s.take(3).toInt() + 1911, s.substring(3, 5).toInt(), s.substring(5).toInt()).toString() }.getOrNull()
        }
        return null
    }

    /** The claim a number labelled as [c] gives: a travel permit, a residence permit or a passport by its label, else null. */
    private fun typedClaim(c: DerivedClaim): String? {
        val key = key(c)
        return when {
            permitLabels.any { it in key } -> TRAVEL_PERMIT_NUMBER
            residenceLabels.any { it in key } -> RESIDENCE_PERMIT_NUMBER
            foreignResidenceLabels.any { it in key } -> FOREIGN_RESIDENCE_PERMIT_NUMBER
            visaLabels.any { it in key } -> VISA_NUMBER
            passportLabels.any { it in key } -> PASSPORT_NUMBER
            else -> null
        }
    }

    /**
     * Any other document as a source, from the claims read from its content: a name, a birth date and the numbers
     * labelled as identity or document numbers (a Taiwan national ID number by its form, a travel permit, residence
     * permit or passport number by its label, else the first one as [OTHER_ID_NUMBER]; every one links). Claims about
     * someone else (a parent, the spouse, the head of the household) are left out. Null when nothing identifies a
     * person.
     */
    fun fromClaims(id: String, title: String, sha256: String, claims: List<DerivedClaim>, report: DocumentReport?): Source? {
        val (verdict, tier, at) = signature(report)
        return fromClaims(id, Kind.OTHER_DOCUMENT, title, sha256, claims, verdict, tier, at)
    }

    private fun fromClaims(id: String, kind: Kind, title: String, sha256: String, claims: List<DerivedClaim>, verdict: String?, tier: String?, at: Long?): Source? {
        val former = claims.firstOrNull { it.name == FORMER_NAME }?.value
        // A romanised name (姓名羅馬拼音) is the English name, not the name.
        val romanised = claims.firstOrNull { labelled(it, romanLabels) && it.value.isNotBlank() && it.value.length <= 60 }?.value?.trim()
        val name = claims.firstOrNull { it.name != FORMER_NAME && !labelled(it, romanLabels) && labelled(it, nameLabels) && it.value.isNotBlank() && it.value.length <= 60 }?.value?.trim()
        val birth = claims.filter { labelled(it, birthLabels) }.firstNotNullOfOrNull { birthDateOf(it.value) }
        val birthPlace = claims.firstOrNull { labelled(it, birthPlaceLabels) && it.value.isNotBlank() && it.value.length <= 60 }?.value?.trim()
        val numbered = claims.filter { labelled(it, numberLabels) && !labelled(it, dateLabels) }
            .map { it to normalize(it.value) }.filter { (_, n) -> n.length in 6..20 && n.count { it.isDigit() } >= 2 }.distinctBy { it.second }
        val numbers = numbered.map { it.second }
        if (numbers.isEmpty() && (name == null || birth == null)) return null
        // National and otherwise known numbers first, then numbers named by their document, then the first other one.
        val known = numbered.mapNotNull { (c, n) -> knownIdClaim(key(c), n, c.label ?: c.name)?.let { n to it } }
        val knownNumbers = known.map { it.first }.toSet()
        val typed = numbered.filter { it.second !in knownNumbers }.mapNotNull { (c, n) -> typedClaim(c)?.let { Triple(it, n, c) } }.distinctBy { it.first }
        val other = numbered.firstOrNull { (_, n) -> n !in knownNumbers && typed.none { it.second == n } }

        val out = distinctClaims(listOfNotNull(
            name?.let { nameClaim(it) },
            former?.let { claim(FORMER_NAME, it) },
            romanised?.let { nameClaim(it) },
            birth?.let { claim(BIRTH_DATE, it) },
            birthPlace?.let { birthPlaceClaim(it) },
        ) + known.map { it.second } + typed.map { (claimName, n, _) -> numberClaim(claimName, n, if (claimName in mainlandIssued) "CN" else null) } +
            listOfNotNull(other?.let { (c, n) -> numberClaim(OTHER_ID_NUMBER, n, title = c.label ?: c.name) }))
        val permits = typed.filter { it.first == TRAVEL_PERMIT_NUMBER }.map { it.second }.toSet()
        // A document made out under a former name still names the same person.
        val names = (listOfNotNull(name, romanised) + former?.split('、').orEmpty()).flatMap { nameKeys(it) }.toSet()
        return Source(id, kind, title, sha256, numbers.toSet(), birth, out, verdict, tier, at, names, permits)
    }

    /** One claim of a held credential: its path, its value as text and its readable name. */
    data class CredentialClaim(val path: List<String>, val value: String, val label: String? = null)

    private fun plainKey(path: List<String>) = path.lastOrNull().orEmpty().lowercase().filter { it.isLetterOrDigit() }

    /**
     * Whether [path] names a claim about the holder itself: a top-level SD-JWT VC claim, an mdoc element (namespace
     * and element), or a direct member of a W3C credentialSubject; an array index after it (nationalities.0) still
     * counts. Claims nested in other objects (parent.name, an address's name) and W3C envelope members such as vc.name
     * (the credential's own title) are not.
     */
    fun holderPath(path: List<String>): Boolean {
        val p = path.dropLastWhile { it.isNotEmpty() && it.all(Char::isDigit) }
        return when {
            p.size == 1 -> true
            p.size == 2 && '.' in p[0] -> true
            p.size in 2..3 && p[p.size - 2] == "credentialSubject" && (p.size == 2 || p[0] == "vc") -> true
            else -> false
        }
    }

    private val credentialNames = setOf("name", "fullname", "holdername", "姓名")
    private val credentialBirth = setOf("birthdate", "dateofbirth", "dob", "birthday")
    private val credentialIds = setOf("unifiedno", "nationalidnumber", "idnumber", "idno", "personalidnumber", "identitynumber", "身分證統一編號", "統一編號")
    private val credentialPersonal = setOf("personaladministrativenumber", "personalnumber")
    /** Credential claims of social insurance numbers, with their country and scheme where the name says it. */
    private val credentialSocial = mapOf(
        "ssn" to ("US" to SCHEME_US_SSN), "socialsecuritynumber" to ("US" to SCHEME_US_SSN),
        "nino" to ("GB" to SCHEME_GB_NINO), "nationalinsurancenumber" to ("GB" to SCHEME_GB_NINO),
        "sin" to ("CA" to SCHEME_CA_SIN), "socialinsurancenumber" to ("CA" to SCHEME_CA_SIN),
        "healthinsurancenumber" to (null to null), "nhinumber" to ("TW" to SCHEME_TW_NHI),
    )
    private val credentialMyNumber = setOf("mynumber", "individualnumber", "kojinbango")
    private val credentialRrn = setOf("residentregistrationnumber", "rrn", "주민등록번호")

    /**
     * A credential the wallet holds as a source: [all] are its claims, of which only those about the holder
     * ([holderPath]) are read, [verdict] VALID, PARTIAL (status not confirmed) or INVALID (revoked, suspended or expired), [tier] the issuer's trust tier as the wallet judges it. The claims are read by their
     * common names (SD-JWT VC and PID given_name, family_name, birth_date, document_number, personal_administrative_number,
     * the Bonds national ID card's name, unifiedNo, birthdate, addressOfHousehold, mDL family_name_national_character and
     * so on), then by their labels as any document's. Null when nothing identifies a person.
     */
    fun fromCredential(id: String, title: String, sha256: String, all: List<CredentialClaim>, verdict: String, tier: String?, checkedAt: Long): Source? {
        // Only claims about the holder: a parent's or a spouse's name nested in the credential never stands for theirs.
        val claims = all.filter { holderPath(it.path) }
        val byKey = claims.associateBy { plainKey(it.path) }
        fun v(vararg keys: String) = keys.firstNotNullOfOrNull { k -> byKey[k]?.value?.trim()?.takeIf { it.isNotEmpty() } }
        val out = ArrayList<DerivedClaim>()
        fun add(name: String, value: String?, label: String? = null) {
            if (value.isNullOrBlank() || out.any { it.name == name }) return
            out += if (label != null) DerivedClaim(name, value, label) else claim(name, value)
        }
        // A name or place in any script: several may be kept, one per distinct value.
        fun addAll(c: DerivedClaim?) {
            if (c == null || out.any { it.name == c.name && valueKey(it.value) == valueKey(c.value) }) return
            out += c
        }
        // The same order rule as given_name and family_name below: a CJK name family name first without a space, any
        // other given name first with a space between the parts (Anna Müller, not MüllerAnna).
        val nationalFamily = v("familynamenationalcharacter")
        val nationalGiven = v("givennamenationalcharacter")
        val nationalParts = listOfNotNull(nationalFamily, nationalGiven)
        if (nationalParts.isNotEmpty()) {
            if (nationalParts.any { cjk(it) }) addAll(nameClaim(nationalParts.joinToString("")))
            else addAll(nameClaim(listOfNotNull(nationalGiven, nationalFamily).joinToString(" ")))
        }
        credentialNames.firstNotNullOfOrNull { v(it) }?.let { addAll(nameClaim(it)) }
        val given = v("givenname", "givennames", "firstname")
        val family = v("familyname", "surname", "lastname")
        // A Chinese name is written family name first and without a space (林 + 哲全), a Latin one given name first.
        val parts = listOfNotNull(given, family)
        if (parts.isNotEmpty()) {
            if (parts.any { cjk(it) }) addAll(nameClaim(listOfNotNull(family, given).joinToString("")))
            else addAll(nameClaim(parts.joinToString(" ")))
        }
        v("englishname", "namelatin", "nameromanized")?.let { addAll(nameClaim(it)) }
        val birth = credentialBirth.firstNotNullOfOrNull { k -> byKey[k]?.value?.let { birthDateOf(it) } }
        add(BIRTH_DATE, birth)
        v("placeofbirth", "birthplace")?.let { addAll(birthPlaceClaim(it)) }
        v("nationality", "nationalities")?.let { add(NATIONALITY, it) }
        v("addressofhousehold", "householdaddress")?.let { add(HOUSEHOLD_ADDRESS, it) }
        // The issuing country of a PID (issuing_country) is the state that assigned its numbers.
        val issuing = v("issuingcountry")?.uppercase()?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }
        fun keyOf(c: CredentialClaim) = MyDataText.halfWidth((c.label ?: "") + " " + c.path.joinToString(" ")).uppercase()
        credentialIds.firstNotNullOfOrNull { k -> byKey[k] }?.let { c ->
            val n = normalize(c.value)
            addAll(knownIdClaim(keyOf(c), n, c.label) ?: when {
                n.length < 6 -> null
                issuing != null -> nationalClaim(n, issuing, title = c.label)
                else -> numberClaim(OTHER_ID_NUMBER, n, title = c.label ?: c.path.lastOrNull())
            })
        }
        credentialPersonal.firstNotNullOfOrNull { k -> byKey[k] }?.let { c ->
            val n = normalize(c.value)
            addAll(when {
                taiwanId.matches(n) -> taiwanClaim(n)
                n.length < 4 -> null
                issuing != null -> nationalClaim(n, issuing, SCHEME_PID_PAN)
                else -> numberClaim(OTHER_ID_NUMBER, n, scheme = SCHEME_PID_PAN, title = schemeName(SCHEME_PID_PAN))
            })
        }
        credentialSocial.forEach { (k, cs) ->
            val c = byKey[k] ?: return@forEach
            val n = normalize(c.value).takeIf { it.length >= 6 } ?: return@forEach
            val (country, scheme) = cs
            addAll(if ((country ?: issuing) == "JP") nationalClaim(n, "JP") else social(n, country ?: issuing, scheme, if (scheme == null) c.label else null))
        }
        credentialMyNumber.firstNotNullOfOrNull { k -> byKey[k] }?.let { addAll(nationalClaim(it.value, "JP")) }
        credentialRrn.firstNotNullOfOrNull { k -> byKey[k] }?.let { addAll(nationalClaim(it.value, "KR")) }
        val expiry = v("expirydate", "dateofexpiry", "expiry")?.let { d -> birthDateOf(d) }
        v("passportnumber")?.let { addAll(numberClaim(PASSPORT_NUMBER, it, issuing, validUntil = expiry)) }
        // An ISO 18013-5 document is a driving licence when it lists driving privileges, else an ID card of the same
        // form (a US state ID); either may be issued by a state or province (issuing_jurisdiction).
        val iso18013 = claims.any { it.path.firstOrNull() == "org.iso.18013.5.1" } || "drivingprivileges" in byKey
        if (iso18013) byKey["documentnumber"]?.let { c ->
            val n = normalize(c.value)
            val jurisdiction = v("issuingjurisdiction")
            if (n.length >= 4) addAll(
                if ("drivingprivileges" in byKey) numberClaim(DRIVING_LICENCE_NUMBER, n, issuing, validUntil = expiry, jurisdiction = jurisdiction)
                else numberClaim(OTHER_DOCUMENT_NUMBER, n, issuing, title = ct("core_doc_id_card"), validUntil = expiry, jurisdiction = jurisdiction),
            )
        }
        if (!iso18013) byKey["documentnumber"]?.let { c ->
            val n = normalize(c.value)
            if (n.length >= 6 && out.none { normalize(it.value) == n }) addAll(numberClaim(OTHER_ID_NUMBER, n, issuing, title = c.label ?: c.path.lastOrNull()))
        }
        // A credential whose claims carry other names (a TWDIW card in its own words) is read by labels, as a document.
        val asDocument = claims.map { DerivedClaim(it.path.joinToString("."), it.value, it.label) }
        val read = fromClaims(id, Kind.CREDENTIAL, title, sha256, asDocument, verdict, tier, checkedAt)
        val nameClaims = nameClaimNames + FORMER_NAME
        val hasName = out.any { it.name in nameClaims }
        read?.claims?.forEach { c ->
            val taken = out.any { it.name == c.name && (c.name !in MULTI || valueKey(it.value) == valueKey(c.value)) || c.name.endsWith("Number") && normalize(it.value) == normalize(c.value) }
            if (!taken && !(hasName && c.name in nameClaims)) out += c
        }
        val birthDate = out.firstOrNull { it.name == BIRTH_DATE }?.value
        val numbers = out.filter { it.name.endsWith("Number") }.map { normalize(it.value) }.filter { it.length >= 6 }.toSet() + read?.numbers.orEmpty()
        if (numbers.isEmpty() && (out.none { it.name in nameClaimNames } || birthDate == null)) return null
        val names = out.filter { it.name in nameClaimNames }.flatMap { nameKeys(it.value) }.toSet()
        val permits = out.filter { it.name == TRAVEL_PERMIT_NUMBER }.map { normalize(it.value) }.toSet()
        return Source(id, Kind.CREDENTIAL, title, sha256, numbers, birthDate, out, verdict, effectiveTier(verdict, tier), checkedAt, names, permits)
    }

    /**
     * The sources linked to [primary], following numbers from source to source, and for trusted sources the birth date
     * with a name ([confirmed] lists the ids of those the holder confirmed). A source whose birth date differs from the
     * base's, or that waits for confirmation, is listed but links nothing further. Numbers a source gives only as an
     * other or personal number are named as the claim another linked source gives the same number under (a student
     * certificate's document number that is the travel permit number of a chip becomes the travel permit number).
     */
    fun link(primary: Source, others: List<Source>, confirmed: Set<String> = emptySet()): List<Candidate> {
        // Each known number with the source that brought it in (null for the base), to record the path of a link.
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
        val sorted = linked.values.sortedWith(compareBy({ it.status.ordinal }, { it.source.rank }, { it.source.kind.ordinal }))
        return retype(primary, sorted)
    }

    /** Claims that name a number without saying of what. */
    private val untyped = setOf(OTHER_ID_NUMBER, PERSONAL_NUMBER, OTHER_DOCUMENT_NUMBER)

    /**
     * [candidates] with each untyped number ([untyped]) a linked source gives renamed to the claim the base or another
     * linked source gives the same number under (travel permit numbers matching with the issue count appended), so
     * the credential says what the number is.
     */
    fun retype(primary: Source, candidates: List<Candidate>): List<Candidate> {
        val pool = (listOf(primary) + candidates.filter { it.status == LinkStatus.LINKED }.map { it.source })
        val typed = pool.flatMap { s -> s.claims.filter { it.name.endsWith("Number") && it.name !in untyped }.map { it.name to normalize(it.value) } }
        if (typed.isEmpty()) return candidates
        fun typeOf(value: String): String? {
            val n = normalize(value)
            return typed.firstOrNull { (name, t) -> sameNumber(t, n, permits = name == TRAVEL_PERMIT_NUMBER) }?.first
        }
        return candidates.map { c ->
            val s = c.source
            if (s.claims.none { it.name in untyped && typeOf(it.value) != null }) return@map c
            val renamedAll = s.claims.map { cl ->
                if (cl.name in untyped) typeOf(cl.value)?.takeIf { t -> s.claims.none { it.name == t } }?.let { t ->
                    DerivedClaim(t, normalize(cl.value), labelKeys[t]?.let { ct(it) }, if (t == LINK_ONLY_NUMBER) null else cl.json)
                } ?: cl else cl
            }
            val renamed = distinctClaims(renamedAll)
            val permits = s.permits + renamed.filter { it.name == TRAVEL_PERMIT_NUMBER }.map { normalize(it.value) }
            val source = s.copy(claims = renamed, permits = permits)
            c.copy(source = source, via = c.via?.let { v -> if (v in untyped) renamed.firstOrNull { it.name.endsWith("Number") && s.claims.any { o -> o.name == v && normalize(o.value) == normalize(it.value) } }?.name ?: v else v })
        }
    }

    private fun same(a: String, b: String) = MyDataText.halfWidth(a).uppercase().filterNot { it.isWhitespace() } == MyDataText.halfWidth(b).uppercase().filterNot { it.isWhitespace() }

    /**
     * The claims of [base] (claims of no source, normally none) followed by those of [chosen], the most trusted first:
     * the first source to give a claim decides its value, and a different value from a later source is reported as a
     * conflict. A [MULTI] claim (a name or place in one kind of script) instead keeps every distinct value, the most
     * trusted source's first, as a JSON array; a value given again by another source confirms it. Sources that are
     * not [Candidate.usable] are skipped.
     */
    fun merge(base: List<DerivedClaim>, chosen: List<Candidate>): Merged {
        val taken = base.associateBy { it.name }.toMutableMap()
        val added = ArrayList<DerivedClaim>()
        val sourceOf = LinkedHashMap<String, Source>()
        val conflicts = ArrayList<Conflict>()
        val alsoFrom = LinkedHashMap<String, MutableList<Source>>()
        val multi = LinkedHashMap<String, MutableList<Pair<DerivedClaim, Source>>>()
        val used = chosen.filter { it.usable }.sortedWith(compareBy({ it.source.rank }, { it.source.kind.ordinal }))
        for (c in used) {
            for (claim in c.source.claims) {
                // A number the issuing state's law keeps out of credentials only linked the source.
                if (claim.name == LINK_ONLY_NUMBER) continue
                if (claim.name in MULTI && claim.name !in taken) {
                    val values = multi.getOrPut(claim.name) {
                        // The claim takes its place among the others where its first value comes.
                        added += claim
                        sourceOf[claim.name] = c.source
                        ArrayList()
                    }
                    // A number is the same as another the way sources link (a travel permit with its issue count appended).
                    val same = values.firstOrNull { sameElement(claim.name, it.first.element, claim.element) }
                    when {
                        same == null -> values += claim to c.source
                        same.second.id != c.source.id -> {
                            val list = alsoFrom.getOrPut(claim.name) { ArrayList() }
                            if (list.none { it.id == c.source.id }) list += c.source
                        }
                    }
                    continue
                }
                val existing = taken[claim.name]
                if (existing == null) {
                    taken[claim.name] = claim
                    added += claim
                    sourceOf[claim.name] = c.source
                } else if (!same(existing.value, claim.value)) {
                    conflicts += Conflict(claim.name, existing.value, claim.value, c.source)
                } else if (claim.name in sourceOf && sourceOf[claim.name]?.id != c.source.id) {
                    alsoFrom.getOrPut(claim.name) { ArrayList() } += c.source
                }
            }
        }
        val valueSources = multi.mapValues { (_, l) -> l.map { it.second } }
        val claims = (base + added).map { c ->
            val values = multi[c.name] ?: return@map c
            DerivedClaim(c.name, values.joinToString(ct("core_sep_list")) { elementText(it.first.element) }, c.label, JsonArray(values.map { it.first.element }))
        }
        val givers = sourceOf.values + valueSources.values.flatten()
        val contributing = used.filter { c -> givers.any { it.id == c.source.id } }
        val confirming = used.filter { c -> c !in contributing && alsoFrom.values.any { l -> l.any { it.id == c.source.id } } }
        return Merged(claims, sourceOf, conflicts, contributing, alsoFrom, confirming, valueSources)
    }

    /** The values of a claim of a bundle as text: each element of a [MULTI] claim's array, else its one value. */
    fun valuesOf(claim: DerivedClaim): List<String> = (claim.json as? JsonArray)?.map { elementText(it) } ?: listOf(claim.value)

    /** The source and trust of each claim of [merged] that came from a source, in the order of the claims. */
    fun fieldTrust(merged: Merged): List<FieldTrust> =
        merged.claims.mapNotNull { c -> merged.sourceOf[c.name]?.let { FieldTrust(c.name, it, merged.alsoFrom[c.name].orEmpty(), merged.valueSources[c.name].orEmpty()) } }

    /** The weakest of the trust tiers ("T1" strongest); "none" when any source has no trusted signature. */
    fun weakestTier(tiers: List<String?>): String = if (tiers.any { it == null }) "none" else tiers.filterNotNull().maxOrNull() ?: "none"

    /**
     * The evidence of a bundle based on [primary] (the holder's personal information, [person]): each kept claim
     * ([names]) with the kind, origin and trust tier of the source it came from, the sources that supplied one of them
     * and the sources their links go through. The personal information itself is not listed: it is no source. Numbers are never written here, only the name of the claim
     * that linked each source, since evidence is always visible.
     */
    fun evidence(primary: Source, merged: Merged, names: Set<String>, now: Instant): JsonObject? {
        val kept = merged.sourceOf.filterKeys { it in names }
        val bySource = kept.keys.flatMap { n -> merged.giversOf(n).map { it.id to n } }.distinct().groupBy({ it.first }, { it.second })
        val giving = merged.sources.filter { it.source.id in bySource }
        if (giving.isEmpty()) return null
        // The holder's personal information is no source, so it is never listed.
        val through = giving.flatMap { it.path }.filter { it.kind != Kind.PERSON }.distinctBy { it.id }.filter { p -> giving.none { it.source.id == p.id } }
        return buildJsonObject {
            put("type", EVIDENCE)
            put("checkedAt", now.toString())
            put("weakestTier", weakestTier(giving.map { it.source.trustTier } + through.map { it.trustTier }))
            putJsonArray("fields") {
                merged.claims.filter { it.name in kept }.forEach { c ->
                    val s = kept.getValue(c.name)
                    val values = merged.valueSources[c.name].orEmpty()
                    add(buildJsonObject {
                        put("name", c.name)
                        put("source", s.sha256.lowercase())
                        put("kind", s.kind.name)
                        put("origin", s.origin.name)
                        // A claim of several values is as strong as the weakest source of one of them.
                        val tier = if (values.size > 1) weakestTier(values.map { it.trustTier }).takeIf { it != "none" } else s.trustTier
                        tier?.let { put("trustTier", it) }
                        // The source of each value of a claim of several values, in the order of its array.
                        if (values.size > 1) putJsonArray("values") {
                            values.forEach { v ->
                                add(buildJsonObject {
                                    put("source", v.sha256.lowercase())
                                    put("kind", v.kind.name)
                                    put("origin", v.origin.name)
                                    v.trustTier?.let { put("trustTier", it) }
                                })
                            }
                        }
                        // Other sources that give the same value: they confirm the claim, its trust is the source's above.
                        val others = merged.alsoFrom[c.name].orEmpty()
                        if (others.isNotEmpty()) putJsonArray("alsoFrom") {
                            others.forEach { o ->
                                add(buildJsonObject {
                                    put("source", o.sha256.lowercase())
                                    put("kind", o.kind.name)
                                    put("origin", o.origin.name)
                                    o.trustTier?.let { put("trustTier", it) }
                                })
                            }
                        }
                    })
                }
            }
            putJsonArray("sources") {
                fun confirmsOf(id: String) = merged.alsoFrom.filter { (name, l) -> name in kept && l.any { it.id == id } }.keys.toList()
                giving.forEach { c -> add(sourceEntry(c.source, c.via, bySource[c.source.id].orEmpty(), c.path, confirms = confirmsOf(c.source.id))) }
                through.forEach { p -> add(sourceEntry(p, merged.sources.firstOrNull { it.source.id == p.id }?.via, emptyList(), emptyList(), linkOnly = true)) }
                // Sources that only confirm kept claims (the same value as the source that gives them).
                (merged.sources + merged.confirming).filter { c -> giving.none { it.source.id == c.source.id } && through.none { it.id == c.source.id } }.forEach { c ->
                    val confirms = confirmsOf(c.source.id)
                    if (confirms.isNotEmpty()) add(sourceEntry(c.source, c.via, emptyList(), c.path, confirms = confirms))
                }
            }
        }
    }

    private fun sourceEntry(s: Source, via: String?, claims: List<String>, path: List<Source>, linkOnly: Boolean = false, confirms: List<String> = emptyList()) = buildJsonObject {
        put("kind", s.kind.name)
        put("origin", s.origin.name)
        put("sha256", s.sha256.lowercase())
        s.verdict?.let { put("verdict", it) }
        s.trustTier?.let { put("trustTier", it) }
        s.checkedAt?.let { put("checkedAt", Instant.fromEpochSeconds(it).toString()) }
        via?.let { put("linkedBy", it) }
        if (path.isNotEmpty()) putJsonArray("linkedThrough") { path.forEach { add(JsonPrimitive(it.sha256.lowercase())) } }
        if (linkOnly) put("linkOnly", true)
        putJsonArray("claims") { claims.forEach { add(JsonPrimitive(it)) } }
        if (confirms.isNotEmpty()) putJsonArray("confirms") { confirms.forEach { add(JsonPrimitive(it)) } }
    }

    private fun verdictText(v: String?, credential: Boolean) = when (v) {
        "VALID" -> if (credential) ct("core_bundle_verdict_credential_valid") else ct("core_bundle_verdict_valid")
        "PARTIAL" -> if (credential) ct("core_bundle_verdict_credential_partial") else ct("core_bundle_verdict_partial")
        "INVALID" -> if (credential) ct("core_bundle_verdict_credential_invalid") else ct("core_bundle_verdict_invalid")
        "UNSIGNED" -> ct("core_bundle_verdict_unsigned")
        else -> ct("core_bundle_verdict_none")
    }

    private fun tierText(tier: String?) = tier ?: ct("core_bundle_no_tier")

    /** The origin of a source written in evidence; one that names none counts as an unsigned file. */
    private fun originOf(s: JsonObject): Origin = Origin.of(s.str("origin")) ?: Origin.UNSIGNED_FILE

    /**
     * Verifier side of [evidence]: for each disclosed field (every field for the holder's own view) the source it came
     * from and that source's trust tier; the wallet's statement about each source whose claims are disclosed and the
     * sources their links go through; and the weakest tier, which applies to the whole credential.
     */
    fun verify(e: JsonObject, disclosed: Map<String, JsonElement>, own: Boolean): List<EvidenceResult> {
        val sources = (e["sources"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        val giving = if (own || disclosed.isEmpty()) sources else sources.filter { s -> (s.strList("claims") + s.strList("confirms")).any { it in disclosed } }
        val through = giving.flatMap { it.strList("linkedThrough") }.toSet()
        val shown = sources.filter { it in giving || it.str("sha256") in through }
        val fields = (e["fields"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>().mapNotNull { f ->
            val name = f.str("name") ?: return@mapNotNull null
            Triple(name, f, sources.firstOrNull { it.str("sha256") == f.str("source") })
        }
        val fieldResults = fields.filter { own || disclosed.isEmpty() || it.first in disclosed }.map { (name, f, s) ->
            val kind = runCatching { Kind.valueOf(f.str("kind") ?: s?.str("kind") ?: "") }.getOrNull()
            val origin = Origin.of(f.str("origin")) ?: s?.let { originOf(it) } ?: Origin.UNSIGNED_FILE
            fun item(o: JsonObject): String {
                val oKind = runCatching { Kind.valueOf(o.str("kind") ?: "") }.getOrNull()?.label ?: ct("core_bundle_other_kind")
                return ct("core_bundle_also_item", oKind, (Origin.of(o.str("origin")) ?: Origin.UNSIGNED_FILE).label, tierText(o.str("trustTier")))
            }
            val others = (f["alsoFrom"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>().map { item(it) }
            val values = (f["values"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
            val head = if (values.size > 1) {
                ct("core_bundle_field_values", values.size, values.mapIndexed { i, v -> ct("core_bundle_value_item", i + 1, item(v)) }.joinToString(ct("core_sep_list")),
                    tierText(f.str("trustTier")))
            } else {
                ct("core_bundle_field_detail", kind?.label ?: ct("core_bundle_other_kind"), origin.label, tierText(f.str("trustTier") ?: s?.str("trustTier")))
            }
            EvidenceResult(
                EVIDENCE, ct("core_bundle_field_title", labelOf(name)), Check.NOT_CHECKED,
                head + if (others.isEmpty()) "" else ct("core_bundle_also_from", others.size, others.joinToString(ct("core_sep_list"))),
            )
        }
        val results = shown.map { s ->
            val kind = runCatching { Kind.valueOf(s.str("kind") ?: "") }.getOrNull()
            val origin = originOf(s)
            val credential = origin == Origin.CREDENTIAL
            val claims = s.strList("claims").filter { own || disclosed.isEmpty() || it in disclosed }.joinToString(ct("core_sep_list")) { labelOf(it) }
            val at = s.str("checkedAt")?.take(10) ?: ct("core_bundle_date_unknown")
            val verdict = verdictText(s.str("verdict"), credential)
            val detail = (if (own) ct("core_bundle_checked_own", at, verdict) else ct("core_bundle_checked_other", at, verdict)) +
                ct("core_bundle_origin", origin.label) +
                (s.str("trustTier")?.let { if (credential) ct("core_bundle_issuer_tier", it) else ct("core_bundle_tier", it) } ?: "") +
                run {
                    val confirms = s.strList("confirms").filter { own || disclosed.isEmpty() || it in disclosed }.joinToString(ct("core_sep_list")) { labelOf(it) }
                    when {
                        claims.isEmpty() && confirms.isEmpty() -> ct("core_bundle_link_only")
                        else -> (if (claims.isNotEmpty()) ct("core_bundle_gives", claims) else "") + (if (confirms.isNotEmpty()) ct("core_bundle_confirms", confirms) else "")
                    }
                } +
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
        return listOf(summary) + fieldResults + results
    }
}
