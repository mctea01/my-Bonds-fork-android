package diw.wallet.core.document.derived

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentFormat
import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.DocumentVerdict
import diw.wallet.core.document.mrtd.ChipCheck
import diw.wallet.core.document.mrtd.Lds
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.mrtd.Mrz
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.util.str
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * A credential derived from an electronic passport or other ICAO 9303 travel document read from its chip
 * (docs/design/zkpassport.md 5.4): the claims come from DG1, the photo ([PICTURE]) from DG2, and the evidence is the
 * passive authentication the wallet did. The holder may add DG1, DG2 and the security object themselves, so a
 * verifier that does not trust the wallet's statement repeats passive authentication to the issuing state's CSCA
 * (less private: DG1 holds the whole zone) and checks the photo against DG2. Shares the SD-JWT VC structure of
 * [DerivedCredentials] under its own vct.
 */
object TravelDocumentFields {
    const val VCT = "urn:diw-wallet:vct:travel-document-derived:1"
    const val EVIDENCE = "TravelDocumentPassiveAuthentication"

    const val DOCUMENT_CODE = "documentCode"
    const val ISSUING_STATE = "issuingState"
    const val SURNAME = "surname"
    const val GIVEN_NAMES = "givenNames"
    const val DOCUMENT_NUMBER = "documentNumber"
    const val NATIONALITY = "nationality"
    const val BIRTH_DATE = "birthDate"
    const val SEX = "sex"
    const val EXPIRY_DATE = "expiryDate"

    /**
     * The face image of DG2 as a data: URL with its own media type (image/jpeg, or image/jp2 when the chip stores
     * JPEG 2000), the bytes unchanged so that they can be checked against DG2. The name is the OpenID Connect
     * standard claim that the EUDI PID in SD-JWT VC also uses for the portrait.
     */
    const val PICTURE = "picture"

    /** DG1, DG2 and the security object as the chip returned them, base64. */
    const val CLAIM_DG1 = "travelDocumentDg1"
    const val CLAIM_DG2 = "travelDocumentDg2"
    const val CLAIM_SOD = "travelDocumentSod"

    /** Members the issuing wallet signs in the clear (not values about the person). */
    private val SIGNED = setOf("iss", "iat", "nbf", "exp", "vct", "cnf", "document", "evidence", "status", "_sd", "_sd_alg", "sub")

    /** Claims that carry chip files rather than values for people. */
    fun isRaw(name: String): Boolean = name == CLAIM_DG1 || name == CLAIM_DG2 || name == CLAIM_SOD

    /** Claims whose value is an image. */
    fun isPicture(name: String): Boolean = name == PICTURE

    /** The face of [dg2] (its first image) as the value of [PICTURE]; null when DG2 holds no image. */
    fun picture(dg2: ByteArray): String? = runCatching { Lds.dg2(dg2).firstOrNull() }.getOrNull()?.let { "data:${it.mediaType};base64," + Base64.encode(it.data) }

    /** "YYMMDD" as YYYY-MM-DD, the century chosen so a birth date is in the past and an expiry date near now. */
    fun date(yymmdd: String, expiry: Boolean, currentYear: Int): String {
        if (yymmdd.length != 6 || !yymmdd.all { it.isDigit() }) return yymmdd.replace('<', '?')
        val yy = yymmdd.take(2).toInt()
        val pivot = currentYear % 100
        val century = if (expiry) (if (yy < pivot + 50) 2000 else 1900) else (if (yy <= pivot) 2000 else 1900)
        return "${century + yy}-${yymmdd.substring(2, 4)}-${yymmdd.substring(4, 6)}"
    }

    /** The claims of the zone, every given name kept. */
    fun claims(mrz: Mrz, currentYear: Int): List<DerivedClaim> = buildList {
        add(DerivedClaim(DOCUMENT_CODE, mrz.documentCode, ct("core_mrtd_document_code")))
        add(DerivedClaim(ISSUING_STATE, mrz.issuingState, ct("core_mrtd_issuing_state")))
        mrz.primaryIdentifier.takeIf { it.isNotBlank() }?.let { add(DerivedClaim(SURNAME, it, ct("core_mrtd_surname"))) }
        mrz.secondaryIdentifier.takeIf { it.isNotBlank() }?.let { add(DerivedClaim(GIVEN_NAMES, it, ct("core_mrtd_given_names"))) }
        add(DerivedClaim(DOCUMENT_NUMBER, mrz.documentNumber, ct("core_mrtd_document_number")))
        // Permit cards of mainland China state no nationality.
        mrz.nationality.takeIf { it.isNotBlank() }?.let { add(DerivedClaim(NATIONALITY, it, ct("core_mrtd_nationality"))) }
        add(DerivedClaim(BIRTH_DATE, date(mrz.birthDate, false, currentYear), ct("core_mrtd_birth_date")))
        mrz.sex.takeIf { it.isNotBlank() }?.let { add(DerivedClaim(SEX, it, ct("core_mrtd_sex"))) }
        add(DerivedClaim(EXPIRY_DATE, date(mrz.expiryDate, true, currentYear), ct("core_mrtd_expiry")))
    }

    /**
     * The zone claims of [dump], the photo of DG2, then DG1, DG2 and the security object for verifiers that repeat the
     * check; empty without DG1.
     */
    fun claims(dump: MrtdDump, currentYear: Int): List<DerivedClaim> {
        val dg1 = dump.file(LdsFile.DG1) ?: return emptyList()
        val mrz = Lds.dg1(dg1) ?: return emptyList()
        val dg2 = dump.file(LdsFile.DG2)
        return claims(mrz, currentYear) + listOfNotNull(
            dg2?.let { picture(it) }?.let { DerivedClaim(PICTURE, it, ct("core_mrtd_photo")) },
            DerivedClaim(CLAIM_DG1, Base64.encode(dg1), ct("core_mrtd_dg1_for_verifier")),
            dg2?.takeIf { picture(it) != null }?.let { DerivedClaim(CLAIM_DG2, Base64.encode(it), ct("core_mrtd_dg2_for_verifier")) },
            dump.file(LdsFile.SOD)?.let { DerivedClaim(CLAIM_SOD, Base64.encode(it), ct("core_mrtd_sod_for_verifier")) },
        )
    }

    private fun hex(b: ByteArray) = b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

    /** The wallet's passive authentication of [dump] as evidence, with fingerprints of the files a verifier may get. */
    fun evidence(report: DocumentReport, dump: MrtdDump): JsonObject? {
        val t = report.travelDocument ?: return null
        val sig = report.signatures.firstOrNull()
        return buildJsonObject {
            put("type", EVIDENCE)
            put("checkedAt", Instant.fromEpochSeconds(report.checkedAt).toString())
            put("verdict", report.verdict.name)
            sig?.trust?.let { put("trustTier", it.tier); put("official", it.official) }
            t.hashAlgorithm?.let { put("hashAlgorithm", it) }
            putJsonArray("matched") { t.matched.forEach { add(JsonPrimitive(it)) } }
            put("access", t.access)
            put("chipAuthentication", t.chipAuthentication.name)
            put("activeAuthentication", t.activeAuthentication.name)
            put("readAt", Instant.fromEpochSeconds(t.readAt).toString())
            dump.file(LdsFile.DG1)?.let { put("dg1Sha256", hex(PlatformCrypto.sha256(it))) }
            dump.file(LdsFile.DG2)?.let { put("dg2Sha256", hex(PlatformCrypto.sha256(it))) }
            dump.file(LdsFile.SOD)?.let { put("sodSha256", hex(PlatformCrypto.sha256(it))) }
        }
    }

    private fun text(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.content

    /**
     * Verifier side of [evidence]. Without DG1 and the security object the wallet's statement is all there is; with
     * them, passive authentication is repeated here and every disclosed zone claim must equal what DG1 says. A
     * disclosed photo is checked only with DG2 (whose hash the security object then covers): it must be DG2's image.
     */
    suspend fun verify(e: JsonObject, disclosed: Map<String, JsonElement>, trust: DocumentTrustSource?, own: Boolean, now: Instant = Clock.System.now()): List<EvidenceResult> {
        val title = ct("core_mrtd_pa_title")
        val statement = statement(e, own)
        val dg1 = text(disclosed[CLAIM_DG1])?.let { runCatching { Base64.decode(it) }.getOrNull() }
        val sod = text(disclosed[CLAIM_SOD])?.let { runCatching { Base64.decode(it) }.getOrNull() }
        val dg2 = text(disclosed[CLAIM_DG2])?.let { runCatching { Base64.decode(it) }.getOrNull() }
        val photo = text(disclosed[PICTURE])
        if (dg1 == null || sod == null) {
            return listOf(EvidenceResult(EVIDENCE, title, Check.NOT_CHECKED, statement + if (own) "" else ct("core_mrtd_no_files_presented")))
        }
        if (e.str("dg1Sha256") != hex(PlatformCrypto.sha256(dg1)) || e.str("sodSha256") != hex(PlatformCrypto.sha256(sod)) ||
            (dg2 != null && e.str("dg2Sha256") != hex(PlatformCrypto.sha256(dg2)))) {
            return listOf(EvidenceResult(EVIDENCE, title, Check.FAIL, ct("core_mrtd_files_changed")))
        }
        if (trust == null) return listOf(EvidenceResult(EVIDENCE, title, Check.NOT_CHECKED, ct("core_mrtd_pa_not_here", statement)))
        val result = passiveAuthentication(title, dg1, sod, dg2, trust, now)
        if (result.check == Check.FAIL) return listOf(result)
        val mrz = Lds.dg1(dg1) ?: return listOf(EvidenceResult(EVIDENCE, title, Check.FAIL, ct("core_mrtd_dg1_unreadable")))
        val year = now.toString().take(4).toInt()
        val expected = claims(mrz, year).associate { it.name to it.value }
        val differing = expected.filter { (name, value) -> text(disclosed[name])?.let { it != value } == true }.keys
        val fields = if (differing.isEmpty()) EvidenceResult(EVIDENCE, ct("core_mrtd_fields_title"), Check.PASS, ct("core_mrtd_fields_match"))
        else EvidenceResult(EVIDENCE, ct("core_mrtd_fields_title"), Check.FAIL, ct("core_mrtd_fields_differ") + differing.joinToString(ct("core_sep_list")))
        val picture = when {
            photo == null -> null
            dg2 == null -> EvidenceResult(EVIDENCE, ct("core_mrtd_photo_title"), Check.NOT_CHECKED, ct("core_mrtd_photo_no_dg2"))
            picture(dg2) == photo -> EvidenceResult(EVIDENCE, ct("core_mrtd_photo_title"), Check.PASS, ct("core_mrtd_photo_match"))
            else -> EvidenceResult(EVIDENCE, ct("core_mrtd_photo_title"), Check.FAIL, ct("core_mrtd_photo_differs"))
        }
        // The state's signature covers the shown values only when every one of them was compared with the chip files:
        // each person claim must be a text equal to what DG1 says (DG1 may lack some, such as a nationality), and a
        // photo must be DG2's.
        val personal = disclosed.keys.filter { it !in SIGNED && !isRaw(it) }
        val covered = fields.check == Check.PASS && personal.all { name ->
            if (name == PICTURE) picture?.check == Check.PASS else expected[name]?.let { it == text(disclosed[name]) } == true
        }
        return listOfNotNull(if (covered) result else result.copy(authority = false), fields, picture)
    }

    /**
     * Passive authentication of chip files a verifier received ([dg2] optional): the security object's signature,
     * the hashes of the given files, and the chain of its document signer to a trusted CSCA.
     */
    suspend fun passiveAuthentication(title: String, dg1: ByteArray, sod: ByteArray, dg2: ByteArray?, trust: DocumentTrustSource, now: Instant): EvidenceResult {
        val files = buildMap {
            put(LdsFile.DG1.name, Base64.encode(dg1))
            put(LdsFile.SOD.name, Base64.encode(sod))
            dg2?.let { put(LdsFile.DG2.name, Base64.encode(it)) }
        }
        val dump = MrtdDump(files = files, access = "presented", readAt = now.epochSeconds)
        val report = DocumentInspector.inspect(dump.encode(), null, trust, now = now)
        val check = report.travelDocument
        val signature = report.signatures.firstOrNull()
        return when {
            report.format != DocumentFormat.EMRTD || check == null || signature == null ->
                EvidenceResult(EVIDENCE, title, Check.FAIL, ct("core_mrtd_files_unreadable"))
            1 !in check.matched || (dg2 != null && 2 !in check.matched) || signature.integrity != Check.PASS ->
                EvidenceResult(EVIDENCE, title, Check.FAIL, ct("core_mrtd_sod_mismatch"))
            report.verdict == DocumentVerdict.VALID ->
                EvidenceResult(EVIDENCE, title, Check.PASS, ct("core_mrtd_pa_repeated", check.signerCountry ?: ct("core_mrtd_issuing_state")) + (signature.trust?.let { ct("core_parenthesized", it.tier) } ?: ""),
                    authority = true)
            else ->
                EvidenceResult(EVIDENCE, title, Check.WARN, ct("core_mrtd_pa_repeated_untrusted"))
        }
    }

    private fun statement(e: JsonObject, own: Boolean): String {
        val verdict = when (e.str("verdict")) {
            "VALID" -> ct("core_mrtd_pa_passed")
            "PARTIAL" -> ct("core_mrtd_pa_partial")
            "INVALID" -> ct("core_mrtd_pa_failed")
            else -> ct("core_mrtd_pa_none")
        }
        val tier = e.str("trustTier")?.let { ct("core_mrtd_csca_tier", it) } ?: ""
        val chip = buildList {
            if (e.str("chipAuthentication") == ChipCheck.PASS.name) add(ct("core_mrtd_chip_auth"))
            if (e.str("activeAuthentication") == ChipCheck.PASS.name) add(ct("core_mrtd_active_auth"))
        }.takeIf { it.isNotEmpty() }?.joinToString(ct("core_mrtd_and"), prefix = ct("core_sep_comma"), postfix = ct("core_mrtd_chip_passed")) ?: ""
        val at = e.str("readAt")?.take(10) ?: ct("core_bundle_date_unknown")
        return (if (own) ct("core_mrtd_read_own", at) else ct("core_mrtd_read_presenter", at)) + verdict + tier + chip
    }

    /** Names of the zone claims, for the cards that list a derived credential's claims. */
    val labels: Map<String, String> get() = mapOf(
        DOCUMENT_CODE to ct("core_mrtd_document_code"), ISSUING_STATE to ct("core_mrtd_issuing_state"), SURNAME to ct("core_mrtd_surname"), GIVEN_NAMES to ct("core_mrtd_given_names"),
        DOCUMENT_NUMBER to ct("core_mrtd_document_number"), NATIONALITY to ct("core_mrtd_nationality"), BIRTH_DATE to ct("core_mrtd_birth_date"), SEX to ct("core_mrtd_sex"), EXPIRY_DATE to ct("core_mrtd_expiry"),
        PICTURE to ct("core_mrtd_photo"), CLAIM_DG1 to ct("core_mrtd_dg1"), CLAIM_DG2 to ct("core_mrtd_dg2"), CLAIM_SOD to ct("core_mrtd_sod"),
    )
}
