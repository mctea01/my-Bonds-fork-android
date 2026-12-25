package diw.wallet.core.credential

import diw.wallet.core.status.RiskLevel

/**
 * How sensitive a requested claim is, from its name: identifiers that single a person out for life (national ID
 * and document numbers, portraits, biometrics, addresses, health and account data) are high; plain identity data
 * (names, birth dates, contact details) is medium; anything else, age thresholds included, is low. Names are
 * compared on their last path segment, without case, underscores or hyphens, and in Chinese by keyword. Any name
 * ending in a permit or ID number ("...PermitNumber", "...IdNumber") counts as a document number.
 */
object ClaimSensitivity {
    private val HIGH = setOf(
        "idnumber", "nationalid", "nationalidentifier", "personalidnumber", "personaladministrativenumber",
        "administrativenumber", "documentnumber", "passportnumber", "socialsecuritynumber", "taxidnumber",
        "healthinsurancenumber", "portrait", "picture", "photo", "signatureusualmark", "fingerprint", "biometric",
        "address", "residentaddress", "streetaddress", "residentstreet", "residenthousenumber", "housenumber",
        "formatted", "birthplace", "placeofbirth", "accountnumber", "iban", "cardnumber", "bankaccount",
        "health", "diagnosis", "medical",
        // Derived document credentials: the numbers of the documents a record was queried with, the rows of a
        // movement record (dates, ports and numbers) and the raw chip files of a travel document.
        "travelpermitnumber", "residencepermitnumber", "hkmacaotravelpermitnumber", "hkmacaoresidencepermitnumber",
        "permanentresidenceidnumber", "residentidnumber", "entryexitrecords", "traveldocumentdg1", "traveldocumentdg2",
        // Identity bundles: the household address of the national ID card and the numbers other documents add.
        "householdaddress", "personalnumber", "othertraveldocumentnumber", "placeofbirthnative", "placeofbirthlatin",
        "socialinsurancenumber", "drivinglicencenumber", "visanumber", "nationalidnumber", "otheridnumber",
    )
    private val HIGH_ZH = listOf("身分證", "身份證", "證號", "護照", "照片", "相片", "指紋", "地址", "住址", "戶籍", "出生地", "病", "健保", "帳號", "卡號")

    private val MEDIUM = setOf(
        "name", "givenname", "familyname", "middlename", "fullname", "birthfamilyname", "birthgivenname",
        "familynamebirth", "givennamebirth", "birthdate", "dateofbirth", "ageinyears", "agebirthyear", "sex", "gender",
        "nationality", "nationalities", "email", "emailaddress", "phone", "phonenumber", "mobilephonenumber",
        "residentcity", "residentpostalcode", "postalcode", "height", "weight", "englishname", "namenative", "namelatin",
    )
    private val MEDIUM_ZH = listOf("姓名", "姓", "名字", "生日", "出生", "性別", "國籍", "電話", "手機", "郵件", "信箱", "年齡")

    /**
     * The risk of a claim path: the highest of its members, so that a part of a claim (nationalIdNumber.0.number, an
     * address's locality) is as sensitive as the claim it belongs to. Array indexes are skipped.
     */
    fun of(path: List<String>): RiskLevel {
        val members = path.filter { it.toIntOrNull() == null }.ifEmpty { listOf(path.lastOrNull().orEmpty()) }
        return members.map { of(it) }.maxBy { it.ordinal }
    }

    fun of(name: String): RiskLevel {
        val key = name.lowercase().filter { it.isLetterOrDigit() }
        return when {
            key in HIGH || key.endsWith("permitnumber") || key.endsWith("idnumber") || HIGH_ZH.any { it in name } -> RiskLevel.HIGH
            key in MEDIUM || MEDIUM_ZH.any { it in name } -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }
    }

    /** The highest sensitivity among [paths]; LOW for none. */
    fun ofAll(paths: Collection<List<String>>): RiskLevel = paths.fold(RiskLevel.LOW) { acc, p -> RiskLevel.max(acc, of(p)) }
}
