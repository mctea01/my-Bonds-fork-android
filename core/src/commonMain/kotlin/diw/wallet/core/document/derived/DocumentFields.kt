package diw.wallet.core.document.derived

import diw.wallet.core.document.OpenCertInfo
import diw.wallet.core.document.XmlElement
import diw.wallet.core.document.XmlTree
import diw.wallet.core.document.official.OfficialDocument
import diw.wallet.core.document.official.OfficialDocuments
import diw.wallet.core.document.official.OfficialEntry
import diw.wallet.core.i18n.ct
import diw.wallet.core.profile.bonds.HolderDerivedTypes
import diw.wallet.core.profile.bonds.HolderHint
import diw.wallet.core.profile.bonds.MyDataParsers
import diw.wallet.core.profile.bonds.MyDataText
import kotlinx.datetime.LocalDate
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.put

/**
 * Claims read from a document's content, so that a derived credential carries what the document says instead of
 * values the holder types: OpenCerts data, the fields of an official letter (函) and "label: value" lines of a PDF's
 * text layer (as MyData, household and certificate PDFs print them).
 */
object DocumentFields {
    /** At most this many claims come from one document's content. */
    const val MAX_FIELDS = 30

    private const val MAX_VALUE = 200

    /** Well known OpenAttestation paths, with the claim name and label they become. */
    private val openCertNames = linkedMapOf(
        "recipient.name" to ("recipientName" to "受領人"),
        "credentialSubject.name" to ("recipientName" to "受領人"),
        "id" to ("documentId" to "證書編號"),
        "issuedOn" to ("issuedOn" to "發證日期"),
        "issuanceDate" to ("issuedOn" to "發證日期"),
        "expirationDate" to ("expiresOn" to "到期日期"),
        "description" to ("description" to "說明"),
        "admissionDate" to ("admissionDate" to "入學日期"),
        "graduationDate" to ("graduationDate" to "畢業日期"),
        "attainmentDate" to ("attainmentDate" to "取得日期"),
        "validFrom" to ("validFrom" to "生效日期"),
        "expiresOn" to ("expiresOn" to "到期日期"),
        "recipient.studentId" to ("recipientStudentId" to "學號"),
        "recipient.nric" to ("recipientNric" to "受領人身分證號"),
        "recipient.email" to ("recipientEmail" to "受領人電子郵件"),
        "recipient.course" to ("recipientCourse" to "課程"),
        "recipient.programme" to ("recipientProgramme" to "學程"),
    )

    /** Paths that describe the template, the issuer's publication or attachments rather than the holder's document. */
    private val openCertSkipped = Regex("^(\\\$template|issuers|issuer|transcript|attachments|additionalData|logo|signature|qrCode|privacy|openAttestationMetadata|@context|type|version|schema|credentialSubject\\.id)(\\.|$)")

    /** OpenCerts data: the well known fields first, then the other scalar fields by their path. */
    fun fromOpenCert(info: OpenCertInfo): List<DerivedClaim> {
        val out = ArrayList<DerivedClaim>()
        for ((path, nl) in openCertNames) info.fields[path]?.let { v -> value(v)?.let { out.add(DerivedClaim(nl.first, it, nl.second)) } }
        info.issuers.takeIf { it.isNotEmpty() }?.let { out.add(DerivedClaim("documentIssuer", it.joinToString("、"), "發證機構")) }
        for ((path, v) in info.fields) {
            if (path in openCertNames || path == "name" || openCertSkipped.containsMatchIn(path)) continue
            val text = value(v) ?: continue
            out.add(DerivedClaim(path, text, openCertLabel(path)))
        }
        return unique(out)
    }

    /** "recipient.courseCode" reads "Recipient / Course Code"; array indexes are dropped. */
    private fun openCertLabel(path: String): String =
        path.split('.').filter { it.toIntOrNull() == null }.takeLast(2).joinToString(" / ") { k ->
            k.replace(Regex("([a-z0-9])([A-Z])"), "$1 $2").replace('_', ' ').trim().replaceFirstChar { it.uppercase() }
        }

    /**
     * An official letter (函, DTD 104_2) in XML: sender, recipient, date, number and subject. Each value is read inside
     * its own element and left out when the letter does not state it there: a letter whose 受文者 only refers to the
     * exchange form (交換表) or to its addressees (如正副本行文單位) names no recipient, and the first 正本 is not one.
     */
    fun fromOfficialLetter(xml: ByteArray): List<DerivedClaim> {
        val root = XmlTree.parse(xml)?.root?.takeIf { it.name == "函" } ?: return emptyList()
        val out = ArrayList<DerivedClaim>()
        fun add(name: String, label: String, text: String?) { text?.let { value(it) }?.let { out.add(DerivedClaim(name, it, label)) } }
        add("letterSender", "發文機關", root.all("發文機關").mapNotNull { partyName(it) }.distinct().joinToString("、"))
        add("letterRecipient", "受文者", root.child("受文者")?.takeUnless { OfficialDocuments.namesNobody(it) }?.let { partyName(it) })
        add("letterDate", "發文日期", root.child("發文日期")?.child("年月日")?.text)
        add("letterSubject", "主旨", root.child("主旨")?.child("文字")?.deepText())
        add("letterNumber", "發文字號", root.child("發文字號")?.let { OfficialDocuments.numberText(it) })
        return out
    }

    /** The one party an element names itself: an agency or company (全銜), a unit (單位名) or a person (姓名). */
    private fun partyName(e: XmlElement): String? =
        e.children.singleOrNull { it.name == "全銜" || it.name == "單位名" || it.name == "姓名" }?.text?.ifBlank { null }

    /** Labels [fromOfficialLetter] already gives a letter under its own claim names. */
    private val letterLabels = setOf("發文機關", "受文者", "發文日期", "主旨", "發文字號")

    /** Lists of everyone a document goes to; the other parties on them are not the holder's to put in a credential. */
    private val partyLists = setOf("正本", "副本", "出席者", "列席者")

    /**
     * The fields of any official document (簽, 令, 便簽, 會勘通知單, forms): the labelled values of its main part, its
     * subject, and for an online approval file who made the final decision (決行) and when. A letter's sender,
     * recipient, date, number and subject come from [fromOfficialLetter] instead. A 受文者 that names
     * nobody ([OfficialDocument.recipientsByForm]) is not a recipient, and the lists of all recipients are left out.
     */
    fun fromOfficial(doc: OfficialDocument): List<DerivedClaim> {
        val out = ArrayList<DerivedClaim>()
        val letter = doc.kind == "函"
        out.add(DerivedClaim("officialKind", doc.category?.takeIf { it != doc.kind }?.let { "${doc.kind}（$it）" } ?: doc.kind, "公文類別"))
        if (!letter) doc.subject?.let { value(it) }?.let { out.add(DerivedClaim("officialSubject", it, "主旨")) }
        doc.sections.firstOrNull { it.title == null }?.entries?.forEach { e ->
            val skipped = e is OfficialEntry.Field && (letter && e.label in letterLabels || e.label in partyLists || doc.recipientsByForm && e.label == "受文者")
            if (e is OfficialEntry.Field && !skipped) value(e.value)?.let { out.add(DerivedClaim(e.label, it, e.label)) }
        }
        doc.steps.lastOrNull { it.action == "決行" }?.let { s ->
            s.signer?.let { value(it) }?.let { out.add(DerivedClaim("officialDecidedBy", it, "決行者")) }
            s.time?.let { out.add(DerivedClaim("officialDecidedAt", it, "決行時間")) }
        }
        return unique(out)
    }

    private const val CJK = "\\u3400-\\u9FFF\\uF900-\\uFAFF"

    /**
     * A label right before a full or half width colon: CJK characters (with brackets or a slash, no spaces, so that
     * the value of an earlier label on the same line is not taken in) or up to four Latin words (hyphens allowed, as
     * in E-mail), either optionally followed by a bracketed translation ("邮编(Zip Code)") and a "/English" part
     * ("打印日期/Date").
     */
    private val labelRe = Regex(
        "((?:[$CJK][$CJK（）()／/、]{0,14}|(?<![A-Za-z])[A-Za-z][A-Za-z-]*(?: [A-Za-z][A-Za-z-]*){0,3})" +
            "(?:\\s?[（(][^（()）：:]{1,30}[)）])?(?:/[A-Za-z][A-Za-z ]{0,20})?)\\s*[：:]",
    )

    private val notLabels = setOf("http", "https", "mailto", "ftp", "file", "data", "urn", "did")

    /** A value ends at sentence punctuation or at a wide gap (the next column of the line). */
    private val valueEnd = Regex("[，。；;]|\\s{4,}")

    private val trailing = Regex("[，,。；;、\\s]+$")

    /** A document number printed on its own line: "NO.202610088168". */
    private val numberLine = Regex("^(?:NO|No|no)\\.?\\s*([A-Za-z0-9][A-Za-z0-9-]{3,})$")

    private fun labels(line: String): List<MatchResult> = labelRe.findAll(line).filter { m ->
        val label = m.groupValues[1].trim()
        label.lowercase() !in notLabels && !(m.range.last + 1 < line.length && line[m.range.last + 1] == '/')
    }.toList()

    private fun cut(raw: String): String = raw.let { r -> valueEnd.find(r)?.let { r.substring(0, it.range.first) } ?: r }.replace(trailing, "").trim()

    /**
     * "label: value" pairs of a text layer, several per line when the line holds several labels; the first value of a
     * label wins. A value stops at the next label, at sentence punctuation (so "学生：甲，性别：男，出生于..." gives
     * two short values rather than the sentence) or at a wide gap; a label ending its line takes the start of the
     * next line. Values that are empty, longer than [MAX_VALUE] characters or only punctuation are left out.
     */
    fun fromText(text: String): List<DerivedClaim> {
        val out = ArrayList<DerivedClaim>()
        // Running headers and footers ("2026-10-15 21:23:08 第 1/4頁") are no field's value.
        val lines = text.lines().filterNot { MyDataText.isPageFurniture(it) }
        lines.forEachIndexed { n, line ->
            numberLine.matchEntire(line.trim())?.let { m -> out.add(DerivedClaim("documentNumber", m.groupValues[1], "文件編號")) }
            val matches = labels(line)
            matches.forEachIndexed { i, m ->
                val end = if (i + 1 < matches.size) matches[i + 1].range.first else line.length
                val label = m.groupValues[1].trim().replace(Regex("\\s+(?=[（(])"), "")
                var v = cut(line.substring(m.range.last + 1, end))
                if (v.isEmpty() && i == matches.lastIndex && n + 1 < lines.size) {
                    val next = lines[n + 1]
                    if (labels(next).firstOrNull()?.range?.first != 0) v = cut(next.substring(0, labels(next).firstOrNull()?.range?.first ?: next.length))
                }
                if (label.length >= 2 && v.any { it.isLetterOrDigit() }) value(v)?.let { out.add(DerivedClaim(label, it, label)) }
            }
        }
        val joined = lines.joinToString("") { it.trim() }
        for ((name, re) in prose) re.find(joined)?.let { m -> value(m.groupValues[1])?.let { out.add(DerivedClaim(name, it, name)) } }
        return unique(out)
    }

    /**
     * The claims of an entry and exit record ([EntryExitCertificate]): the person, the certificate, a summary of the
     * trips (latest exit and entry, whether the latest trip has returned, whether the person was in Taiwan on the
     * last day covered) and the trips themselves as one claim ([RecordRows]: an array with one object per trip), so
     * the summary stays within [MAX_FIELDS]. Empty when [text] is not such a record.
     */
    fun fromEntryExit(text: String): List<DerivedClaim> {
        val c = EntryExitCertificate.parse(text) ?: return emptyList()
        fun yesNo(b: Boolean) = if (b) "true" else "false"
        return buildList {
            c.name?.let { add(DerivedClaim("name", it, "姓名")) }
            c.englishName?.let { add(DerivedClaim("englishName", it, "英文姓名")) }
            c.nationality?.let { add(DerivedClaim("nationality", it, "國籍")) }
            c.gender?.let { add(DerivedClaim("gender", it, "性別")) }
            c.idNumber?.let { add(DerivedClaim("idNumber", it, "護照號碼或統一證號")) }
            c.birthDate?.let { add(DerivedClaim("birthDate", it.toString(), "出生日期")) }
            c.serialNumber?.let { add(DerivedClaim("serialNumber", it, "證明書序號")) }
            c.issueDate?.let { add(DerivedClaim("issueDate", it.toString(), "發證日期")) }
            if (c.periodFrom != null && c.periodTo != null) add(DerivedClaim("period", "${c.periodFrom} 至 ${c.periodTo}", "查詢期間"))
            add(DerivedClaim("entryExitCount", c.trips.size.toString(), "入出境紀錄筆數"))
            c.latestExit?.let { add(DerivedClaim("latestExitDate", it.toString(), "最後出境日期")) }
            c.latestEntry?.let { add(DerivedClaim("latestEntryDate", it.toString(), "最後入境日期")) }
            c.returnedFromLatestTrip?.let { add(DerivedClaim("returnedFromLatestTrip", yesNo(it), "最近一次出境已入境")) }
            c.inTaiwanAtEnd?.let { add(DerivedClaim("inTaiwanAtPeriodEnd", yesNo(it), "查詢期間最後一天（${c.coveredUntil}）在境內")) }
            if (c.trips.isNotEmpty()) {
                val rows = buildJsonArray {
                    c.trips.forEach { t ->
                        addJsonObject {
                            put(RecordRows.NO, t.item)
                            t.exit?.let { put(RecordRows.EXIT, it.toString()) }
                            t.entry?.let { put(RecordRows.ENTRY, it.toString()) }
                        }
                    }
                }
                add(DerivedClaim(RecordRows.CLAIM, c.trips.joinToString("；") { "${it.item}. 出境 ${it.exit ?: "無"}，入境 ${it.entry ?: "無"}" }, "入出境紀錄", rows))
            }
        }
    }

    /**
     * The claims of a mainland China entry and exit record ([MainlandEntryExitRecord]): the person, the document the
     * record was queried with (its number under the claim name of its kind, [MainlandEntryExitRecord.documentKind],
     * the names the zkPDF template proves), the record, a summary (latest arrival and departure, whether the person
     * was in mainland China on the last day covered) and every movement of the queried period as one claim
     * ([RecordRows]: an array with one object per movement), the oldest included. Empty when [text] is not such a
     * record.
     */
    fun fromMainlandEntryExit(text: String): List<DerivedClaim> {
        val c = MainlandEntryExitRecord.parse(text) ?: return emptyList()
        return buildList {
            c.name?.let { add(DerivedClaim("name", it, "姓名")) }
            c.gender?.let { add(DerivedClaim("gender", it, "性別")) }
            c.birthDate?.let { add(DerivedClaim("birthDate", it.toString(), "出生日期")) }
            c.nationality?.let { add(DerivedClaim("nationality", it, "國籍")) }
            c.documentLabel?.let { label ->
                // "公民身份号码" names the number, not the document: show the document it belongs to.
                val kind = MainlandEntryExitRecord.documentKind(label)
                add(DerivedClaim("queryDocument", if (kind != null && label in kind.aliases) kind.printed else label, "查詢所用證件"))
            }
            c.documentNumber?.let {
                val kind = MainlandEntryExitRecord.documentKind(c.documentLabel)
                add(DerivedClaim(kind?.claim ?: "documentNumber", it, kind?.label ?: ((c.documentLabel ?: "證件") + "號碼")))
            }
            c.number?.let { add(DerivedClaim("recordNumber", it, "編號")) }
            c.queryDate?.let { add(DerivedClaim("queryDate", it.toString(), "查詢日期")) }
            if (c.periodFrom != null && c.periodTo != null) add(DerivedClaim("period", "${c.periodFrom} 至 ${c.periodTo}", "查詢期間"))
            add(DerivedClaim("entryExitCount", c.movements.size.toString(), "出入境記錄筆數"))
            c.latestArrival?.let { add(DerivedClaim("latestMainlandEntryDate", it.toString(), "最後入境中國大陸日期")) }
            c.latestDeparture?.let { add(DerivedClaim("latestMainlandExitDate", it.toString(), "最後離開中國大陸日期")) }
            c.insideAtEnd?.let { add(DerivedClaim("inMainlandAtPeriodEnd", if (it) "true" else "false", "查詢期間最後一天（${c.coveredUntil}）在中國大陸境內")) }
            if (c.movements.isNotEmpty()) {
                val rows = buildJsonArray {
                    c.movements.forEach { m ->
                        addJsonObject {
                            put(RecordRows.NO, m.item)
                            put(RecordRows.DIRECTION, if (m.arrival) "入境" else "出境")
                            put(RecordRows.DATE, m.date.toString())
                            m.documentName?.let { put(RecordRows.DOCUMENT, it) }
                            m.documentNumber?.let { put(RecordRows.DOCUMENT_NUMBER, it) }
                            m.port?.let { put(RecordRows.PORT, it) }
                            m.flight?.let { put(RecordRows.FLIGHT, it) }
                        }
                    }
                }
                add(DerivedClaim(RecordRows.CLAIM, c.movements.joinToString("；") { m ->
                    "${m.item}. ${if (m.arrival) "入境" else "出境"} ${m.date}" + (m.port?.let { " $it" } ?: "") + (m.flight?.let { " $it" } ?: "")
                }, "出入境記錄", rows))
            }
        }
    }

    /** The claim answering whether the person of [record] was inside on [date]; null when the record cannot tell. */
    fun insideOn(record: MovementRecord, date: LocalDate): DerivedClaim? =
        record.insideOn(date)?.let { DerivedClaim("${record.dayClaimPrefix}_$date", if (it) "true" else "false", "$date 在${record.inside}") }

    /** Claims read from a document's content, and a note for the holder when some could not be read. */
    class ContentFields(val claims: List<DerivedClaim>, val notice: String? = null)

    /**
     * A household registration record (戶籍資料, 戶籍謄本) lists every person of the household in turn, each with the
     * same labels, so reading it as one list of "label: value" pairs would give the first person's values. Here the
     * record is split per person ([MyDataParsers.householdLayout]) and the holder's own block is read, picked by
     * [holders] (the national ID card, the ID number saved for MyData); the household's part (戶號, 戶長, address)
     * is read from the lines before the first person. Null when [text] is not a household record in the labelled
     * layout.
     */
    fun fromHousehold(text: String, holders: List<HolderHint>): ContentFields? {
        if (MyDataParsers.recognize(text) != HolderDerivedTypes.HOUSEHOLD) return null
        val layout = MyDataParsers.householdLayout(text)
        if (layout.blocks.isEmpty()) return null
        val household = fromText(layout.header.joinToString("\n"))
        val count = DerivedClaim("householdMemberCount", layout.blocks.size.toString(), "戶內人數")
        val holder = MyDataParsers.holderOf(layout.blocks, holders) { it.member }
        if (holder == null) {
            val notice = when {
                holders.isEmpty() -> "這份戶籍資料有 ${layout.blocks.size} 位住戶。先製作身分證卡，或在設定填入身分證統一編號，才能確認哪一位是你；目前只列出整戶的欄位。"
                layout.blocks.size == 1 -> "這份戶籍資料的住戶不是你（以身分證卡或設定的身分證統一編號與姓名比對）；目前只列出整戶的欄位。"
                else -> "這份戶籍資料的 ${layout.blocks.size} 位住戶中找不到你（以身分證卡或設定的身分證統一編號與姓名比對）；目前只列出整戶的欄位。"
            }
            return ContentFields(unique(household + count), notice)
        }
        val own = personClaims(holder.lines)
        val position = layout.blocks.indexOf(holder) + 1
        val note = if (layout.blocks.size > 1) "這份戶籍資料有 ${layout.blocks.size} 位住戶，以下是第 $position 位（依身分證卡或設定的身分證統一編號比對出的你）的欄位。" else null
        return ContentFields(unique(own + household + count), note)
    }

    /**
     * The claims of the holder's own block of a household record [text], the person [holders] picks: null when [text]
     * is not a household record, empty when no person in it can be matched to the holder.
     */
    fun householdHolder(text: String, holders: List<HolderHint>): List<DerivedClaim>? {
        if (MyDataParsers.recognize(text) != HolderDerivedTypes.HOUSEHOLD) return null
        val layout = MyDataParsers.householdLayout(text)
        val holder = MyDataParsers.holderOf(layout.blocks, holders) { it.member } ?: return emptyList()
        return personClaims(holder.lines)
    }

    /** The claims of one person's block of a household record: its labelled fields, then what its notes add. */
    private fun personClaims(lines: List<String>): List<DerivedClaim> {
        val fields = fromText(lines.joinToString("\n"))
        return unique(fields + householdNotes(lines).filter { n -> fields.none { it.label == n.label } })
    }

    /** Claim name of the names a person had before, read from the notes of a household record. */
    const val FORMER_NAME = "formerName"

    /**
     * Content claims of the documents the wallet reads as a structure, by kind of document, as the parsers name and
     * label them: what a verifier can ask a document-derived credential for besides its title and signer
     * (VerifierCatalog). Other documents give their fields under the labels they print.
     */
    val knownClaims: List<Pair<String, List<Pair<String, String>>>> get() = listOf(
        ct("core_catalog_group_household") to fields("householdMemberCount" to "household_members", FORMER_NAME to "former_name", "出生地" to "place_of_birth"),
        ct("core_catalog_group_entry_exit") to fields("name" to "name", "englishName" to "english_name", "nationality" to "nationality", "gender" to "gender",
            "idNumber" to "passport_or_uid", "documentNumber" to "document_reference", "serialNumber" to "certificate_serial", "period" to "query_period"),
        ct("core_catalog_group_mainland") to fields("name" to "name", "gender" to "gender", "nationality" to "nationality",
            "travelPermitNumber" to "travel_permit", "residencePermitNumber" to "residence_permit", "recordNumber" to "record_number", "period" to "query_period"),
        ct("core_catalog_group_student") to fields("name" to "name", "englishName" to "english_name", "gender" to "gender", "studentId" to "student_id",
            "idNumber" to "id_document_number", "school" to "school", "studentStatus" to "student_status", "enrollmentMonth" to "enrolment_month", "college" to "college",
            "major" to "major", "programme" to "study_length", "certificateNumber" to "certificate_number", "issuingOffice" to "issuing_office",
            "verificationCode" to "verification_code", "verificationUrl" to "verification_url"),
        ct("core_catalog_group_invoice") to fields("invoiceType" to "invoice_type", "invoiceNumber" to "invoice_number", "invoiceCode" to "invoice_code",
            "buyerName" to "buyer_name", "buyerTaxId" to "buyer_tax_id", "sellerName" to "seller_name", "sellerTaxId" to "seller_tax_id",
            "amountExcludingTax" to "amount_net", "taxAmount" to "amount_tax", "totalAmount" to "amount_gross", "totalAmountInWords" to "amount_words",
            "checkCode" to "check_code", "issuedBy" to "invoice_issued_by"),
        ct("core_catalog_group_letter") to fields("letterSender" to "letter_sender", "letterRecipient" to "letter_recipient", "letterDate" to "letter_date",
            "letterSubject" to "letter_subject", "letterNumber" to "letter_number", "officialKind" to "official_kind", "officialSubject" to "letter_subject",
            "officialDecidedBy" to "official_decided_by", "officialDecidedAt" to "official_decided_at"),
        ct("core_catalog_group_opencerts") to fields("recipientName" to "cert_recipient", "documentId" to "cert_number", "issuedOn" to "cert_issued_on",
            "expiresOn" to "cert_expires_on", "description" to "cert_description", "admissionDate" to "cert_admission", "graduationDate" to "cert_graduation",
            "attainmentDate" to "cert_attainment", "validFrom" to "cert_valid_from", "recipientStudentId" to "student_id", "recipientNric" to "cert_recipient_id",
            "recipientEmail" to "cert_recipient_email", "recipientCourse" to "cert_course", "recipientProgramme" to "cert_programme", "documentIssuer" to "cert_issuer"),
    )

    /** Claim names with their text in the language shown (the credentials themselves keep the document's language). */
    private fun fields(vararg claims: Pair<String, String>): List<Pair<String, String>> = claims.map { (name, key) -> name to ct("core_field_$key") }

    /** Words before 姓名 that make a note about a relative's name, not the person's. */
    private const val RELATIVES = "父母夫妻偶子女兄弟姊妹姐祖養养繼继長"

    /**
     * What a person's notes (個人記事) on a household record say about that person: the names they had before
     * ("原姓名卓某某特殊原因民國103年5月30日第一次改名"; a note on a relative's name such as "原登記母姓名…因母改名"
     * is not theirs) and the place of birth ("出生地臺灣省屏東縣"). Notes wrap across lines and use full-width
     * digits, so the lines are joined (for names) and folded to half width first.
     */
    fun householdNotes(lines: List<String>): List<DerivedClaim> {
        val folded = lines.map { MyDataText.halfWidth(it).trim() }
        val start = folded.indexOfFirst { "記事" in it }
        if (start < 0) return emptyList()
        val noteLines = folded.drop(start)
        val notes = noteLines.joinToString("")
        val former = Regex("原姓名[：:]?\\s*([\\u4e00-\\u9fff]{2,6}?)(?=特殊原因|因|於|于|民國|\\d|，|。|,|改名|更名|變更)").findAll(notes)
            .filter { m -> notes.getOrNull(m.range.first - 1)?.let { it !in RELATIVES } ?: true }
            .filter { m -> Regex("改名|更名|改姓|變更姓名").containsMatchIn(notes.substring(m.range.last + 1, minOf(notes.length, m.range.last + 60))) }
            .map { it.groupValues[1] }.distinct().toList()
        val birthplace = noteLines.firstNotNullOfOrNull { l ->
            Regex("出生地[：:]?\\s*([^\\s。；;,，:：]{2,20})").find(l)?.groupValues?.get(1)
                ?.substringBefore("姓名")?.takeIf { it.length >= 2 }
        }
        return listOfNotNull(
            former.takeIf { it.isNotEmpty() }?.let { DerivedClaim(FORMER_NAME, it.joinToString("、"), "原姓名") },
            birthplace?.let { DerivedClaim("出生地", it, "出生地") },
        )
    }

    private const val DATE = "(\\d{4}\\s*年\\s*\\d{1,2}\\s*月\\s*\\d{1,2}\\s*日|民國\\s*\\d{2,3}\\s*年\\s*\\d{1,2}\\s*月\\s*\\d{1,2}\\s*日)"

    /** Facts certificates state in a sentence rather than as "label: value" (学籍证明: "出生于 2007 年 02 月 16 日"). */
    private val prose = listOf(
        "出生日期" to Regex("出生(?:于|於)\\s*$DATE"),
        "入學年月" to Regex("(?:于|於)\\s*(\\d{4}\\s*年\\s*\\d{1,2}\\s*月)\\s*(?:入学|入學)"),
    )

    private val titleWords = listOf("證明", "证明", "證書", "证书", "謄本", "誊本", "資料", "资料", "通知", "公告", "執照", "执照", "Certificate", "Proof", "Transcript")

    /**
     * The title of a text layer: the first short line naming a kind of document (證明, 證書, 謄本...), else the first
     * short line with letters that is not a "label: value" line.
     */
    fun titleFromText(text: String): String? {
        val candidates = text.lines().map { it.trim() }.filter { l -> l.length in 2..40 && l.count { it.isLetter() } >= 2 && !labelRe.containsMatchIn(l) }
        return candidates.firstOrNull { l -> titleWords.any { l.contains(it, ignoreCase = true) } } ?: candidates.firstOrNull()
    }

    private fun value(v: String): String? = v.trim().replace(Regex("\\s+"), " ").takeIf { it.isNotEmpty() && it.length <= MAX_VALUE }

    private fun unique(list: List<DerivedClaim>): List<DerivedClaim> {
        val seen = HashSet<String>()
        return list.filter { seen.add(it.name) }.take(MAX_FIELDS)
    }

}
