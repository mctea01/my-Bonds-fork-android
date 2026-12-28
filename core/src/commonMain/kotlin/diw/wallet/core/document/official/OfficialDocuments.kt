package diw.wallet.core.document.official

import diw.wallet.core.document.XmlElement
import diw.wallet.core.document.XmlTree
import diw.wallet.core.i18n.ct
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.OID
import org.multipaz.crypto.X509Cert
import org.multipaz.util.fromBase64

/** One line of an official document: a labelled value, or a paragraph (主旨, 說明 with its numbered items). */
sealed class OfficialEntry {
    data class Field(val label: String, val value: String) : OfficialEntry()

    data class Paragraph(val heading: String?, val text: String?, val items: List<OfficialItem>) : OfficialEntry()
}

/** A numbered item of a paragraph (條列), such as "一、" with its own sub items. */
data class OfficialItem(val number: String?, val text: String?, val items: List<OfficialItem>)

/** A part of the document: the main body, or a nested part such as one co-signing agency (會辦機關). */
data class OfficialSection(val title: String?, val entries: List<OfficialEntry>)

/** A node of the planned approval flow (線上簽核流程), [depth] 0 for the main line, deeper for parallel branches. */
data class OfficialFlowNode(val name: String, val action: String?, val depth: Int)

/** One signing point of an online approval file (簽核點定義): who acted, how, when, what they wrote and on which files. */
data class OfficialStep(
    val point: String?,
    val action: String?,
    val signer: String?,
    val role: String?,
    val time: String?,
    val opinions: List<String>,
    val next: List<String>,
    /** Subject common name of the certificate in the signing point's XMLDSig KeyInfo. */
    val certificate: String?,
    val drafts: List<String>,
    val files: List<String>,
)

/**
 * A Taiwanese official document in XML (文書處理檔案管理手冊 DTD 104 series): 函, 書函, 令, 公告, 簽, 稿, 便簽,
 * 開會通知單, 會勘通知單, 會銜公文會辦單, the online approval file 線上簽核 (.si), the message form 文書訊息表單 (.dm),
 * the exchange form 交換表單 (.sw), the cross-agency consultation form 跨機關陳核會稿交換表單 (.co), and the exchange
 * files: envelope (.en), encrypted exchange form (.esw) and exchange confirmation message ([ExchangeFiles]).
 */
data class OfficialDocument(
    /** The root element, such as 函. */
    val kind: String,
    /** The category code the document states (函類別 書函, 令類別 獎懲令), else null. */
    val category: String?,
    /** What a reader sees on top: the issuing agency and the document type. */
    val title: String,
    /** The subject (主旨 or 事由), when there is one. */
    val subject: String?,
    val sections: List<OfficialSection>,
    val flow: List<OfficialFlowNode> = emptyList(),
    val steps: List<OfficialStep> = emptyList(),
    /**
     * The 受文者 names nobody: it refers to the exchange form (交換表) that lists the recipients, or only says to send
     * the document to whoever it is addressed to (如正副本行文單位).
     */
    val recipientsByForm: Boolean = false,
    /** The code of a message form (文書訊息代碼, 1 to 6): what became of the document it is about, see [OfficialMessage]. */
    val message: OfficialMessage? = null,
    /** The 附件 line names a place to download attachments from (a web address, or the code a download page asks for). */
    val attachmentsElsewhere: Boolean = false,
)

/** What a message form (文書訊息表單, .dm) says about the document it travels with (規範附錄 6 表 6-16). */
enum class OfficialMessage(val code: String, val title: String) {
    BODY_CORRECTED("1", "文書本文修正重發"),
    ATTACHMENTS_CORRECTED("2", "附件修正重發"),
    BOTH_CORRECTED("3", "本文附件修正重發"),
    SENT_BY_MISTAKE("4", "錯發"),
    TEST("5", "測試"),
    RESENT_UNCHANGED("6", "本文附件未修正重發"),
    ;

    /** A new version was sent, so an earlier copy of the document no longer stands. */
    val replacesEarlier: Boolean get() = this == BODY_CORRECTED || this == ATTACHMENTS_CORRECTED || this == BOTH_CORRECTED

    companion object {
        /** The message of a 文書訊息代碼 element; the DTD gives an absent code the value 1. */
        fun of(e: XmlElement): OfficialMessage? {
            val code = e.attributes["代碼"]?.trim() ?: return BODY_CORRECTED
            return entries.firstOrNull { it.code == code }
        }
    }
}

/** Reads official documents from XML into what a person reads, never showing the XML itself. */
object OfficialDocuments {
    /** Root elements of the DTD 104 series and the forms that travel with them. */
    val KINDS = setOf(
        "函", "書函", "令", "公告", "簽", "稿", "便簽", "開會通知單", "會勘通知單", "會銜公文會辦單", "公文會辦單", "簽稿會核單",
        "線上簽核", "文書訊息表單", "交換表單", "跨機關陳核會稿交換表單",
    ) + ExchangeFiles.ROOTS

    /** Documents sent to others through the document exchange. */
    val SENT_KINDS = setOf("函", "書函", "令", "公告", "開會通知單", "會勘通知單")

    private val dtd = Regex("(^|/)104_[A-Za-z0-9_-]+(_utf8)?\\.dtd$", RegexOption.IGNORE_CASE)

    /** File name extensions the official document exchange uses. */
    val EXTENSIONS = setOf("di", "si", "sw", "co", "dm", "en", "esw")

    /** The element naming the one PDF that holds the document and its attachments. */
    internal const val MERGED_FILE = "內含本文與附件之可攜式文件檔名"

    /** The document in [bytes], or null when it is not XML or not an official document. */
    fun parse(bytes: ByteArray): OfficialDocument? {
        val doc = XmlTree.parse(bytes) ?: return null
        val known = doc.root.name in KINDS || doc.systemId?.let { dtd.containsMatchIn(it.trim()) } == true
        return if (known) read(doc.root) else null
    }

    /** The sender and number (發文字號) that identify a sent document, the same for every version sent again; null without a number. */
    fun numberOf(bytes: ByteArray): Pair<String, String>? {
        val root = XmlTree.parse(bytes)?.root ?: return null
        val number = root.child("發文字號")?.let { numberText(it) }?.trim()?.ifEmpty { null } ?: return null
        val sender = root.child("發文機關")?.let { e -> e.child("機關代碼")?.text?.ifBlank { null } ?: e.deepText() }.orEmpty()
        return sender to number
    }

    /** The document whose root element is [root]. */
    fun read(root: XmlElement): OfficialDocument {
        if (root.name == "線上簽核") return approval(root)
        if (root.name == "交換表單") return roster(root)
        if (root.name in ExchangeFiles.ROOTS) return ExchangeFiles.read(root)
        val category = root.children.firstOrNull { it.name.endsWith("類別") }?.let { code(it) }
        val agency = root.all("發文機關").mapNotNull { e -> (e.child("全銜") ?: e.child("單位名"))?.text?.ifBlank { null } }
            .ifEmpty { listOfNotNull(root.child("全銜")?.text?.ifBlank { null }) }
        val kindName = category?.takeIf { it != root.name && it.isNotBlank() } ?: root.name
        val title = (agency.joinToString("、") + " " + kindName).trim()
        val subject = (root.child("主旨") ?: root.children.firstOrNull { it.name.endsWith("事由") })?.let { paragraphText(it) }
        val sections = ArrayList<OfficialSection>()
        val main = ArrayList<OfficialEntry>()
        // An XAdES or XMLDSig signature added to the document is checked and shown as a signature, not as content.
        readInto(root, main, sections, skip = { it.name.endsWith("類別") || it.name == "Signature" })
        sections.add(0, OfficialSection(null, main))
        return OfficialDocument(
            root.name, category, title, subject, sections.filter { it.entries.isNotEmpty() },
            recipientsByForm = root.child("受文者")?.let { namesNobody(it) } == true,
            message = root.takeIf { it.name == "文書訊息表單" }?.child("文書訊息代碼")?.let { OfficialMessage.of(it) },
            attachmentsElsewhere = root.child("附件")?.child("文字")?.deepText()?.let { t -> elsewhere.containsMatchIn(t) } == true,
        )
    }

    /**
     * An instruction in place of a recipient: "as the original and copy addressees" in the wordings in use, such as
     * 如正副本行文單位, 如正、副本, 如行文單位 or 詳如正本及副本受文者. The whole text has to be made of these words.
     */
    private val instruction = Regex("(詳如|詳見|如|詳|同|見|依)(?=.*(正本|副本|行文|受文))(正本副本|正副本|正本|副本)?(行文|受文)?(單位|機關|機構|對象|者|欄|表|名單|清單)*(所列|所示)?")
    private val connectives = Regex("[\\s、，,.．。：:（）()及與和暨]+")

    /** Whether [recipient] (受文者) refers to other lists instead of naming a party, see [OfficialDocument.recipientsByForm]. */
    internal fun namesNobody(recipient: XmlElement): Boolean {
        if (recipient.child("交換表") != null) return true
        val names = recipient.children.filter { it.name in partyNames }.mapNotNull { it.text.ifBlank { null } }
            .ifEmpty { listOfNotNull(recipient.deepText().ifBlank { null }) }
        return names.isNotEmpty() && names.all { instruction.matches(it.replace(connectives, "")) }
    }

    // ---------------------------------------------------------------- general documents

    private fun readInto(e: XmlElement, out: MutableList<OfficialEntry>, sections: MutableList<OfficialSection>, skip: (XmlElement) -> Boolean = { false }) {
        for (c in e.children) {
            if (skip(c)) continue
            entry(c, out, sections)
        }
    }

    private val elsewhere = Regex("https?://|www\\.|識別碼|下載區", RegexOption.IGNORE_CASE)

    private val partyLeaves = setOf("全銜", "機關代碼", "單位代碼")

    /** Elements naming the parties of a document, each party a name followed by what belongs to it. */
    private val partyElements = setOf("發文機關", "受文者", "正本", "副本", "主持人", "出席者", "列席者")
    private val partyNames = setOf("全銜", "單位名", "姓名", "總稱")
    private val partyParts = partyNames + setOf("職稱", "機關代碼", "單位代碼", "含附件", MERGED_FILE)
    private val personLeaves = setOf("姓名", "職稱", "電話", "單位", "單位名")

    private fun entry(c: XmlElement, out: MutableList<OfficialEntry>, sections: MutableList<OfficialSection>) {
        val names = c.children.map { it.name }.toSet()
        when {
            c.name == "文書訊息代碼" -> {
                val m = OfficialMessage.of(c)
                field(out, label(c.name), m?.let { "${it.title}（代碼 ${it.code}）" } ?: "代碼 ${code(c)}")
            }
            c.name == "受文者" && names == setOf("交換表") ->
                field(out, label(c.name), c.deepText().ifBlank { ct("core_official_recipients_in_form") })
            // The file names are entity references, listed with the container.
            c.name == "附件" && names == setOf("文字", "附件檔名") -> field(out, label(c.name), c.child("文字")?.deepText().orEmpty())
            c.name in partyElements && names.all { it in partyParts } && names.any { it in partyNames } -> parties(c, out)
            c.name == "段落" -> paragraph(c)?.let(out::add)
            c.name == "條列" -> item(c).let { out.add(OfficialEntry.Paragraph(null, null, listOf(it))) }
            c.name == "主旨" || c.name.endsWith("事由") ->
                paragraphText(c)?.let { out.add(OfficialEntry.Paragraph(c.name + "：", it, items(c))) }
            names.isNotEmpty() && names.all { it == "段落" } -> c.children.mapNotNull { paragraph(it) }.forEach(out::add)
            "年月日" in names || "時分" in names -> dateText(c)?.let { field(out, c.name, it) }
            c.name.endsWith("字號") || c.name == "文號" || "文號" in names -> numberText(c)?.let { field(out, label(c.name), it) }
            c.name == "密等及解密條件或保密期限" -> c.children.mapNotNull { it.deepText().ifBlank { null } ?: code(it) }
                .takeIf { it.isNotEmpty() }?.let { field(out, "密等", it.joinToString("，")) }
            c.name == "聯絡方式" -> contact(c.text)?.let { (l, v) -> field(out, l, v) }
            names.isNotEmpty() && names.all { it in partyLeaves } -> {
                val parties = c.all("全銜").mapNotNull { it.text.ifBlank { null } }
                if (parties.isNotEmpty()) field(out, label(c.name), parties.joinToString("、"))
                else c.child("機關代碼")?.text?.ifBlank { null }?.let { field(out, label(c.name) + "代碼", it) }
            }
            names.isNotEmpty() && names.all { it in personLeaves } -> person(c)?.let { field(out, label(c.name), it) }
            names == setOf("文字") -> paragraphText(c)?.let { field(out, label(c.name), it) }
            names.isEmpty() -> {
                val v = c.text.ifBlank { null } ?: code(c)?.let { codeText(c.name, it) }
                v?.let { field(out, label(c.name), it) }
            }
            names.size == 1 && c.children.size == 1 && c.children[0].children.isEmpty() -> {
                val inner = c.children[0]
                (inner.text.ifBlank { null } ?: code(inner)?.let { codeText(inner.name, it) })?.let { field(out, label(c.name), it) }
            }
            else -> {
                val title = c.child("全銜")?.text?.ifBlank { null }?.let { "${label(c.name)}：$it" } ?: label(c.name)
                val inner = ArrayList<OfficialEntry>()
                readInto(c, inner, sections, skip = { it.name == "全銜" && c.child("全銜") === it })
                if (inner.isNotEmpty()) sections.add(OfficialSection(title, inner))
            }
        }
    }

    private fun field(out: MutableList<OfficialEntry>, label: String, value: String) {
        val v = value.trim()
        if (v.isNotEmpty()) out.add(OfficialEntry.Field(label, v))
    }

    private val labels = mapOf(
        "年月日" to "日期",
        "全銜" to "機關",
        "決行" to "決行人",
        "審核" to "審核人",
        "承辦" to "承辦人",
        "會辦" to "會辦人",
        "聯絡人及電話" to "聯絡人",
        "收發處理本別" to "本別",
        "文書訊息代碼" to "訊息代碼",
    )

    private fun label(name: String): String = labels[name] ?: name

    private fun code(e: XmlElement): String? = e.attributes["代碼"]?.trim()?.ifEmpty { null }

    /** Codes whose meaning the DTD fixes; others are shown as written. */
    private fun codeText(name: String, code: String): String = when (name) {
        "會陳狀態" -> when (code) {
            "1" -> "外陳"
            "2" -> "外會"
            "3" -> "回文"
            "4" -> "退文"
            else -> code
        }
        else -> code
    }

    private fun contact(text: String): Pair<String, String>? {
        val t = text.trim()
        val i = t.indexOfFirst { it == '：' || it == ':' }
        if (i <= 0) return t.ifEmpty { null }?.let { "聯絡方式" to it }
        val v = t.substring(i + 1).trim()
        return if (v.isEmpty()) null else t.substring(0, i).trim() to v
    }

    private val courtesy = setOf("君", "先生", "女士", "小姐")

    /** The parties of [e] on one line, each with its title and whether it gets the attachments (含附件 or 不含附件, as written). */
    private fun parties(e: XmlElement, out: MutableList<OfficialEntry>) {
        val list = ArrayList<String>()
        val merged = ArrayList<String>()
        for (c in e.children) {
            val text = c.text.trim().ifEmpty { null } ?: continue
            when (c.name) {
                in partyNames -> list.add(text)
                "職稱" -> if (list.isNotEmpty()) list[list.lastIndex] = if (text in courtesy) list.last() + text else text + " " + list.last()
                "含附件" -> if (list.isNotEmpty()) list[list.lastIndex] = list.last() + "（$text）"
                MERGED_FILE -> merged.add(text)
            }
        }
        if (list.isEmpty()) e.child("機關代碼")?.let { field(out, label(e.name) + "代碼", it.text) }
        else field(out, label(e.name), list.joinToString("、"))
        merged.forEach { field(out, MERGED_FILE, it) }
    }

    private fun person(e: XmlElement): String? {
        val parts = listOf("單位", "單位名", "職稱", "姓名").mapNotNull { e.child(it)?.text?.ifBlank { null } }
        val phone = e.child("電話")?.text?.ifBlank { null }
        val base = parts.joinToString(" ")
        return when {
            base.isEmpty() && phone == null -> null
            phone == null -> base
            base.isEmpty() -> phone
            else -> "$base（$phone）"
        }
    }

    private fun dateText(e: XmlElement): String? {
        val date = e.child("年月日")?.text?.ifBlank { null }
        val week = e.child("星期")?.text?.ifBlank { null }?.let { "（星期$it）" }
        val time = e.child("時分")?.text?.ifBlank { null }
        val text = listOfNotNull(date?.let { it + (week ?: "") } ?: week, time).joinToString(" ")
        return text.ifBlank { null }
    }

    /** "檔管字第1100000001號"; a number of a 簽 without its word is "1100000001"; a number written as one text (文字) is that text. */
    internal fun numberText(e: XmlElement): String? {
        val n = if (e.name == "文號") e else e.child("文號") ?: e.descendants("文號").firstOrNull()
        val year = n?.child("年度")?.text.orEmpty()
        val serial = n?.child("流水號")?.text.orEmpty()
        val branch = n?.child("支號")?.text.orEmpty()
        val word = e.child("字")?.text.orEmpty()
        if (year.isBlank() && serial.isBlank()) return e.child("文字")?.deepText()?.ifBlank { null }
        val number = year + serial + if (branch.isNotBlank()) "-$branch" else ""
        return if (word.isBlank()) number else "${word}字第${number}號"
    }

    private fun paragraphText(e: XmlElement): String? =
        e.all("文字").map { it.deepText() }.filter { it.isNotBlank() }.joinToString("\n").ifBlank { null }
            ?: e.text.ifBlank { null }

    private fun items(e: XmlElement): List<OfficialItem> = e.all("條列").map(::item)

    private fun item(e: XmlElement): OfficialItem =
        OfficialItem(e.attributes["序號"]?.ifBlank { null }, paragraphText(e), items(e))

    private fun paragraph(e: XmlElement): OfficialEntry.Paragraph? {
        val heading = e.attributes["段名"]?.takeIf { it.isNotBlank() && it.any { ch -> ch != '　' && !ch.isWhitespace() } }
        val text = paragraphText(e)
        val items = items(e).filter { hasContent(it) }
        if (text == null && items.isEmpty()) return null
        return OfficialEntry.Paragraph(heading, text, items)
    }

    private fun hasContent(i: OfficialItem): Boolean = i.text != null || i.items.any(::hasContent)

    // ---------------------------------------------------------------- 交換表單 (.sw)

    /**
     * The exchange form lists receivers one after another: an agency or company (全銜), a unit (單位名) or a person
     * (姓名), then what belongs to it (codes, 含附件 or 不含附件, 本別); one line per receiver.
     */
    private fun roster(root: XmlElement): OfficialDocument {
        val rows = ArrayList<OfficialEntry>()
        var name: String? = null
        var codes = ArrayList<String>()
        var copy: String? = null
        var attachments: String? = null
        var merged: String? = null
        fun flush() {
            val n = name ?: return
            val code = codes.filter { it.isNotBlank() }.joinToString(" ")
            rows.add(OfficialEntry.Field(copy ?: "受文者", (if (code.isEmpty()) n else "$n（$code）") + (attachments?.let { "，$it" } ?: "")))
            field(rows, MERGED_FILE, merged.orEmpty())
            name = null; codes = ArrayList(); copy = null; attachments = null; merged = null
        }
        for (c in root.children) {
            when (c.name) {
                in partyNames -> { flush(); name = c.text.ifBlank { null } }
                "職稱" -> name = name?.let { n -> c.text.ifBlank { null }?.let { if (it in courtesy) n + it else "$it $n" } ?: n }
                "機關代碼", "單位代碼" -> codes.add(c.text)
                "含附件" -> attachments = c.text.ifBlank { null }
                MERGED_FILE -> merged = c.text.ifBlank { null }
                "本別" -> copy = c.children.firstNotNullOfOrNull { code(it) } ?: c.deepText().ifBlank { null }
                else -> { flush(); entry(c, rows, ArrayList()) }
            }
        }
        flush()
        return OfficialDocument(root.name, null, "交換表單", null, listOf(OfficialSection("發送對象", rows)))
    }

    // ---------------------------------------------------------------- 線上簽核 (.si)

    private fun approval(root: XmlElement): OfficialDocument {
        val flow = ArrayList<OfficialFlowNode>()
        fun walk(e: XmlElement, depth: Int) {
            for (c in e.children) {
                when (c.name) {
                    "簽核流程" -> {
                        flow.add(OfficialFlowNode(flowName(c.attributes["Id"]), c.attributes["異動別"], depth))
                        walk(c, depth + 1)
                    }
                    "分會點" -> walk(c, depth)
                }
            }
        }
        root.child("線上簽核流程")?.let { walk(it, 0) }
        val steps = root.descendants("簽核點定義").map(::step)
        val files = LinkedHashSet<String>()
        steps.forEach { files.addAll(it.files) }
        val entries = ArrayList<OfficialEntry>()
        root.attributes["Id"]?.let { entries.add(OfficialEntry.Field("簽核編號", it.removePrefix("sign_"))) }
        entries.add(OfficialEntry.Field("簽核點", steps.size.toString()))
        if (files.isNotEmpty()) entries.add(OfficialEntry.Field("簽核檔案", files.joinToString("\n")))
        // An approval file has no subject; the opinions belong to their signing points.
        return OfficialDocument(root.name, null, "線上簽核", null, listOf(OfficialSection(null, entries)), flow, steps)
    }

    private fun flowName(id: String?): String = id?.replace(Regex("^(FLOW_)+"), "")?.ifBlank { null } ?: "簽核點"

    private fun step(point: XmlElement): OfficialStep {
        val info = point.descendants("異動資訊").firstOrNull()
        val signer = info?.child("簽核人員")
        val opinions = info?.all("簽核意見")?.mapNotNull { it.deepText().ifBlank { null } }.orEmpty()
        val next = info?.child("次位簽核人員")?.all("簽核人員")?.mapNotNull { person(it) }.orEmpty()
        val cert = point.descendants("X509Certificate").firstOrNull()?.text?.let(::certificateName)
        val folder = point.descendants("簽核文件夾").lastOrNull()
        val drafts = folder?.descendants("文稿")?.mapNotNull { d ->
            val name = d.child("名稱")?.text?.ifBlank { null }
            val type = d.child("文稿類型")?.text?.ifBlank { null } ?: d.attributes["類型"]
            listOfNotNull(name, type?.let { "（$it）" }).joinToString("").ifBlank { null }
        }.orEmpty()
        val files = folder?.descendants("電子檔案資訊")?.mapNotNull { f ->
            val name = f.child("檔案名稱")?.text?.ifBlank { null } ?: return@mapNotNull null
            val size = f.child("檔案大小")?.text?.toLongOrNull()
            if (size != null) "$name（$size 位元組）" else name
        }.orEmpty()
        return OfficialStep(
            point = point.attributes["Id"]?.removePrefix("Sign_")?.replace(Regex("^(FLOW_)+"), ""),
            action = info?.child("異動別")?.text?.ifBlank { null },
            signer = signer?.let { person(it) },
            role = signer?.child("角色")?.text?.ifBlank { null },
            time = info?.child("簽章時間")?.text?.let(::rocTime),
            opinions = opinions,
            next = next,
            certificate = cert,
            drafts = drafts,
            files = files,
        )
    }

    /** "10406111823" (ROC year, month, day, hour, minute; seconds optional) reads "民國104年06月11日 18:23". */
    fun rocTime(raw: String): String {
        val t = raw.trim()
        val m = Regex("^(\\d{2,3})(\\d{2})(\\d{2})(\\d{2})(\\d{2})(\\d{2})?$").find(t) ?: return t
        val g = m.groupValues
        val seconds = if (g[6].isNotEmpty()) ":" + g[6] else ""
        return "民國${g[1].trimStart('0')}年${g[2]}月${g[3]}日 ${g[4]}:${g[5]}$seconds"
    }

    private fun certificateName(b64: String): String? = runCatching {
        val der = b64.filterNot { it.isWhitespace() }.fromBase64()
        val cert = X509Cert(ByteString(der))
        cert.subject.components[OID.COMMON_NAME.oid]?.value ?: cert.subject.name
    }.getOrNull()
}
