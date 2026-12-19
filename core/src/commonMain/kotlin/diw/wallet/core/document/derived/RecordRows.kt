package diw.wallet.core.document.derived

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * The rows of a record with many entries, carried as one claim whose value is an array with one object per row, so
 * that a verifier reads each movement without parsing text and the wallet shows them as a table. The keys are the
 * same for every record kind; a row has only the keys its record prints. Values stay in the document's language.
 *
 * Credentials derived before rows were structured carry the same claim as text ("1. 入境 2026-08-27 福州机场 MF880；
 * 2. ..." for mainland China, "1. 出境 2030-03-01，入境 無；..." for Taiwan); [fromText] reads those back into rows.
 */
object RecordRows {
    const val CLAIM = "entryExitRecords"

    /** Row number as printed; 1 is the latest. */
    const val NO = "no"
    /** 入境 or 出境 (mainland China record). */
    const val DIRECTION = "direction"
    const val DATE = "date"
    /** Name and number of the document used for the crossing (mainland China record). */
    const val DOCUMENT = "document"
    const val DOCUMENT_NUMBER = "documentNumber"
    /** Port of entry or exit (mainland China record). */
    const val PORT = "port"
    /** Flight number; absent for crossings by land or sea (mainland China record). */
    const val FLIGHT = "flight"
    /** Departure and return date of one trip (Taiwan certificate). */
    const val EXIT = "exit"
    const val ENTRY = "entry"

    private val mainlandRow = Regex("^(\\d{1,3})\\.\\s*(入境|出境)\\s+(\\d{4}-\\d{2}-\\d{2})(?:\\s+(.*))?$")
    private val taiwanRow = Regex("^(\\d{1,3})\\.\\s*出境\\s*(\\S+?)\\s*[，,]\\s*入境\\s*(\\S+)$")
    private val flight = Regex("^[A-Z0-9]{2}\\d{1,5}[A-Z]?$")

    /**
     * The rows of a record claim written as text by an earlier version; null when [text] is not such a list (every
     * part must read as a row).
     */
    fun fromText(text: String): JsonArray? {
        val parts = text.split('；').map { it.trim() }.filter { it.isNotEmpty() }
        if (parts.isEmpty()) return null
        val rows = parts.map { p ->
            mainlandRow.matchEntire(p)?.let { m ->
                val rest = m.groupValues[4].trim().split(Regex("\\s+")).filter { it.isNotEmpty() }.toMutableList()
                val flightNo = rest.lastOrNull()?.takeIf { flight.matches(it) && it.any { c -> c.isLetter() } }?.also { rest.removeAt(rest.lastIndex) }
                buildJsonObject {
                    put(NO, m.groupValues[1].toInt())
                    put(DIRECTION, m.groupValues[2])
                    put(DATE, m.groupValues[3])
                    rest.joinToString(" ").takeIf { it.isNotEmpty() }?.let { put(PORT, it) }
                    flightNo?.let { put(FLIGHT, it) }
                }
            } ?: taiwanRow.matchEntire(p)?.let { m ->
                buildJsonObject {
                    put(NO, m.groupValues[1].toInt())
                    m.groupValues[2].takeIf { it != "無" }?.let { put(EXIT, it) }
                    m.groupValues[3].takeIf { it != "無" }?.let { put(ENTRY, it) }
                }
            } ?: return null
        }
        return JsonArray(rows)
    }
}
