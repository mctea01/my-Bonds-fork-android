package diw.wallet.core.credential

import diw.wallet.core.document.derived.RecordRows
import diw.wallet.core.i18n.ct
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * A claim whose value is a list of records, as a table: [columns] are the keys, [labels] their readable names,
 * [rows] the cells (empty when a row lacks the key). A column with the same value in every row is taken out of the
 * table into [common] (label and value), so a long record stays narrow enough for a phone.
 */
data class ClaimTable(
    val columns: List<String>,
    val labels: List<String>,
    val rows: List<List<String>>,
    val common: List<Pair<String, String>> = emptyList(),
) {
    /** The table as text, one row per line, for places that show text only. */
    fun text(): String = rows.joinToString("\n") { r -> r.filter { it.isNotEmpty() }.joinToString(" ") }
}

/** Reads claims that hold many records (an array of flat objects) as a [ClaimTable]. */
object ClaimTables {
    /**
     * The table of claim [name] with value [v]: an array of objects whose values are text, numbers or booleans, or
     * the record rows that an earlier version wrote as text ([RecordRows.fromText]); null for other values.
     */
    fun of(name: String, v: JsonElement): ClaimTable? {
        val array = when {
            v is JsonArray -> v
            name == RecordRows.CLAIM && v is JsonPrimitive && v.isString -> RecordRows.fromText(v.content) ?: return null
            else -> return null
        }
        if (array.isEmpty()) return null
        val objects = array.map { e ->
            val o = e as? JsonObject ?: return null
            if (o.values.any { it !is JsonPrimitive }) return null
            o
        }
        val keys = LinkedHashSet<String>()
        objects.forEach { o -> o.forEach { (k, x) -> if (x !is JsonNull) keys += k } }
        if (keys.isEmpty()) return null
        val cells = objects.map { o -> keys.map { k -> (o[k] as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content.orEmpty() } }
        // Columns that repeat one value in every row (the document of every crossing) are stated once.
        val keyList = keys.toList()
        val same = if (cells.size < 2) emptySet() else keyList.indices.filter { i ->
            keyList[i] != RecordRows.NO && cells.all { it[i] == cells[0][i] } && cells[0][i].isNotEmpty()
        }.toSet()
        val kept = keyList.indices.filter { it !in same }
        return ClaimTable(
            columns = kept.map { keyList[it] },
            labels = kept.map { label(keyList[it]) },
            rows = cells.map { r -> kept.map { r[it] } },
            common = same.sorted().map { label(keyList[it]) to cells[0][it] },
        )
    }

    /** Readable name of a column. */
    fun label(key: String): String = when (key) {
        RecordRows.NO -> ct("core_row_no")
        RecordRows.DIRECTION -> ct("core_row_direction")
        RecordRows.DATE -> ct("core_row_date")
        RecordRows.DOCUMENT -> ct("core_row_document")
        RecordRows.DOCUMENT_NUMBER -> ct("core_row_document_number")
        RecordRows.PORT -> ct("core_row_port")
        RecordRows.FLIGHT -> ct("core_row_flight")
        RecordRows.EXIT -> ct("core_row_exit")
        RecordRows.ENTRY -> ct("core_row_entry")
        else -> key
    }
}
