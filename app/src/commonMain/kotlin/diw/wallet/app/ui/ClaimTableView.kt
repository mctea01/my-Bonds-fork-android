package diw.wallet.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import diw.wallet.app.res.Res
import diw.wallet.app.res.claim_table_collapse
import diw.wallet.app.res.claim_table_count
import diw.wallet.app.res.claim_table_show_all
import diw.wallet.core.credential.ClaimTable
import diw.wallet.core.credential.ClaimTables
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import org.jetbrains.compose.resources.stringResource

/** Rows shown before the holder asks for all of them. */
private const val FIRST_ROWS = 10

/**
 * A claim that lists many records (an entry and exit record) as a table: the label and the row count, what every
 * row shares, then the rows column by column, scrolling sideways when the columns are wider than the screen. Long
 * tables show their first rows until the person opens all of them.
 */
@Composable
fun ClaimTableView(label: String, table: ClaimTable, modifier: Modifier = Modifier) {
    var all by rememberSaveable(label, table.rows.size) { mutableStateOf(false) }
    val rows = if (all || table.rows.size <= FIRST_ROWS + 2) table.rows else table.rows.take(FIRST_ROWS)
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(stringResource(Res.string.claim_table_count, label, table.rows.size), style = MaterialTheme.typography.bodyMedium)
        table.common.forEach { (k, v) -> LabelValue(k, v, small = true) }
        val stripe = MaterialTheme.colorScheme.surfaceVariant
        Row(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(0.dp),
        ) {
            // Column by column, so every column is as wide as its widest cell and the rows still line up.
            table.labels.forEachIndexed { c, title ->
                Column(Modifier.width(IntrinsicSize.Max)) {
                    Text(
                        title, maxLines = 1, softWrap = false, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.fillMaxWidth().background(stripe).padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                    rows.forEachIndexed { r, row ->
                        Text(
                            row.getOrElse(c) { "" }.ifEmpty { " " }, maxLines = 1, softWrap = false, overflow = TextOverflow.Clip,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.fillMaxWidth().then(if (r % 2 == 1) Modifier.background(stripe.copy(alpha = 0.45f)) else Modifier)
                                .padding(horizontal = 8.dp, vertical = 3.dp),
                        )
                    }
                }
            }
        }
        if (rows.size < table.rows.size || all && table.rows.size > FIRST_ROWS + 2) {
            TextButton(onClick = { all = !all }) {
                Text(if (all) stringResource(Res.string.claim_table_collapse) else stringResource(Res.string.claim_table_show_all, table.rows.size))
            }
        }
    }
}

/**
 * The table of a disclosed claim [name] whose text is [value]: the JSON text of an array of records, or the record
 * rows an earlier version wrote as text; null for other values.
 */
fun claimTableOf(name: String, value: String): ClaimTable? {
    val parsed = if (value.startsWith("[")) runCatching { Json.parseToJsonElement(value) }.getOrNull() else null
    return parsed?.let { ClaimTables.of(name, it) } ?: ClaimTables.of(name, JsonPrimitive(value))
}

/** A disclosed claim as a verifier shows it: a table when the value is a list of records, else the label and the text. */
@Composable
fun DisclosedClaimView(label: String, name: String, value: String) {
    val table = remember(name, value) { claimTableOf(name, value) }
    if (table != null) ClaimTableView(label, table) else LabelValue(label, value)
}
