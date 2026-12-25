package diw.wallet.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import diw.wallet.app.FilesModel
import diw.wallet.app.IssuerChoice
import diw.wallet.app.WalletModel
import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.document.derived.IdentityBundle
import org.jetbrains.compose.resources.stringResource

/**
 * Making an identity bundle: its own credential, based on the holder's personal information (as the Bonds national
 * ID card is), never on one document. The holder states who they are (prefilled from the national ID card and the
 * settings), the wallet lists every source that names them (held credentials, signed files, unsigned files), the
 * holder adds sources and picks the claims, and each claim shows the source it comes from and that source's trust.
 */
@Composable
fun IdentityBundleScreen(model: WalletModel) {
    val busy by model.files.busy.collectAsState()
    val error by model.files.error.collectAsState()
    val initial = remember { model.files.bundlePerson() }
    var name by remember { mutableStateOf(initial.name) }
    var birth by remember { mutableStateOf(initial.birthDate) }
    var numbers by remember { mutableStateOf(initial.numbers) }
    // The personal information the list was read for; reading again is asked for with a button.
    var person by remember { mutableStateOf(initial) }
    var sources by remember { mutableStateOf<List<IdentityBundle.Source>?>(null) }
    var confirmed by remember { mutableStateOf(emptySet<String>()) }
    var included by remember { mutableStateOf(emptySet<String>()) }
    var chosen by remember { mutableStateOf(emptySet<String>()) }
    // Values of a claim of several values the holder ticked off, and opt-in values (social insurance numbers,
    // expired documents) the holder ticked on, by IdentityBundle.valueKeys.
    var droppedValues by remember { mutableStateOf(emptySet<String>()) }
    var optedIn by remember { mutableStateOf(emptySet<String>()) }
    var validDays by remember { mutableStateOf<Int?>(null) }
    LaunchedEffect(person) {
        sources = null
        sources = model.files.bundleSources(person.source())
    }
    val base = remember(person) { person.source() }
    val candidates = remember(sources, confirmed, base) { sources?.let { IdentityBundle.link(base, it, confirmed) }.orEmpty() }
    val used = candidates.filter { it.source.id in included && it.usable }
    val merged = remember(used) { IdentityBundle.merge(emptyList(), used) }
    val trust = remember(merged) { IdentityBundle.fieldTrust(merged).associateBy { it.name } }
    val dropped = remember(merged, droppedValues, optedIn) { (IdentityBundle.optInKeys(merged) - optedIn) + droppedValues }
    ScreenColumn(spacing = 10.dp) {
        Text(stringResource(Res.string.bundle_intro), style = MaterialTheme.typography.bodyMedium)

        SectionTitle(stringResource(Res.string.bundle_step_person))
        Text(stringResource(Res.string.bundle_person_text), style = MaterialTheme.typography.bodySmall)
        OutlinedTextField(value = name, onValueChange = { name = it.take(80) }, label = { Text(stringResource(Res.string.bundle_person_name)) }, singleLine = true)
        OutlinedTextField(value = birth, onValueChange = { birth = it.take(20) }, label = { Text(stringResource(Res.string.bundle_person_birth)) }, singleLine = true)
        OutlinedTextField(value = numbers, onValueChange = { numbers = it.take(200) }, label = { Text(stringResource(Res.string.bundle_person_numbers)) }, singleLine = true)
        val stated = FilesModel.BundlePerson(name.trim(), birth.trim(), numbers.trim())
        if (stated != person) {
            OutlinedButton(onClick = { person = stated; included = emptySet(); confirmed = emptySet(); chosen = emptySet(); droppedValues = emptySet(); optedIn = emptySet() }, enabled = busy == null) {
                Text(stringResource(Res.string.bundle_person_apply))
            }
        }
        if (base.numbers.isEmpty() && (base.names.isEmpty() || base.birthDate == null)) {
            Text(stringResource(Res.string.bundle_person_missing), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }

        SectionTitle(stringResource(Res.string.bundle_step_sources))
        Text(stringResource(Res.string.bundle_sources_text), style = MaterialTheme.typography.bodySmall)
        when {
            sources == null -> Text(stringResource(Res.string.bundle_reading), style = MaterialTheme.typography.bodySmall)
            candidates.isEmpty() -> Text(stringResource(Res.string.bundle_none), style = MaterialTheme.typography.bodySmall)
        }
        candidates.forEach { c ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = c.source.id in included && c.usable,
                    onCheckedChange = { on ->
                        included = if (on) included + c.source.id else included - c.source.id
                        if (on) chosen = chosen + c.source.claims.map { it.name }
                    },
                    enabled = c.usable,
                )
                Column(Modifier.weight(1f)) {
                    Text(c.source.title, style = MaterialTheme.typography.bodyMedium)
                    Text(stringResource(Res.string.bundle_source_kind, c.source.kind.label, c.source.origin.label), style = MaterialTheme.typography.bodySmall)
                    val how = when (c.status) {
                        IdentityBundle.LinkStatus.LINKED -> c.via?.let { stringResource(Res.string.bundle_via, IdentityBundle.labelOf(it)) }
                        IdentityBundle.LinkStatus.BIRTH_DATE_DIFFERS -> stringResource(Res.string.bundle_birth_differs)
                        IdentityBundle.LinkStatus.NEEDS_CONFIRMATION -> stringResource(Res.string.bundle_confirm_text)
                    }
                    how?.let {
                        Text(it, style = MaterialTheme.typography.bodySmall,
                            color = if (c.status == IdentityBundle.LinkStatus.BIRTH_DATE_DIFFERS) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    val tier = c.source.trustTier
                    when {
                        c.source.endorsed && tier != null -> Text(stringResource(Res.string.bundle_endorsed, tier), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                        tier != null -> Text(stringResource(Res.string.bundle_tier_only, tier), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        else -> Text(stringResource(Res.string.bundle_unendorsed), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (c.source.claims.isNotEmpty()) Text(c.source.claims.map { DerivedCredentials.labelOf(it) }.distinct().joinToString(stringResource(Res.string.sep_list)), style = MaterialTheme.typography.bodySmall)
                    if (c.status == IdentityBundle.LinkStatus.NEEDS_CONFIRMATION) {
                        TextButton(onClick = { confirmed = confirmed + c.source.id }) { Text(stringResource(Res.string.bundle_confirm)) }
                    }
                }
            }
        }

        SectionTitle(stringResource(Res.string.bundle_step_fields))
        if (merged.claims.isEmpty()) Text(stringResource(Res.string.bundle_no_fields), style = MaterialTheme.typography.bodySmall)
        if (merged.claims.any { it.name in IdentityBundle.MULTI }) Text(stringResource(Res.string.bundle_multi_note), style = MaterialTheme.typography.bodySmall)
        if (merged.claims.any { it.name in IdentityBundle.NUMBERS }) Text(stringResource(Res.string.bundle_optin_note), style = MaterialTheme.typography.bodySmall)
        merged.claims.forEach { c ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = c.name in chosen, onCheckedChange = { on -> chosen = if (on) chosen + c.name else chosen - c.name })
                Column(Modifier.weight(1f)) {
                    Text(DerivedCredentials.labelOf(c), style = MaterialTheme.typography.bodyMedium)
                    val values = IdentityBundle.valuesOf(c)
                    val valueSources = trust[c.name]?.values.orEmpty()
                    if (c.name in IdentityBundle.MULTI && valueSources.size == values.size) {
                        // Each value with the source it came from, the most trusted first; names and places with their
                        // script. A value can be ticked off, and an opt-in value (a social insurance number, an expired
                        // document) is off until ticked.
                        val keys = IdentityBundle.valueKeys(c)
                        val optIn = IdentityBundle.optIn(c)
                        values.forEachIndexed { i, v ->
                            val s = valueSources[i]
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = keys[i] !in dropped, onCheckedChange = { on ->
                                    if (optIn[i]) optedIn = if (on) optedIn + keys[i] else optedIn - keys[i]
                                    else droppedValues = if (on) droppedValues - keys[i] else droppedValues + keys[i]
                                })
                                Text(
                                    if (c.name in IdentityBundle.SCRIPTED) stringResource(Res.string.bundle_value_line, v, IdentityBundle.scriptOf(v).label) else v,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            Text(
                                stringResource(Res.string.bundle_field_source, s.title, s.origin.label, s.trustTier ?: stringResource(Res.string.bundle_no_tier)),
                                style = MaterialTheme.typography.labelSmall,
                                color = if (s.endorsed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    } else Text(c.value, style = MaterialTheme.typography.bodySmall)
                    trust[c.name]?.takeIf { c.name !in IdentityBundle.MULTI || valueSources.size != values.size }?.let { t ->
                        Text(
                            stringResource(Res.string.bundle_field_source, t.source.title, t.origin.label, t.trustTier ?: stringResource(Res.string.bundle_no_tier)),
                            style = MaterialTheme.typography.labelSmall,
                            color = if (t.source.endorsed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    // Other sources that give the same value confirm the claim; its trust stays the source's above.
                    trust[c.name]?.takeIf { it.alsoFrom.isNotEmpty() }?.let { t ->
                        val noTier = stringResource(Res.string.bundle_no_tier)
                        val items = t.alsoFrom.map { o -> stringResource(Res.string.bundle_also_item, o.title, o.trustTier ?: noTier) }
                        Text(stringResource(Res.string.bundle_field_also, t.alsoFrom.size, items.joinToString(stringResource(Res.string.sep_list))),
                            style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        merged.conflicts.forEach { x ->
            Text(stringResource(Res.string.bundle_conflict, IdentityBundle.labelOf(x.name), x.otherSource.title, x.other, x.kept),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
        if (used.isNotEmpty()) Text(stringResource(Res.string.bundle_weakest), style = MaterialTheme.typography.bodySmall)

        SectionTitle(stringResource(Res.string.bundle_step_validity))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf<Pair<Int?, String>>(null to stringResource(Res.string.derive_unlimited), 365 to stringResource(Res.string.derive_one_year), 1825 to stringResource(Res.string.derive_five_years)).forEach { (d, t) ->
                FilterChip(selected = validDays == d, onClick = { validDays = d }, label = { Text(t) })
            }
        }
        SectionTitle(stringResource(Res.string.bundle_step_issuer))
        var issuer by remember { mutableStateOf<IssuerChoice?>(IssuerChoice.Wallet) }
        IssuerKeyPicker(model) { issuer = it }
        FilesBusyLine(model, busy, error)
        // A CSC service chosen as the issuer key asks for its PIN, OTP or browser sign-in here.
        CscPromptPanel(model)
        val names = merged.claims.map { it.name }.filter { it in chosen }.toSet()
        Button(
            onClick = { model.files.issueIdentityBundle(person, used, names, validDays, issuer ?: IssuerChoice.Wallet, dropped) },
            enabled = busy == null && names.isNotEmpty() && stated == person && issuer != null,
        ) { Text(stringResource(Res.string.bundle_make)) }
    }
}
