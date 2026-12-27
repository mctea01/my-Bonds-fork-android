package diw.wallet.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import diw.wallet.app.CredentialDetails
import diw.wallet.app.WalletModel
import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.oid4vci.CredentialConfiguration
import diw.wallet.core.oid4vci.KeyAlgorithmChoice
import diw.wallet.core.oid4vci.KeyAlgorithmOptions
import org.jetbrains.compose.resources.stringResource

/** Algorithms of one offered credential that this device can make keys for, the default first. */
fun WalletModel.selectableAlgorithms(options: KeyAlgorithmOptions): List<KeyAlgorithm> = options.usable.filter { backendFor(it) != null }

/** One line under an offered credential when there is a choice to make, or nothing the wallet can use. */
@Composable
fun KeyAlgorithmHint(model: WalletModel, options: KeyAlgorithmOptions, chosen: Set<KeyAlgorithm>) {
    val selectable = model.selectableAlgorithms(options)
    val separator = stringResource(Res.string.sep_list)
    when {
        options.choice == KeyAlgorithmChoice.NO_KEY -> return
        selectable.isEmpty() -> Text(
            stringResource(Res.string.flow_alg_none, options.listed.joinToString(separator) { CredentialDetails.algorithmName(it) }),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
        )
        selectable.size < 2 -> return
        chosen == setOf(selectable.first()) -> Text(
            stringResource(Res.string.flow_alg_hint, selectable.first().jose, (selectable - selectable.first()).joinToString(separator) { it.jose }),
            style = MaterialTheme.typography.bodySmall,
        )
        else -> Text(
            stringResource(Res.string.flow_alg_chosen, selectable.filter { it in chosen }.joinToString(separator) { it.jose }),
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

/** Technical details of an offered credential, with its algorithms; [onChoose] gets the device key algorithms to use. */
@Composable
fun OfferedCredentialDetails(
    model: WalletModel,
    config: CredentialConfiguration,
    options: KeyAlgorithmOptions,
    chosen: Set<KeyAlgorithm>,
    onChoose: (Set<KeyAlgorithm>) -> Unit,
) {
    val separator = stringResource(Res.string.sep_list)
    Column(Modifier.fillMaxWidth()) {
        LabelValue(stringResource(Res.string.credential_format), CredentialDetails.formatName(config.format.wire), small = true)
        config.vct?.let { LabelValue(stringResource(Res.string.cd_type_vct), it, small = true) }
        config.docType?.let { LabelValue(stringResource(Res.string.cd_type_doctype), it, small = true) }
        if (config.types.isNotEmpty()) LabelValue(stringResource(Res.string.cd_w3c_type), config.types.joinToString(), small = true)
        LabelValue(stringResource(Res.string.cd_configuration_id), config.id, small = true)
        LabelValue(
            stringResource(Res.string.flow_alg_issuer),
            if (config.signingAlgorithms.isEmpty()) stringResource(Res.string.flow_alg_issuer_unlisted)
            else config.signingAlgorithms.joinToString(separator) { CredentialDetails.algorithmName(it) },
            small = true,
        )
        Note(stringResource(Res.string.flow_alg_issuer_note))
        Text(stringResource(Res.string.flow_alg_device), style = MaterialTheme.typography.titleSmall)
        when (options.choice) {
            KeyAlgorithmChoice.NO_KEY -> Note(stringResource(Res.string.flow_alg_no_key))
            KeyAlgorithmChoice.NOT_LISTED -> Note(stringResource(Res.string.flow_alg_not_listed, KeyAlgorithm.ES256.jose))
            KeyAlgorithmChoice.ATTESTATION_PROOF -> Note(stringResource(Res.string.flow_alg_attestation, KeyAlgorithm.ES256.jose))
            KeyAlgorithmChoice.SHARED_KEY -> Note(stringResource(Res.string.flow_alg_shared, KeyAlgorithm.ES256.jose))
            KeyAlgorithmChoice.LISTED -> AlgorithmList(model, options, chosen, onChoose)
        }
    }
}

@Composable
private fun AlgorithmList(model: WalletModel, options: KeyAlgorithmOptions, chosen: Set<KeyAlgorithm>, onChoose: (Set<KeyAlgorithm>) -> Unit) {
    val selectable = model.selectableAlgorithms(options)
    val several = options.maxAlgorithms > 1 && selectable.size > 1
    selectable.forEachIndexed { i, a ->
        val on = a in chosen
        AlgorithmRow(
            name = if (i == 0) stringResource(Res.string.flow_alg_default, a.jose) else a.jose,
            detail = model.backendFor(a)?.protection?.label().orEmpty(),
            selected = on,
            several = several,
            // No more than the issuer gives copies for can be added; clearing the last one goes back to the default.
            enabled = on || !several || chosen.size < options.maxAlgorithms,
            onClick = { onChoose(if (!several) setOf(a) else if (on) (chosen - a).ifEmpty { setOf(selectable.first()) } else chosen + a) },
        )
    }
    // Listed algorithms without a key on this device stay visible, with the reason.
    (options.usable.filter { it !in selectable }.map { it.jose } + options.unusable.map { CredentialDetails.algorithmName(it) }).distinct().forEach { name ->
        AlgorithmRow(name, stringResource(Res.string.flow_alg_unusable), selected = false, several = several, enabled = false, onClick = {})
    }
    if (selectable.size > 1) {
        Note(if (several) stringResource(Res.string.flow_alg_several_note, options.maxAlgorithms) else stringResource(Res.string.flow_alg_single_note))
    }
}

@Composable
private fun AlgorithmRow(name: String, detail: String, selected: Boolean, several: Boolean, enabled: Boolean, onClick: () -> Unit) {
    val toggle = if (several) Modifier.toggleable(selected, enabled = enabled, role = Role.Checkbox, onValueChange = { onClick() })
    else Modifier.selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
    Row(Modifier.fillMaxWidth().then(toggle), verticalAlignment = Alignment.CenterVertically) {
        if (several) Checkbox(checked = selected, onCheckedChange = { onClick() }, enabled = enabled)
        else RadioButton(selected = selected, onClick = onClick, enabled = enabled)
        Column(Modifier.weight(1f)) {
            val color = if (enabled || selected) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.outline
            Text(name, style = MaterialTheme.typography.bodyMedium, color = color, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.outline)
        }
    }
}

@Composable
private fun Note(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}
