package diw.wallet.app.ui

import diw.wallet.app.tr
import diw.wallet.app.res.Res
import org.jetbrains.compose.resources.stringResource
import diw.wallet.app.res.*
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import diw.wallet.app.FederationKeyMonitor
import diw.wallet.app.ServerModel
import diw.wallet.app.ServerStrings
import diw.wallet.app.Screen
import diw.wallet.app.WalletModel
import diw.wallet.app.WalletSettings
import org.jetbrains.compose.resources.StringResource
import diw.wallet.app.ZkJobPhase
import diw.wallet.app.ZkMeasurement
import diw.wallet.core.zk.ZkAsset
import diw.wallet.core.zk.ZkAssetStatus
import diw.wallet.core.zk.ZkBackend
import diw.wallet.core.zk.RemoteZkPdfEngine
import diw.wallet.core.zk.ZkCapability
import diw.wallet.core.zk.ZkPdfStatement
import diw.wallet.core.zk.ZkProverHost
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.ZkTier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

internal val ZkBackend.title: String
    @Composable get() = when (this) {
        ZkBackend.NOIR_ULTRAHONK -> stringResource(Res.string.zk_backend_pdf)
        ZkBackend.TLSN -> stringResource(Res.string.zk_backend_tls)
        ZkBackend.OPENAC_SPARTAN2 -> stringResource(Res.string.zk_backend_openac)
        ZkBackend.LONGFELLOW -> stringResource(Res.string.zk_backend_longfellow)
    }

internal val ZkTier.title: String
    @Composable get() = when (this) {
        ZkTier.A -> stringResource(Res.string.zk_tier_a)
        ZkTier.B -> stringResource(Res.string.zk_tier_b)
        ZkTier.C -> stringResource(Res.string.zk_tier_c)
    }

/** The settings-list summary: the device tier once it is known. */
@androidx.compose.runtime.Composable
internal fun zkSummary(capability: ZkCapability?): String =
    capability?.let { org.jetbrains.compose.resources.stringResource(diw.wallet.app.res.Res.string.zk_summary_tier, it.tier.name) }
        ?: org.jetbrains.compose.resources.stringResource(diw.wallet.app.res.Res.string.zk_summary_unknown)

private val ZkAssetStatus.title: String
    @Composable get() = when (this) {
        ZkAssetStatus.MISSING -> stringResource(Res.string.zk_asset_missing)
        ZkAssetStatus.PARTIAL -> stringResource(Res.string.zk_asset_partial)
        ZkAssetStatus.READY -> stringResource(Res.string.zk_asset_ready)
        ZkAssetStatus.OUTDATED -> stringResource(Res.string.zk_asset_outdated)
        ZkAssetStatus.CORRUPT -> stringResource(Res.string.zk_asset_corrupt)
    }

/** The pages of the zero-knowledge settings group, each opened from the group's page ([ZkSettingsHub]). */
enum class ZkPart(val title: StringResource) {
    DEVICE(Res.string.zk_part_device),
    ASSETS(Res.string.zk_part_assets),
    PASSPORT(Res.string.zkp_settings_title),
    HOSTS(Res.string.zk_part_hosts),
    MEASUREMENTS(Res.string.zk_measurements),
}

/**
 * The zero-knowledge settings group: what proofs are, then one row per page with how it stands now. Splitting it keeps
 * each page short; most people only look at the device and the circuit files.
 */
@Composable
fun ZkSettingsHub(model: WalletModel) {
    val zk = model.zk
    val capability by zk.capability.collectAsState()
    val statuses by zk.assetStatus.collectAsState()
    val settings by model.settingsFlow.collectAsState()
    val measurements by zk.measurements.collectAsState()
    LaunchedEffect(Unit) { zk.refresh() }
    Text(stringResource(Res.string.zk_intro_1) + stringResource(Res.string.zk_intro_2), style = MaterialTheme.typography.bodySmall)
    val tier = capability?.let { stringResource(Res.string.zk_row_tier, it.tier.name) } ?: stringResource(Res.string.zk_row_unknown)
    ActionRow(WalletIcons.Phone, stringResource(ZkPart.DEVICE.title), tier + stringResource(Res.string.zk_part_device_text)) {
        model.screen.value = Screen.ZkSettings(ZkPart.DEVICE)
    }
    val required = zk.catalog.filterNot { it.optional }
    val ready = required.count { statuses[it.id] == ZkAssetStatus.READY }
    val updates = zk.catalog.count { statuses[it.id] == ZkAssetStatus.OUTDATED }
    ActionRow(
        WalletIcons.Document, stringResource(ZkPart.ASSETS.title),
        stringResource(Res.string.zk_part_assets_text, ready, required.size) +
            if (updates > 0) stringResource(Res.string.zk_part_assets_updates, updates) else "",
    ) {
        model.screen.value = Screen.ZkSettings(ZkPart.ASSETS)
    }
    ActionRow(WalletIcons.Person, stringResource(ZkPart.PASSPORT.title), stringResource(Res.string.zk_part_passport_text)) {
        model.screen.value = Screen.ZkSettings(ZkPart.PASSPORT)
    }
    val configured = stringResource(Res.string.state_set)
    val notSet = stringResource(Res.string.state_not_set)
    ActionRow(
        WalletIcons.Link, stringResource(ZkPart.HOSTS.title),
        stringResource(Res.string.zk_part_hosts_text, if (settings.zkVerifierUrl.isNotEmpty()) configured else notSet, if (settings.zkProverUrl.isNotEmpty()) configured else notSet, integrityState(settings)),
    ) { model.screen.value = Screen.ZkSettings(ZkPart.HOSTS) }
    ActionRow(WalletIcons.Info, stringResource(ZkPart.MEASUREMENTS.title), stringResource(Res.string.zk_part_measurements_text, measurements.size)) {
        model.screen.value = Screen.ZkSettings(ZkPart.MEASUREMENTS)
    }
}

/**
 * One page of the zero-knowledge settings. Every page reads the device again, as the single page did, since a page
 * can open directly (a shared server link opens the hosts page) and what it shows depends on the device.
 */
@Composable
fun ZkSettingsScreen(model: WalletModel, part: ZkPart) {
    LaunchedEffect(Unit) { model.zk.refresh() }
    ScreenColumn(spacing = 14.dp) {
        when (part) {
            ZkPart.DEVICE -> ZkDevicePage(model)
            ZkPart.ASSETS -> ZkAssetsPage(model)
            ZkPart.PASSPORT -> ZkPassportSettingsSection(model)
            ZkPart.HOSTS -> ZkHostsPage(model)
            ZkPart.MEASUREMENTS -> MeasurementSection(model)
        }
    }
}

/** The device tier and why, and each engine and whether it is in this build. */
@Composable
private fun ZkDevicePage(model: WalletModel) {
    val zk = model.zk
    val capability by zk.capability.collectAsState()
    val native by zk.native.collectAsState()
    val problem by zk.nativeProblem.collectAsState()
    val info by zk.platformInfo.collectAsState()
    val refreshing by zk.refreshing.collectAsState()
    LaunchedEffect(Unit) { zk.refresh() }
    SectionTitle(stringResource(Res.string.zk_this_device))
    val cap = capability
    if (cap == null) Text(if (refreshing) stringResource(Res.string.zk_assessing) else stringResource(Res.string.zk_not_assessed), style = MaterialTheme.typography.bodyMedium)
    else {
        Text(cap.tier.title, style = MaterialTheme.typography.titleSmall)
        info?.let { i ->
            Text(
                stringResource(Res.string.zk_device_info, i.abi, i.totalRamMb, i.availableRamMb, i.freeDiskMb),
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Text(stringResource(Res.string.zk_tier_note),
            style = MaterialTheme.typography.bodySmall)
    }
    problem?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }

    HorizontalDivider()
    SectionTitle(stringResource(Res.string.zk_engines))
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        native?.version?.takeIf { it.isNotEmpty() }?.let { Text(stringResource(Res.string.zk_native_version, it), style = MaterialTheme.typography.bodySmall) }
        ZkBackend.entries.forEach { backend ->
            val available = cap != null && backend in cap.backends
            val reason = cap?.reasons?.get(backend)
            Column {
                Text(backend.title, style = MaterialTheme.typography.titleSmall)
                Text(
                    when {
                        cap == null -> stringResource(Res.string.zk_not_assessed)
                        available && reason == null -> stringResource(Res.string.zk_engine_ok)
                        available -> stringResource(Res.string.zk_engine_reason, reason.toString())
                        else -> reason ?: stringResource(Res.string.zk_engine_missing)
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

/**
 * The circuit files with their sizes (downloaded only after the user agrees to the size, deletable) and the signed
 * page templates.
 */
@Composable
private fun ZkAssetsPage(model: WalletModel) {
    val zk = model.zk
    val statuses by zk.assetStatus.collectAsState()
    val downloads by zk.downloads.collectAsState()
    val refreshing by zk.refreshing.collectAsState()
    val scope = rememberCoroutineScope()
    var confirmDownload by remember { mutableStateOf<List<ZkAsset>?>(null) }
    var confirmDelete by remember { mutableStateOf<List<ZkAsset>?>(null) }
    LaunchedEffect(Unit) { zk.refresh() }
    SectionTitle(stringResource(Res.string.zk_circuits))
    if (zk.catalog.isEmpty()) Text(stringResource(Res.string.zk_no_manifest), style = MaterialTheme.typography.bodySmall)
    // One block per release set (asset group): its version, whether it is downloaded and current, and its files.
    zk.catalog.groupBy { it.group.ifEmpty { it.backend.name } }.forEach { (group, assets) ->
        val first = assets.first()
        val installed = assets.filter { statuses[it.id] == ZkAssetStatus.READY }
        val outdated = assets.filter { statuses[it.id] == ZkAssetStatus.OUTDATED }
        val missing = assets - installed.toSet()
        val active = assets.mapNotNull { downloads[it.id]?.takeIf { d -> d.error == null } }
        val busy = active.isNotEmpty()
        val checked = assets.all { statuses[it.id] != null }
        Text(first.backend.title + if (first.optional) stringResource(Res.string.zk_group_optional) else "", style = MaterialTheme.typography.titleSmall)
        if (first.version.isNotEmpty()) {
            Text(stringResource(Res.string.zk_group_version, first.version, group), style = MaterialTheme.typography.bodySmall)
        }
        if (first.optional) Text(stringResource(Res.string.zk_group_optional_bonds), style = MaterialTheme.typography.bodySmall)
        Text(
            when {
                !checked -> if (refreshing) stringResource(Res.string.zk_checking) else stringResource(Res.string.zk_unchecked)
                missing.isEmpty() -> stringResource(Res.string.zk_group_current)
                outdated.isNotEmpty() -> stringResource(Res.string.zk_group_update, outdated.size, sizeText(missing.sumOf { it.gzipBytes }))
                installed.isEmpty() && assets.none { statuses[it.id] == ZkAssetStatus.CORRUPT } ->
                    stringResource(Res.string.zk_group_not_downloaded, sizeText(missing.sumOf { it.gzipBytes }), sizeText(assets.sumOf { it.installedBytes }))
                else -> stringResource(Res.string.zk_installed, installed.size, assets.size, sizeText(installed.sumOf { it.installedBytes })) +
                    stringResource(Res.string.zk_to_download, sizeText(missing.sumOf { it.gzipBytes }))
            },
            style = MaterialTheme.typography.bodySmall,
            color = if (checked && outdated.isNotEmpty()) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
        )
        // The whole group's progress stays visible while the file list is collapsed.
        if (busy) {
            val total = active.sumOf { it.total }
            LinearProgressIndicator(
                progress = { if (total <= 0) 0f else active.sumOf { it.received }.toFloat() / total },
                modifier = Modifier.fillMaxWidth(),
            )
        }
        assets.mapNotNull { downloads[it.id]?.error }.forEach { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
        WrapRow() {
            if (busy) OutlinedButton(onClick = { zk.cancelDownload() }) { Text(stringResource(Res.string.zk_stop_download)) }
            else if (missing.isNotEmpty()) OutlinedButton(onClick = { confirmDownload = missing }) {
                Text(if (outdated.isNotEmpty()) stringResource(Res.string.zk_update_files) else stringResource(Res.string.action_download))
            }
            val removable = assets.filter { statuses[it.id] == ZkAssetStatus.READY || statuses[it.id] == ZkAssetStatus.OUTDATED }
            if (removable.isNotEmpty() && !busy) OutlinedButton(onClick = { confirmDelete = removable }) { Text(stringResource(Res.string.action_delete)) }
        }
        CollapsibleSection(stringResource(Res.string.zk_asset_list), assets.size, key = "zk-assets-$group") {
            assets.forEach { asset ->
                val download = downloads[asset.id]
                Column(Modifier.fillMaxWidth().padding(start = 8.dp)) {
                    Text(
                        stringResource(Res.string.zk_asset_line, asset.id, if ("verifier" in asset.role) stringResource(Res.string.zk_role_prove_verify) else stringResource(Res.string.zk_role_prove), sizeText(asset.installedBytes)) +
                            (statuses[asset.id]?.title ?: if (refreshing) stringResource(Res.string.zk_checking) else stringResource(Res.string.zk_unchecked)),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (download != null && download.error == null) {
                        LinearProgressIndicator(
                            progress = { if (download.total <= 0) 0f else download.received.toFloat() / download.total },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }
    }
    OutlinedButton(onClick = { zk.refresh() }, enabled = !refreshing) { Text(if (refreshing) stringResource(Res.string.zk_checking_dots) else stringResource(Res.string.zk_check_again)) }

    HorizontalDivider()
    SectionTitle(stringResource(Res.string.zk_templates))
    ZkTemplatesSection(model)

    confirmDownload?.let { assets ->
        AlertDialog(
            onDismissRequest = { confirmDownload = null },
            title = { Text(stringResource(Res.string.zk_download_title)) },
            text = {
                Text(
                    stringResource(Res.string.zk_download_will, sizeText(assets.sumOf { it.gzipBytes }), sizeText(assets.sumOf { it.installedBytes })) +
                        stringResource(Res.string.zk_download_hint_delete),
                )
            },
            confirmButton = { TextButton(onClick = { confirmDownload = null; zk.download(assets.map { it.id }) }) { Text(stringResource(Res.string.action_download)) } },
            dismissButton = { TextButton(onClick = { confirmDownload = null }) { Text(stringResource(Res.string.action_cancel)) } },
        )
    }
    confirmDelete?.let { assets ->
        AlertDialog(
            onDismissRequest = { confirmDelete = null },
            title = { Text(stringResource(Res.string.zk_delete_title)) },
            text = { Text(stringResource(Res.string.zk_delete_text, sizeText(assets.sumOf { it.installedBytes }))) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = null
                    scope.launch { assets.forEach { zk.delete(it.id) } }
                }) { Text(stringResource(Res.string.action_delete), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = null }) { Text(stringResource(Res.string.action_cancel)) } },
        )
    }
}

/** Hosts the user runs: most people configure none of them. */
@Composable
private fun ZkHostsPage(model: WalletModel) {
    val info by model.zk.platformInfo.collectAsState()
    Text(stringResource(Res.string.zk_advanced_text), style = MaterialTheme.typography.bodySmall)
    SectionTitle(stringResource(Res.string.zk_server))
    ServerSection(model)
    HorizontalDivider()
    SectionTitle(stringResource(Res.string.zk_self_host))
    ProverSection(model)
    HorizontalDivider()
    SectionTitle(stringResource(Res.string.prover_temporary))
    Text(stringResource(Res.string.prover_temporary_text), style = MaterialTheme.typography.bodySmall)
    PairedProverControls(model)
    HorizontalDivider()
    SectionTitle(stringResource(Res.string.zk_integrity))
    IntegritySection(model)
    if (info?.isDesktop == true) {
        HorizontalDivider()
        SectionTitle(stringResource(Res.string.zk_phone_requests))
        PhoneRequestSection(model)
    }
}

/** The signed page templates from the release: what is installed, when it was checked, and a manual update. */
@Composable
private fun ZkTemplatesSection(model: WalletModel) {
    val st by model.zkTemplates.state.collectAsState()
    val settings by model.settingsFlow.collectAsState()
    Text(stringResource(Res.string.zk_templates_text_1) +
        stringResource(Res.string.zk_templates_text_2), style = MaterialTheme.typography.bodySmall)
    val lines = buildList {
        if (!st.keyConfigured) add(stringResource(Res.string.zk_templates_no_key))
        if (st.version != null) add(stringResource(Res.string.zk_templates_installed, st.pages, st.documents, localTime(st.issuedAt!!)) + (st.source?.let { stringResource(Res.string.zk_templates_source, it) } ?: ""))
        else if (st.keyConfigured) add(if (st.running) stringResource(Res.string.zk_templates_downloading) else stringResource(Res.string.zk_templates_not_downloaded))
        st.checkedAt?.let { add(stringResource(Res.string.zk_templates_checked, localTime(it))) }
        st.error?.let { add(stringResource(Res.string.zk_templates_failed, it) + if (st.version != null) stringResource(Res.string.zk_templates_still) else "") }
    }
    lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.outline) }
    WrapRow() {
        OutlinedButton(enabled = st.keyConfigured && !st.running, onClick = { model.zkTemplates.refresh() }) { Text(stringResource(Res.string.zk_update_now)) }
        OutlinedButton(enabled = !st.running, onClick = { model.zkTemplates.importFiles() }) { Text(stringResource(Res.string.zk_import_file)) }
    }
    Text(
        stringResource(Res.string.zk_import_text) +
            if (settings.testEnvironment) stringResource(Res.string.zk_import_test_text) else "",
        style = MaterialTheme.typography.bodySmall,
    )
    st.notice?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
    if (st.testPages.isNotEmpty() || st.testDocuments.isNotEmpty()) {
        Text(stringResource(Res.string.zk_test_templates) + if (settings.testEnvironment) "" else stringResource(Res.string.zk_test_off), style = MaterialTheme.typography.titleSmall)
        st.testPages.forEach { p ->
            Text(stringResource(Res.string.zk_test_page, p.title, p.id, p.host) + if (p.port != 443) ":${p.port}" else "", style = MaterialTheme.typography.bodySmall)
        }
        st.testDocuments.forEach { d ->
            Text(stringResource(Res.string.zk_test_document, d.title, d.id, d.fields.size), style = MaterialTheme.typography.bodySmall)
        }
        OutlinedButton(onClick = { model.zkTemplates.clearTestPages() }) { Text(stringResource(Res.string.zk_clear_test)) }
    }
}

/**
 * The production server (diw-wallet-server, or the test server's API) used as relay, zkTLS verifier host and age
 * host: its address, the access token its zkTLS host asks for, and trusting the root that signs its requests and
 * receipts after the user compares the fingerprint.
 */
@Composable
private fun ServerSection(model: WalletModel) {
    val settings by model.settingsFlow.collectAsState()
    val server by model.server.state.collectAsState()
    var url by remember(settings.zkVerifierUrl) { mutableStateOf(settings.zkVerifierUrl) }
    var token by remember(settings.serverToken) { mutableStateOf(settings.serverToken) }
    val valid = url.isEmpty() || url.startsWith("https://") || settings.testEnvironment && url.startsWith("http://")
    val saved = settings.zkVerifierUrl.isNotEmpty()
    val trustedAny = settings.serverRootSha256.isNotEmpty() || settings.serverVerifierDid.isNotEmpty()
    LaunchedEffect(settings.zkVerifierUrl) { if (saved && trustedAny) model.server.check(confirm = false) }
    Text(
        stringResource(Res.string.zk_server_text) +
            stringResource(Res.string.zk_server_deploy),
        style = MaterialTheme.typography.bodySmall,
    )
    OutlinedTextField(
        value = url, onValueChange = { url = it.trim() }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        label = { Text(stringResource(Res.string.zk_server_url)) }, isError = !valid,
    )
    OutlinedTextField(
        value = token, onValueChange = { token = it.trim() }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        label = { Text(stringResource(Res.string.zk_server_token)) }, visualTransformation = PasswordVisualTransformation(),
    )
    Text(stringResource(Res.string.zk_server_token_note), style = MaterialTheme.typography.bodySmall)
    WrapRow() {
        OutlinedButton(
            onClick = {
                val changedUrl = url.trimEnd('/') != settings.zkVerifierUrl
                model.updateSettings {
                    it.copy(
                        zkVerifierUrl = url.trimEnd('/'), serverToken = token,
                        serverRootSha256 = if (changedUrl) "" else it.serverRootSha256,
                        serverVerifierDid = if (changedUrl) "" else it.serverVerifierDid,
                    )
                }
            },
            enabled = valid && (url != settings.zkVerifierUrl || token != settings.serverToken),
        ) { Text(stringResource(Res.string.action_save)) }
        OutlinedButton(onClick = { model.server.check(confirm = true) }, enabled = saved && !server.checking && url == settings.zkVerifierUrl) {
            Text(if (server.checking) stringResource(Res.string.state_loading) else if (!trustedAny) stringResource(Res.string.zk_server_add_trust) else stringResource(Res.string.zk_server_retrust))
        }
    }
    if (settings.serverRootSha256.isNotEmpty()) {
        Text(stringResource(Res.string.zk_server_root, fingerprint(settings.serverRootSha256)), style = MaterialTheme.typography.bodySmall)
    }
    if (settings.serverVerifierDid.isNotEmpty()) {
        Text(stringResource(Res.string.zk_server_verifier, settings.serverVerifierDid), style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
    if (server.changed) {
        Text(
            stringResource(Res.string.zk_server_changed),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
        )
    }
    server.error?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
    server.addressWarning?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
    server.last?.takeIf { trustedAny && it.url == settings.zkVerifierUrl }?.let { ServerFederationNote(it) }
    ServerShareSection(model)
    HorizontalDivider()
    ServerPolicySection(model)

    server.pending?.let { info ->
        var trustFederation by remember(info) { mutableStateOf(info.offeredFederation != null) }
        AlertDialog(
            onDismissRequest = { model.server.dismiss() },
            title = { Text(stringResource(Res.string.zk_server_trust_title)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(Res.string.zk_server_line, info.url), style = MaterialTheme.typography.bodySmall)
                    if (info.sha256 != null) {
                        Text(stringResource(Res.string.zk_server_root_subject, info.subject.toString()), style = MaterialTheme.typography.bodySmall)
                        Text(stringResource(Res.string.sha256_line, fingerprint(info.sha256)), style = MaterialTheme.typography.bodySmall)
                    }
                    info.verifierDid?.let { Text(stringResource(Res.string.zk_server_verifier_did, it), style = MaterialTheme.typography.bodySmall) }
                    if (info.features.isNotEmpty()) Text(stringResource(Res.string.zk_server_features, info.features.joinToString(stringResource(Res.string.sep_list))), style = MaterialTheme.typography.bodySmall)
                    info.federation?.let {
                        Text(ServerStrings.FEDERATION_CONFIRMED + ServerStrings.federationVerified(it), style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary)
                    }
                    if (info.sharedFingerprint) Text(ServerStrings.shareFingerprintMatches(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                    info.settingsSha256?.let { Text(ServerStrings.SETTINGS_DIGEST + it.take(16), style = MaterialTheme.typography.bodySmall) }
                    info.addressWarning?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                    Text(
                        stringResource(Res.string.zk_server_trust_text_1) +
                            stringResource(Res.string.zk_server_trust_text_2) +
                            stringResource(Res.string.zk_server_trust_text_3),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    info.offeredFederation?.let { anchor ->
                        HorizontalDivider()
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = trustFederation, onCheckedChange = { trustFederation = it })
                            Text(ServerStrings.trustFederation(anchor.name), style = MaterialTheme.typography.bodyMedium)
                        }
                        Text(ServerStrings.TRUST_FEDERATION_TEXT, style = MaterialTheme.typography.bodySmall)
                        Text(anchor.entityId, style = MaterialTheme.typography.bodySmall)
                        anchor.keys.forEach { Text(FederationKeyMonitor.describe(it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.outline) }
                    }
                    if (info.offeredFederation == null) ServerFederationNote(info)
                }
            },
            confirmButton = { TextButton(onClick = { model.server.confirm(info, trustFederation) }) { Text(if (info.sha256 != null) stringResource(Res.string.zk_server_trust_match) else stringResource(Res.string.zk_server_trust)) } },
            dismissButton = { TextButton(onClick = { model.server.dismiss() }) { Text(stringResource(Res.string.action_cancel)) } },
        )
    }
}

/** That the server's federation is not trusted yet, or why it could not be confirmed. */
@Composable
private fun ServerFederationNote(info: ServerModel.Info) {
    val entity = info.entityId ?: return
    val offered = info.offeredFederation
    val problem = info.federationProblem
    val text = if (offered != null) ServerStrings.federationUntrusted(offered.name) else if (problem != null) ServerStrings.federationUnknown(entity, problem) else return
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
}

/**
 * The self-hosted zkPDF prover (tools/zk-prover-server): its address and access token, and a check that it answers
 * and which circuit compositions it can prove. Proofs it returns are verified on this device before they are used.
 */
@Composable
private fun ProverSection(model: WalletModel) {
    val settings by model.settingsFlow.collectAsState()
    var url by remember(settings.zkProverUrl) { mutableStateOf(settings.zkProverUrl) }
    var token by remember(settings.zkProverToken) { mutableStateOf(settings.zkProverToken) }
    var result by remember(settings.zkProverUrl, settings.zkProverToken) { mutableStateOf<String?>(null) }
    var checking by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val urlProblem = url.takeIf { it.isNotEmpty() }?.let { ZkProverHost.problem(it, model.platform::cleartextPermitted) }
    val tokenProblem = if (url.isNotEmpty() && token.length < ZkProverHost.MIN_TOKEN) stringResource(Res.string.zk_token_min, ZkProverHost.MIN_TOKEN) else null
    Text(
        stringResource(Res.string.zk_prover_text_1) +
            stringResource(Res.string.zk_prover_text_2),
        style = MaterialTheme.typography.bodySmall,
    )
    OutlinedTextField(
        value = url, onValueChange = { url = it.trim() }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        label = { Text(if (model.platform.cleartextPermitted("192.168.0.1")) stringResource(Res.string.zk_prover_url_lan) else stringResource(Res.string.zk_prover_url)) }, isError = urlProblem != null,
        supportingText = urlProblem?.let { { Text(it) } },
    )
    OutlinedTextField(
        value = token, onValueChange = { token = it.trim() }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        label = { Text(stringResource(Res.string.zk_prover_token)) }, visualTransformation = PasswordVisualTransformation(), isError = tokenProblem != null,
        supportingText = tokenProblem?.let { { Text(it) } },
    )
    Text(stringResource(Res.string.zk_prover_token_note), style = MaterialTheme.typography.bodySmall)
    WrapRow() {
        OutlinedButton(
            onClick = { model.updateSettings { it.copy(zkProverUrl = url.trimEnd('/'), zkProverToken = if (url.isEmpty()) "" else token) } },
            enabled = urlProblem == null && tokenProblem == null && (url.trimEnd('/') != settings.zkProverUrl || token != settings.zkProverToken),
        ) { Text(stringResource(Res.string.action_save)) }
        OutlinedButton(
            onClick = {
                checking = true
                scope.launch {
                    result = try {
                        val local = model.zk.pdf()
                        if (local == null) model.text(Res.string.zk_prover_no_engine)
                        else when (val r = RemoteZkPdfEngine(ZkProverHost(model.text(Res.string.zk_self_host), settings.zkProverUrl, settings.zkProverToken), local, model.http).compositions()) {
                            is ZkResult.Ok -> if (r.value.isEmpty()) model.text(Res.string.zk_prover_no_circuits)
                                else model.text(Res.string.zk_prover_can) + r.value.joinToString(model.text(Res.string.sep_list)) { compositionTitle(it) }
                            is ZkResult.Failed -> r.reason
                            ZkResult.Cancelled -> null
                        }
                    } finally {
                        checking = false
                    }
                }
            },
            enabled = settings.zkProverUrl.isNotEmpty() && !checking && url.trimEnd('/') == settings.zkProverUrl,
        ) { Text(if (checking) stringResource(Res.string.state_connecting) else stringResource(Res.string.zk_test_connection)) }
        if (settings.zkProverUrl.isNotEmpty()) {
            TextButton(onClick = { model.updateSettings { it.copy(zkProverUrl = "", zkProverToken = "") } }) { Text(stringResource(Res.string.action_remove)) }
        }
    }
    result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
}

/**
 * The Play Integrity service for zkPassport's platform integrity face matching: any diw-wallet-server with
 * play-integrity, separate from the production server and from federation trust. Empty uses the production server.
 */
@Composable
private fun IntegritySection(model: WalletModel) {
    val settings by model.settingsFlow.collectAsState()
    var url by remember(settings.playIntegrityUrl) { mutableStateOf(settings.playIntegrityUrl) }
    var token by remember(settings.playIntegrityToken) { mutableStateOf(settings.playIntegrityToken) }
    var result by remember(settings.playIntegrityUrl, settings.playIntegrityToken) { mutableStateOf<String?>(null) }
    var checking by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val urlProblem = url.takeIf { it.isNotEmpty() }?.let { ZkProverHost.problem(it, model.platform::cleartextPermitted) }
    Text(stringResource(Res.string.zk_integrity_text), style = MaterialTheme.typography.bodySmall)
    OutlinedTextField(
        value = url, onValueChange = { url = it.trim() }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        label = { Text(if (model.platform.cleartextPermitted("192.168.0.1")) stringResource(Res.string.zk_prover_url_lan) else stringResource(Res.string.zk_prover_url)) },
        isError = urlProblem != null, supportingText = urlProblem?.let { { Text(it) } },
    )
    if (url.isNotEmpty()) {
        OutlinedTextField(
            value = token, onValueChange = { token = it.trim() }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(Res.string.zk_integrity_token)) }, visualTransformation = PasswordVisualTransformation(),
        )
        Text(stringResource(Res.string.zk_prover_token_note), style = MaterialTheme.typography.bodySmall)
    }
    WrapRow() {
        OutlinedButton(
            onClick = { model.updateSettings { it.copy(playIntegrityUrl = url.trimEnd('/'), playIntegrityToken = if (url.isEmpty()) "" else token) } },
            enabled = urlProblem == null && (url.trimEnd('/') != settings.playIntegrityUrl || token != settings.playIntegrityToken),
        ) { Text(stringResource(Res.string.action_save)) }
        OutlinedButton(
            onClick = {
                checking = true
                scope.launch {
                    result = try {
                        val service = model.server.integrityBase()?.let { model.server.integrityService(it) }
                        when {
                            service == null -> model.text(Res.string.zk_integrity_none)
                            service.public -> model.text(Res.string.zk_integrity_ok_public, service.app.appId)
                            else -> model.text(Res.string.zk_integrity_ok_token, service.app.appId)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        e.message ?: model.text(Res.string.zk_integrity_none)
                    } finally {
                        checking = false
                    }
                }
            },
            enabled = model.server.integrityBase() != null && !checking && url.trimEnd('/') == settings.playIntegrityUrl,
        ) { Text(if (checking) stringResource(Res.string.state_connecting) else stringResource(Res.string.zk_test_connection)) }
        if (settings.playIntegrityUrl.isNotEmpty()) {
            TextButton(onClick = { model.updateSettings { it.copy(playIntegrityUrl = "", playIntegrityToken = "") } }) { Text(stringResource(Res.string.action_remove)) }
        }
    }
    result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
}

/**
 * Desktop wallet: proves a request file (.zkpdfreq) a phone exported and saves the proof file (.zkpdf) for the phone
 * to import. The request is used once and not kept; the phone verifies the proof before it uses it.
 */
@Composable
private fun PhoneRequestSection(model: WalletModel) {
    val busy by model.files.busy.collectAsState()
    val error by model.files.error.collectAsState()
    val jobs by model.zk.jobs.collectAsState()
    val running = jobs[diw.wallet.app.FilesModel.PHONE_JOB]?.active == true
    Text(
        stringResource(Res.string.zk_phone_text_1, diw.wallet.core.zk.ZkPdfRemote.REQUEST_EXTENSION) +
            stringResource(Res.string.zk_phone_text_2, diw.wallet.core.zk.ZkPdfRemote.RESPONSE_EXTENSION),
        style = MaterialTheme.typography.bodySmall,
    )
    WrapRow() {
        OutlinedButton(onClick = { model.files.proveForPhone() }, enabled = busy == null) { Text(stringResource(Res.string.zk_open_request)) }
        if (running) TextButton(onClick = { model.zk.cancel(diw.wallet.app.FilesModel.PHONE_JOB) }) { Text(stringResource(Res.string.action_stop)) }
    }
    busy?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
    error?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
}

/**
 * The latest proofs of this session with their time and memory peak, so a holder can report how a device performs.
 * The text holds no proof input, only the device class, the composition and the numbers.
 */
@Composable
private fun MeasurementSection(model: WalletModel) {
    val entries by model.zk.measurements.collectAsState()
    @Suppress("DEPRECATION")
    val clipboard = LocalClipboardManager.current
    var copied by remember { mutableStateOf(false) }
    Text(
        stringResource(Res.string.zk_measurements_text),
        style = MaterialTheme.typography.bodySmall,
    )
    if (entries.isEmpty()) {
        Text(stringResource(Res.string.zk_no_measurements), style = MaterialTheme.typography.bodySmall)
        return
    }
    entries.forEach { Text(measurementLine(it), style = MaterialTheme.typography.bodySmall) }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        OutlinedButton(onClick = {
            clipboard.setText(AnnotatedString(measurementReport(entries)))
            copied = true
        }) { Text(stringResource(Res.string.zk_copy_log)) }
        if (copied) Text(stringResource(Res.string.zk_copied), style = MaterialTheme.typography.bodySmall)
    }
}

internal fun measurementLine(m: ZkMeasurement): String {
    val outcome = when (m.phase) {
        ZkJobPhase.DONE -> tr(Res.string.zkm_done)
        ZkJobPhase.FAILED -> tr(Res.string.zkm_failed)
        ZkJobPhase.TIMED_OUT -> tr(Res.string.zkm_timed_out)
        ZkJobPhase.CANCELLED -> tr(Res.string.zkm_stopped)
        else -> m.phase.name
    }
    val peak = m.peakMemoryMb?.let { tr(Res.string.zkm_peak, it) } ?: ""
    val note = m.note?.let { tr(Res.string.parenthesized, it) } ?: ""
    val step = m.lastStep?.takeIf { m.phase != ZkJobPhase.DONE }?.let { tr(Res.string.zkm_stopped_at, it) } ?: ""
    return tr(Res.string.zkm_line, m.kind.label, note, outcome, m.seconds, peak, step)
}

/** Plain lines for a report: device class first, then one line per proof. */
internal fun measurementReport(entries: List<ZkMeasurement>): String {
    val device = entries.firstNotNullOfOrNull { it.platform }?.let {
        tr(Res.string.zkm_device, it.abi, it.totalRamMb, it.availableRamMb, if (it.isDesktop) tr(Res.string.zkm_desktop) else tr(Res.string.zkm_phone))
    } ?: tr(Res.string.zkm_device_unknown)
    return (listOf(device) + entries.map { "${it.at} ${it.kind.name} ${measurementLine(it)}" }).joinToString("\n")
}

internal fun compositionTitle(id: String): String = when (id) {
    ZkPdfStatement.PHONE -> tr(Res.string.zkm_phone_circuit)
    ZkPdfStatement.DESKTOP -> tr(Res.string.zkm_desktop_circuit)
    else -> id
}

/** A SHA-256 hex in groups of four for comparing by eye. */
private fun fingerprint(hex: String): String = hex.uppercase().chunked(4).joinToString(" ")

/** Where Play Integrity tokens are opened: the separate service, the production server, or nowhere yet. */
@Composable
internal fun integrityState(settings: WalletSettings): String = when {
    settings.playIntegrityUrl.isNotEmpty() -> stringResource(Res.string.zk_integrity_state_own)
    settings.zkVerifierUrl.isNotEmpty() -> stringResource(Res.string.zk_integrity_state_server)
    else -> stringResource(Res.string.state_not_set)
}
