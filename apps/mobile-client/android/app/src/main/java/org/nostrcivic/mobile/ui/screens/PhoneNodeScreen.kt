package org.nostrcivic.mobile.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Slider
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import org.nostrcivic.mobile.BuildConfig
import org.nostrcivic.mobile.alerts.AlertPreferences
import org.nostrcivic.mobile.alerts.AlertPreferencesStore
import org.nostrcivic.mobile.alerts.AlertScope
import org.nostrcivic.mobile.alerts.AlertSyncController
import org.nostrcivic.mobile.alerts.AlertUrgency
import org.nostrcivic.mobile.reliability.OemReliabilityWizard
import org.nostrcivic.mobile.state.DataPlanType
import org.nostrcivic.mobile.state.NodePreset
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.spec.UiSpecBundle
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.ui.components.DeclarativeRoleToggleGroup
import org.nostrcivic.mobile.ui.components.DeclarativeSliderGroup
import org.nostrcivic.mobile.ui.components.HorizonCard
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun PhoneNodeScreen(
    state: HorizonUiState,
    spec: UiSpecBundle,
    diskTierLabel: String = "",
    edgeGalleryInstalled: Boolean = false,
    onOpenOrGetEdgeGallery: () -> Unit = {},
    onRunDiagnostics: () -> Unit,
    onRunContributionCheck: () -> Unit,
    onUpdateSliders: (Int, Int, Int, Boolean) -> Unit,
    onSelectNodePreset: (NodePreset) -> Unit = {},
    onSetDataPlan: (DataPlanType) -> Unit = {},
    onUpdateEarningsInputs: (Int, Int, Int, Int) -> Unit = { _, _, _, _ -> },
    onApplyGovernor: () -> Unit,
    onSetSiraRole: (String, Boolean) -> Unit,
    onSetScraperConsent: (Boolean) -> Unit,
    onVerifyBirthYear: (String) -> Unit,
    onAddRelay: (String) -> Unit,
    onRemoveRelay: (String) -> Unit,
    onSearchGazette: (String) -> Unit,
    onOpenMiniApp: () -> Unit,
    onCloseMiniApp: () -> Unit,
    onBack: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    var birthYear by remember { mutableStateOf("") }
    var relayUrl by remember { mutableStateOf("") }
    var gazetteQuery by remember { mutableStateOf("") }

    // #86 OEM Background Reliability state
    val oemProfile = remember { OemReliabilityWizard.detectOem(Build.MANUFACTURER.orEmpty(), Build.BRAND.orEmpty()) }
    var batteryIgnored by remember { mutableStateOf(OemReliabilityWizard.isBatteryOptimizationIgnored(context)) }
    var oemWizardMsg by remember { mutableStateOf("") }
    var oemGuideSteps by remember { mutableStateOf(oemProfile.steps) }
    var killBanner by remember { mutableStateOf(OemReliabilityWizard.inspectRecentBackgroundKill(context, BuildConfig.ENABLE_MICRO_RELAY)) }

    // #84 Breaking Alerts & Quiet Hours state (persisted via SharedPreferences)
    var alertPrefs by remember { mutableStateOf(AlertPreferencesStore.load(context)) }
    var alertStatusMsg by remember { mutableStateOf("Coarse city buckets only. Your phone verifies signed updates directly.") }
    val notifPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            AlertSyncController.ensureChannels(context)
            AlertSyncController.schedulePeriodicSync(context)
            alertStatusMsg = "Breaking alerts enabled with Quiet Hours (22:30–06:30 IST)."
        } else {
            alertStatusMsg = "Notifications stayed off — you can still refresh your feed anytime."
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                OutlinedButton(onClick = onBack) { Text("Back to Feed") }
                Text("My Phone Node", style = MaterialTheme.typography.titleLarge, color = hc.text)
            }
        }

        // Rust Self-Test Card
        item {
            HorizonCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text(if (state.relayLive) "Relay Live" else "Offline Ready", style = MaterialTheme.typography.titleMedium, color = if (state.relayLive) hc.green else hc.amber)
                    Button(
                        onClick = onRunDiagnostics,
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) { Text("Test Rust Engines", color = Color.White) }
                }
                if (state.relayEndpoint.isNotBlank()) {
                    Text("Endpoint: ${state.relayEndpoint} · Queued: ${state.pendingOutboxCount}", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
                state.selfTestResults.forEach { (label, ok) ->
                    Text("${if (ok) "PASS" else "FAIL"} · $label", style = MaterialTheme.typography.bodySmall, color = if (ok) hc.green else hc.danger)
                }
            }
        }

        // My Contributions & Earnings Card
        item {
            HorizonCard {
                Text(spec.t(state.language, "contribHeading", "MY CONTRIBUTIONS & EARNINGS"), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Text("${spec.t(state.language, "contribCredits", "Community Credits")}: ${state.communityCredits} pts", style = MaterialTheme.typography.titleMedium, color = hc.accent, fontWeight = FontWeight.Bold)
                Text("${spec.t(state.language, "contribReports", "Civic Reports Filed")}: ${state.reportsFiledCount} · Co-Signs: ${state.cosignsGivenCount}", style = MaterialTheme.typography.bodySmall, color = hc.text)
                Text("${spec.t(state.language, "contribStorage", "Verified Photo/Media Storage")}: ${state.cdnChunksVerified} chunk(s) · ${state.cdnBytesVerified} B", style = MaterialTheme.typography.bodySmall, color = hc.text)
                Text("${spec.t(state.language, "contribSelfChecks", "Verified 14-Engine Self-Checks")}: ${state.computeTasksDone} · ${state.lastComputeSummary}", style = MaterialTheme.typography.bodySmall, color = hc.text)
                Text("${spec.t(state.language, "contribGazette", "Offline Gazette Lookups")}: ${state.gazetteSearchesCount}", style = MaterialTheme.typography.bodySmall, color = hc.text)
                if (diskTierLabel.isNotBlank()) {
                    Text("Disk Tier: $diskTierLabel", style = MaterialTheme.typography.bodySmall, color = hc.green)
                }
                Text(state.payoutStatusLabel, style = MaterialTheme.typography.bodySmall, color = hc.amber)
                Button(
                    onClick = onRunContributionCheck,
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                ) { Text(spec.t(state.language, "contribRunCheck", "Run Contribution Check"), color = Color.White) }
            }
        }

        // Local AI via Google AI Edge Gallery (Google-approved sandbox, zero APK bloat)
        item {
            HorizonCard {
                Text(spec.t(state.language, "edgeGalleryTitle", "LOCAL AI — GOOGLE AI EDGE GALLERY"), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Text(
                    if (edgeGalleryInstalled) "Status: Installed on this device" else "Status: Not installed (optional download from Google Play)",
                    style = MaterialTheme.typography.bodySmall,
                    color = if (edgeGalleryInstalled) hc.green else hc.muted
                )
                Text(
                    spec.t(state.language, "edgeGalleryDesc", "Run offline Gemma AI models safely inside Google's sandbox without bloating SiON."),
                    style = MaterialTheme.typography.bodySmall,
                    color = hc.text
                )
                Button(
                    onClick = onOpenOrGetEdgeGallery,
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                ) {
                    Text(
                        if (edgeGalleryInstalled) spec.t(state.language, "edgeGalleryOpen", "Open Google AI Edge Gallery")
                        else spec.t(state.language, "edgeGalleryGet", "Get Google AI Edge Gallery"),
                        color = Color.White
                    )
                }
            }
        }

        // Your Phone Pays for You — Presets & Earnings Advisor (#77, micro-relay flavours only)
        if (BuildConfig.ENABLE_MICRO_RELAY) {
        item {
            HorizonCard {
                Text("YOUR PHONE PAYS FOR YOU — EARNINGS ADVISOR", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NodePreset.entries.forEach { preset ->
                        FilterChip(
                            selected = state.nodePreset == preset,
                            onClick = { onSelectNodePreset(preset) },
                            label = { Text(preset.label) }
                        )
                    }
                }
                Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    DataPlanType.entries.forEach { plan ->
                        FilterChip(
                            selected = state.dataPlan == plan,
                            onClick = { onSetDataPlan(plan) },
                            label = { Text(plan.label) }
                        )
                    }
                }
                Text("Daily data cap: ${state.dailyDataCapGb} GB/day", style = MaterialTheme.typography.bodySmall, color = hc.text)
                Slider(
                    value = state.dailyDataCapGb.toFloat(),
                    onValueChange = { onUpdateEarningsInputs(it.toInt(), state.activeHoursPerDay, state.storageShareGb, state.monthlyRechargeInr) },
                    valueRange = 1f..30f
                )
                Text("Active idle hours: ${state.activeHoursPerDay} hrs/day", style = MaterialTheme.typography.bodySmall, color = hc.text)
                Slider(
                    value = state.activeHoursPerDay.toFloat(),
                    onValueChange = { onUpdateEarningsInputs(state.dailyDataCapGb, it.toInt(), state.storageShareGb, state.monthlyRechargeInr) },
                    valueRange = 1f..16f
                )
                val est = state.earningsEstimate
                Text(
                    if (est.cellularCdnAllowed)
                        "Est. ₹${est.dailyLowInr}–₹${est.dailyHighInr}/day · ₹${est.monthlyLowInr}–₹${est.monthlyHighInr}/mo (~${est.rechargeCoveragePct}% of ₹${state.monthlyRechargeInr} plan)"
                    else
                        "Cellular sharing PAUSED — ₹0/day on Capped 4G",
                    style = MaterialTheme.typography.titleMedium,
                    color = if (est.cellularCdnAllowed) hc.green else hc.amber,
                    fontWeight = FontWeight.Bold
                )
                Text(est.message, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Text("Hard safety limits active: max 39.0°C heat · min 20% battery · >=15% free disk", style = MaterialTheme.typography.bodySmall, color = hc.muted)
            }
        }

        // Declarative Battery/Storage/Heat Sliders
        item {
            HorizonCard {
                Text("DEVICE GOVERNOR CONTROLS", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                DeclarativeSliderGroup(
                    specs = spec.governorSliders,
                    values = mapOf(
                        "battery" to state.batterySlider,
                        "storage" to state.storageSlider,
                        "temp" to state.tempSlider
                    ),
                    onChange = { id, v ->
                        onUpdateSliders(
                            if (id == "battery") v else state.batterySlider,
                            if (id == "storage") v else state.storageSlider,
                            if (id == "temp") v else state.tempSlider,
                            state.offlineSim
                        )
                    }
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Pretend internet is off", style = MaterialTheme.typography.bodyMedium, color = hc.text)
                    Switch(checked = state.offlineSim, onCheckedChange = { onUpdateSliders(state.batterySlider, state.storageSlider, state.tempSlider, it) })
                }
                Button(
                    onClick = onApplyGovernor,
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                ) { Text("Apply Governor", color = Color.White) }
                if (state.governorSummary.isNotBlank()) {
                    Text(state.governorSummary, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
            }
        }

        // Declarative SIRA Helper Toggles
        item {
            HorizonCard {
                Text("CHOOSE HOW THIS DEVICE HELPS", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                DeclarativeRoleToggleGroup(
                    specs = spec.siraRoleToggles,
                    values = state.siraRoles,
                    onToggle = onSetSiraRole
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = state.scraperIpConsent, onCheckedChange = onSetScraperConsent)
                    Text("I understand public websites can see my internet address (IP).", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
            }
        }
        }

        // #86 Background Reliability (flavour-isolated: no Doze exemption button on civicPlay)
        item {
            HorizonCard {
                Text("BACKGROUND RELIABILITY & NETWORK PATH", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                val flavourLabel = when (BuildConfig.SION_FLAVOUR) {
                    "civicFullOpen" -> "SiON Node (Open Full Node)"
                    "civicFloss" -> "SiON Node (FLOSS)"
                    else -> "SiON Horizon (Play-Safe)"
                }
                Text("Mode: $flavourLabel · Path ladder: IPv6 Direct → UDP Punch → Encrypted Relay", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                if (BuildConfig.ENABLE_MICRO_RELAY) {
                    Text(
                        if (batteryIgnored) "Status: Protected (may still need OEM Autostart)" else "Status: May Be Stopped by Phone (${oemProfile.displayName})",
                        style = MaterialTheme.typography.bodySmall,
                        color = if (batteryIgnored) hc.green else hc.text,
                        fontWeight = FontWeight.Medium
                    )
                    if (killBanner.visible) {
                        Text(
                            "Your phone stopped SiON in the background (${killBanner.reasonLabel}) — fix in 1 tap.",
                            style = MaterialTheme.typography.bodySmall,
                            color = hc.danger
                        )
                        OutlinedButton(onClick = {
                            OemReliabilityWizard.dismissKillBanner(context)
                            killBanner = killBanner.copy(visible = false)
                        }) { Text("Dismiss for 48h") }
                    }
                    Button(
                        onClick = {
                            val res = OemReliabilityWizard.launchReliabilitySettings(context)
                            oemWizardMsg = res.message
                            oemGuideSteps = res.guideSteps
                            batteryIgnored = OemReliabilityWizard.isBatteryOptimizationIgnored(context)
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) { Text("Fix Phone Battery & Autostart", color = Color.White) }
                    if (oemWizardMsg.isNotBlank()) {
                        Text(oemWizardMsg, style = MaterialTheme.typography.bodySmall, color = hc.green)
                    }
                    oemGuideSteps.forEachIndexed { idx, step ->
                        Text("${idx + 1}. $step", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                } else {
                    Text(
                        "Play-safe charging-idle mode active (no battery-exemption prompt in Google Play build).",
                        style = MaterialTheme.typography.bodySmall,
                        color = hc.muted
                    )
                }
            }
        }

        // #85 Tier 1 On-Device AI Worker summary
        item {
            HorizonCard {
                Text("ON-DEVICE AI WORKER (TIER 1)", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Text(
                    if (BuildConfig.ENABLE_MICRO_RELAY) {
                        "Active stack: bitnet.cpp 1.58-bit CPU, OCR & charging-idle Federated LoRA (< 37.2°C, <= 15s burst)."
                    } else {
                        "Play-safe mode: light verification & optional Google AI Edge Gallery handoff only."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = hc.text
                )
                Text(
                    "Raw personal files never leave your phone. Only verified safe models (.safetensors / .gguf / .pte) run.",
                    style = MaterialTheme.typography.bodySmall,
                    color = hc.muted
                )
            }
        }

        // #84 Breaking Alerts & Quiet Hours (contextual POST_NOTIFICATIONS)
        item {
            HorizonCard {
                Text("BREAKING ALERTS & QUIET HOURS", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    AlertScope.entries.forEach { scope ->
                        FilterChip(
                            selected = alertPrefs.scope == scope,
                            onClick = {
                                val next = alertPrefs.copy(scope = scope)
                                alertPrefs = next
                                AlertPreferencesStore.save(context, next)
                            },
                            label = { Text(scope.label) }
                        )
                    }
                }
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    AlertUrgency.entries.forEach { urgency ->
                        FilterChip(
                            selected = alertPrefs.urgency == urgency,
                            onClick = {
                                val next = alertPrefs.copy(urgency = urgency)
                                alertPrefs = next
                                AlertPreferencesStore.save(context, next)
                            },
                            label = { Text(urgency.label) }
                        )
                    }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Quiet Hours (22:30–06:30 IST)", style = MaterialTheme.typography.bodySmall, color = hc.text)
                    Switch(
                        checked = alertPrefs.quietHoursEnabled,
                        onCheckedChange = {
                            val next = alertPrefs.copy(quietHoursEnabled = it)
                            alertPrefs = next
                            AlertPreferencesStore.save(context, next)
                        }
                    )
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Allow life-safety alerts during Quiet Hours", style = MaterialTheme.typography.bodySmall, color = hc.text)
                    Switch(
                        checked = alertPrefs.allowLifeSafetyInQuietHours,
                        onCheckedChange = {
                            val next = alertPrefs.copy(allowLifeSafetyInQuietHours = it)
                            alertPrefs = next
                            AlertPreferencesStore.save(context, next)
                        }
                    )
                }
                Button(
                    onClick = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                        ) {
                            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        } else {
                            AlertSyncController.ensureChannels(context)
                            AlertSyncController.schedulePeriodicSync(context)
                            alertStatusMsg = "Breaking alerts active with Quiet Hours (22:30–06:30 IST)."
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                ) { Text("Notify me about my area", color = Color.White) }
                Text(alertStatusMsg, style = MaterialTheme.typography.bodySmall, color = hc.muted)
            }
        }

        // Age & Safety Gate
        item {
            HorizonCard {
                Text("AGE & SAFETY CHECK (DPDP)", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Text(state.ageStatusMessage, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = birthYear, onValueChange = { birthYear = it.filter(Char::isDigit).take(4) }, modifier = Modifier.weight(1f), placeholder = { Text("Birth year (e.g. 1998)") }, singleLine = true)
                    Button(
                        onClick = { onVerifyBirthYear(birthYear) },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) { Text("Check", color = Color.White) }
                }
            }
        }

        // Backup Relays Manager
        item {
            HorizonCard {
                Text("BACKUP RELAYS & MIRRORS", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Text("Public wss:// DNS relays only. Under-18 accounts stay locked to this server.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = relayUrl, onValueChange = { relayUrl = it }, modifier = Modifier.weight(1f), placeholder = { Text("wss://relay.example") }, singleLine = true)
                    Button(
                        onClick = { onAddRelay(relayUrl); relayUrl = "" },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) { Text("Add", color = Color.White) }
                }
                state.customRelays.forEach { url ->
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(url, style = MaterialTheme.typography.bodySmall, color = hc.text, modifier = Modifier.weight(1f))
                        OutlinedButton(onClick = { onRemoveRelay(url) }) { Text("Remove") }
                    }
                }
            }
        }

        // Offline Gazette Search
        item {
            HorizonCard {
                Text("OFFLINE PUBLIC LAWS & GAZETTE", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = gazetteQuery, onValueChange = { gazetteQuery = it }, modifier = Modifier.weight(1f), placeholder = { Text("Search RTI, DPDP, Municipal...") }, singleLine = true)
                    Button(
                        onClick = { onSearchGazette(gazetteQuery) },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) { Text("Search", color = Color.White) }
                }
                state.gazetteResults.forEach { line ->
                    Text("• $line", style = MaterialTheme.typography.bodySmall, color = hc.text)
                }
            }
        }

        // Live Audio, Transparency & Mini-Apps
        item {
            HorizonCard {
                Text("LIVE AUDIO & TRANSPARENCY", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                state.audioRooms.forEach { room ->
                    Text("• $room", style = MaterialTheme.typography.bodySmall, color = hc.text)
                }
                Text(state.transparencySummary, style = MaterialTheme.typography.bodySmall, color = hc.green)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onOpenMiniApp) { Text("Open Water Mini-App") }
                    if (state.miniAppActive) {
                        OutlinedButton(onClick = onCloseMiniApp) { Text("Close") }
                    }
                }
                Text(state.miniAppStatus, style = MaterialTheme.typography.bodySmall, color = hc.muted)
            }
        }
    }
}
