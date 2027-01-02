package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.state.HorizonColorSchemeMode
import org.nostrcivic.mobile.state.HorizonThemePalette
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.state.InactivitySessionGuard
import org.nostrcivic.mobile.ui.components.HorizonCard
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AccountSafetyDialog(
    state: HorizonUiState,
    biometricAvailable: Boolean = false,
    initialTab: String = "account",
    onSaveProfile: (String, String) -> Unit,
    onSavePins: (String, String) -> Unit,
    onEnableBiometric: (String) -> Unit = {},
    onOpenHelp: () -> Unit = {},
    onOpenAdvanced: () -> Unit = {},
    onOpenMutedWords: () -> Unit = {},
    onAddMutedWord: (String) -> Unit = {},
    onRemoveMutedWord: (String) -> Unit = {},
    onUnmuteThread: (String) -> Unit = {},
    onToggleBetaOptIn: () -> Unit = {},
    onSetColorSchemeMode: (HorizonColorSchemeMode) -> Unit = {},
    onSetThemePalette: (HorizonThemePalette) -> Unit = {},
    onSetInactivityTimeoutMs: (Long) -> Unit = {},
    onLockNow: () -> Unit,
    onSignOut: () -> Unit = {},
    onSwitchAccount: () -> Unit = {},
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var name by remember(state.displayName) { mutableStateOf(state.displayName) }
    var handle by remember(state.handle) { mutableStateOf(state.handle) }
    var primaryPin by remember { mutableStateOf("") }
    var duressPin by remember { mutableStateOf("") }
    var showPrimaryPin by remember { mutableStateOf(false) }
    var showDuressPin by remember { mutableStateOf(false) }
    var muteInput by remember { mutableStateOf("") }
    var activeTab by remember(initialTab) { mutableStateOf(initialTab) }
    var confirmExitMode by remember { mutableStateOf<String?>(null) } // "signout" | "switch"

    val tabs = listOf(
        "account" to "Account",
        "security" to "Security",
        "moderation" to "Moderation",
        "preferences" to "Preferences"
    )

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Settings", fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    tabs.forEach { (id, label) ->
                        val selected = activeTab == id
                        Surface(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { activeTab = id }
                                .border(
                                    1.dp,
                                    if (selected) hc.accent else hc.border,
                                    RoundedCornerShape(8.dp)
                                ),
                            color = if (selected) hc.accentSoft else hc.surface2
                        ) {
                            Text(
                                text = label,
                                color = if (selected) hc.accent else hc.muted,
                                fontWeight = FontWeight.SemiBold,
                                style = MaterialTheme.typography.labelSmall,
                                maxLines = 1,
                                modifier = Modifier.padding(vertical = 8.dp, horizontal = 2.dp),
                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                            )
                        }
                    }
                }
                if (!state.accountFeedback.isNullOrBlank()) {
                    val fg = if (state.accountFeedbackIsError) hc.danger else hc.green
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(fg.copy(alpha = 0.14f))
                            .padding(horizontal = 10.dp, vertical = 8.dp)
                    ) {
                        Text(state.accountFeedback, style = MaterialTheme.typography.bodySmall, color = fg, fontWeight = FontWeight.SemiBold)
                    }
                }
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    when (activeTab) {
                        "account" -> {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(hc.surface2)
                                    .padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Box(
                                    modifier = Modifier.size(40.dp).clip(CircleShape).background(hc.accentSoft),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(state.displayName.take(2).uppercase(), color = hc.accent, fontWeight = FontWeight.Bold)
                                }
                                Column {
                                    Text(state.displayName, style = MaterialTheme.typography.bodyMedium, color = hc.text, fontWeight = FontWeight.Bold)
                                    Text(state.handle, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                                }
                            }
                            OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Display Name") }, singleLine = true)
                            OutlinedTextField(value = handle, onValueChange = { handle = it }, label = { Text("Username") }, singleLine = true)
                            OutlinedButton(onClick = { onSaveProfile(name, handle) }, modifier = Modifier.fillMaxWidth()) {
                                Text("Save Profile")
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { confirmExitMode = "switch" }, modifier = Modifier.weight(1f)) {
                                    Text("Switch Account")
                                }
                                OutlinedButton(onClick = { confirmExitMode = "signout" }, modifier = Modifier.weight(1f)) {
                                    Text("Sign Out", color = hc.danger)
                                }
                            }
                        }
                        "security" -> {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                StatusMiniCard("Account PIN", if (state.hasPinsConfigured) "✓ Set" else "Not set", state.hasPinsConfigured, Modifier.weight(1f))
                                StatusMiniCard("Fingerprint", if (state.biometricEnabled) "✓ Active" else "Off", state.biometricEnabled, Modifier.weight(1f))
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                StatusMiniCard("Extra Lock", if (state.hasDuressPinConfigured) "✓ Active" else "Off", state.hasDuressPinConfigured, Modifier.weight(1f))
                                StatusMiniCard("Backup #2", if (state.guardianSynced) "✓ Synced" else "Local", state.guardianSynced, Modifier.weight(1f))
                            }
                            if (biometricAvailable) {
                                OutlinedButton(onClick = { onEnableBiometric(primaryPin) }, modifier = Modifier.fillMaxWidth()) {
                                    Text(if (state.biometricEnabled) "Reset Fingerprint Unlock" else "Turn On Fingerprint Unlock")
                                }
                            }
                            Text(
                                "Set a simple Account PIN to lock SiON. The Extra Privacy PIN is optional — it hides your chats and opens a harmless screen if someone ever forces you to unlock.",
                                style = MaterialTheme.typography.bodySmall,
                                color = hc.muted
                            )
                            OutlinedTextField(
                                value = primaryPin,
                                onValueChange = { primaryPin = it },
                                label = { Text("Account PIN (4+ chars)") },
                                visualTransformation = if (showPrimaryPin) VisualTransformation.None else PasswordVisualTransformation(),
                                trailingIcon = {
                                    TextButton(onClick = { showPrimaryPin = !showPrimaryPin }) {
                                        Text(if (showPrimaryPin) "Hide" else "Show")
                                    }
                                },
                                singleLine = true
                            )
                            OutlinedTextField(
                                value = duressPin,
                                onValueChange = { duressPin = it },
                                label = { Text("Extra Privacy PIN (Optional)") },
                                visualTransformation = if (showDuressPin) VisualTransformation.None else PasswordVisualTransformation(),
                                trailingIcon = {
                                    TextButton(onClick = { showDuressPin = !showDuressPin }) {
                                        Text(if (showDuressPin) "Hide" else "Show")
                                    }
                                },
                                singleLine = true
                            )
                            Text("Auto-lock after inactivity", style = MaterialTheme.typography.labelLarge, color = hc.text, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                InactivitySessionGuard.ALLOWED_TIMEOUTS_MS.forEach { ms ->
                                    val active = state.inactivityTimeoutMs == ms
                                    val lbl = if (ms >= 3_600_000L) "1h" else "${ms / 60_000L}m"
                                    Surface(
                                        modifier = Modifier
                                            .weight(1f)
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable { onSetInactivityTimeoutMs(ms) }
                                            .border(1.dp, if (active) hc.accent else hc.border, RoundedCornerShape(8.dp)),
                                        color = if (active) hc.accentSoft else hc.surface2
                                    ) {
                                        Text(
                                            lbl,
                                            color = if (active) hc.accent else hc.text,
                                            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                            style = MaterialTheme.typography.labelSmall,
                                            modifier = Modifier.padding(vertical = 7.dp),
                                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                        )
                                    }
                                }
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    onClick = {
                                        onSavePins(primaryPin, duressPin)
                                        primaryPin = ""
                                        duressPin = ""
                                    },
                                    modifier = Modifier.weight(1f)
                                ) { Text("Save Lock") }
                                Button(
                                    onClick = onLockNow,
                                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                                    modifier = Modifier.weight(1f)
                                ) { Text("Lock Now", color = Color.White) }
                            }
                            OutlinedButton(onClick = onOpenHelp, modifier = Modifier.fillMaxWidth()) {
                                Text("How SiON Keeps You Safe")
                            }
                            OutlinedButton(onClick = onOpenAdvanced, modifier = Modifier.fillMaxWidth()) {
                                Text("Sync, Backup & Advanced")
                            }
                        }
                        "moderation" -> {
                            Text("Muted Words & Tags", style = MaterialTheme.typography.labelLarge, color = hc.text, fontWeight = FontWeight.Bold)
                            Text("Posts containing these words or #tags are hidden from your feed and Explore.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = muteInput,
                                    onValueChange = { if (it.length <= 64) muteInput = it },
                                    modifier = Modifier.weight(1f),
                                    placeholder = { Text("Word or #tag to mute") },
                                    singleLine = true
                                )
                                Button(
                                    onClick = {
                                        if (muteInput.isNotBlank()) {
                                            onAddMutedWord(muteInput)
                                            muteInput = ""
                                        }
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                                ) { Text("Add", color = Color.White) }
                            }
                            if (state.mutedWords.isEmpty()) {
                                Text("No muted words or tags yet.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                            } else {
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    state.mutedWords.forEach { word ->
                                        OutlinedButton(onClick = { onRemoveMutedWord(word) }) {
                                            Text("$word ×", style = MaterialTheme.typography.bodySmall)
                                        }
                                    }
                                }
                            }
                            Text("Muted Threads", style = MaterialTheme.typography.labelLarge, color = hc.text, fontWeight = FontWeight.Bold)
                            if (state.mutedThreadIds.isEmpty()) {
                                Text("No muted threads.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                            } else {
                                state.mutedThreadIds.forEach { tid ->
                                    val match = state.posts.firstOrNull { it.id.equals(tid, ignoreCase = true) }
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            text = match?.let { "${it.author}: ${it.text.take(40)}" } ?: "Thread ${tid.take(12)}…",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = hc.muted,
                                            modifier = Modifier.weight(1f)
                                        )
                                        TextButton(onClick = { onUnmuteThread(tid) }) {
                                            Text("Unmute", color = hc.accent)
                                        }
                                    }
                                }
                            }
                        }
                        "preferences" -> {
                            Text("Appearance", style = MaterialTheme.typography.labelLarge, color = hc.text, fontWeight = FontWeight.Bold)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                HorizonColorSchemeMode.entries.forEach { mode ->
                                    val active = state.colorSchemeMode == mode
                                    Surface(
                                        modifier = Modifier
                                            .weight(1f)
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable { onSetColorSchemeMode(mode) }
                                            .border(1.dp, if (active) hc.accent else hc.border, RoundedCornerShape(8.dp)),
                                        color = if (active) hc.accentSoft else hc.surface2
                                    ) {
                                        Text(
                                            mode.label,
                                            color = if (active) hc.accent else hc.text,
                                            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                            style = MaterialTheme.typography.labelSmall,
                                            modifier = Modifier.padding(vertical = 8.dp),
                                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                        )
                                    }
                                }
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                HorizonThemePalette.entries.forEach { pal ->
                                    val active = state.themePalette == pal
                                    val swatchColor = when (pal) {
                                        HorizonThemePalette.HORIZON -> Color(0xFF1D4ED8)
                                        HorizonThemePalette.SKYLINE -> Color(0xFF0085FF)
                                        HorizonThemePalette.AMETHYST -> Color(0xFF6364FF)
                                    }
                                    Surface(
                                        modifier = Modifier
                                            .weight(1f)
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable { onSetThemePalette(pal) }
                                            .border(1.dp, if (active) hc.accent else hc.border, RoundedCornerShape(8.dp)),
                                        color = if (active) hc.accentSoft else hc.surface2
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(vertical = 8.dp, horizontal = 6.dp),
                                            horizontalArrangement = Arrangement.Center,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Box(Modifier.size(10.dp).clip(CircleShape).background(swatchColor))
                                            Spacer(Modifier.width(5.dp))
                                            Text(pal.label, style = MaterialTheme.typography.labelSmall, color = hc.text, fontWeight = FontWeight.SemiBold, maxLines = 1)
                                        }
                                    }
                                }
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(hc.surface2)
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("Join Beta Features", style = MaterialTheme.typography.bodyMedium, color = hc.text, fontWeight = FontWeight.SemiBold)
                                    Text("Try upcoming features early", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                                }
                                Switch(checked = state.betaOptIn, onCheckedChange = { onToggleBetaOptIn() })
                            }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
    if (confirmExitMode != null) {
        val isSwitch = confirmExitMode == "switch"
        AlertDialog(
            onDismissRequest = { confirmExitMode = null },
            title = { Text(if (isSwitch) "Switch Account?" else "Sign Out of SiON?") },
            text = {
                Text(
                    if (state.backupConfirmed) {
                        "Clears local session data on this phone only. Your Cloud Backup (Share #2) stays safe so you can sign back in anytime."
                    } else {
                        "Save a backup first! You have not saved a Fingerprint, 12-Word Card, or linked a second device yet. Signing out now could lock you out permanently."
                    }
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmExitMode = null
                    if (isSwitch) onSwitchAccount() else onSignOut()
                }) { Text(if (isSwitch) "Sign Out & Switch" else "Sign Out Locally", color = hc.danger) }
            },
            dismissButton = {
                TextButton(onClick = { confirmExitMode = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun StatusMiniCard(label: String, value: String, active: Boolean, modifier: Modifier = Modifier) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(hc.surface2)
            .padding(horizontal = 10.dp, vertical = 6.dp)
    ) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = hc.muted)
        Text(
            value,
            style = MaterialTheme.typography.labelMedium,
            color = if (active) hc.green else hc.muted,
            fontWeight = FontWeight.Bold
        )
    }
}

/**
 * Clean branded normal unlock screen (Fingerprint + PIN).
 * `DecoyHouseholdLedgerScreen()` is strictly reserved for `VaultMode.DECOY_READ_ONLY`!
 */
@Composable
fun PinLockScreen(
    errorBanner: String?,
    biometricEnabled: Boolean = false,
    onBiometricUnlock: () -> Unit = {},
    onOpenHelp: () -> Unit = {},
    onUnlock: (String) -> Unit
) {
    val hc = LocalHorizonColors.current
    var pin by remember { mutableStateOf("") }
    var showPin by remember { mutableStateOf(false) }
    Column(
        modifier = Modifier.fillMaxSize().background(hc.bg).padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        HorizonCard {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(hc.accent2),
                    contentAlignment = Alignment.Center
                ) { Text("S", color = Color.White, fontWeight = FontWeight.ExtraBold) }
                Column {
                    Text("Unlock SiON", style = MaterialTheme.typography.titleLarge, color = hc.text, fontWeight = FontWeight.Bold)
                    Text("Unlock SiON with a tap — no password to remember.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
            }
            if (biometricEnabled) {
                Button(
                    onClick = onBiometricUnlock,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        HighContrastFingerprintBadge(modifier = Modifier.size(32.dp))
                        Text("Unlock with Fingerprint", color = Color.White)
                    }
                }
            }
            OutlinedTextField(
                value = pin,
                onValueChange = { pin = it },
                modifier = Modifier.fillMaxWidth(),
                visualTransformation = if (showPin) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    TextButton(onClick = { showPin = !showPin }) {
                        Text(if (showPin) "Hide" else "Show")
                    }
                },
                placeholder = { Text("Enter your PIN") },
                singleLine = true,
                shape = RoundedCornerShape(HorizonShapeTokens.inputDp.dp)
            )
            if (!errorBanner.isNullOrBlank()) {
                Text(errorBanner, color = hc.danger, style = MaterialTheme.typography.bodySmall)
            }
            Button(
                onClick = { onUnlock(pin.trim()); pin = "" },
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
            ) { Text("Unlock", color = Color.White) }
            TextButton(onClick = onOpenHelp, modifier = Modifier.align(Alignment.CenterHorizontally)) {
                Text("How does SiON keep my account safe?", color = hc.accent)
            }
        }
    }
}

/**
 * Extra Privacy Lock decoy screen (strictly shown ONLY after entering Extra Privacy PIN / `DECOY_READ_ONLY`).
 * ZERO navigation tabs, ZERO hints of SiON.
 */
@Composable
fun DecoyHouseholdLedgerScreen() {
    val hc = LocalHorizonColors.current
    val items = listOf(
        "Rice & Wheat Flour (10 kg)" to "Rs 640",
        "Milk & Dairy (Weekly)" to "Rs 490",
        "Cooking Oil & Pulses" to "Rs 520",
        "Fresh Vegetables & Fruits" to "Rs 380",
        "Cooking Gas & Electricity" to "Rs 1,240"
    )
    Column(
        modifier = Modifier.fillMaxSize().background(hc.bg).padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        HorizonCard {
            Text("Daily Household Ledger", style = MaterialTheme.typography.titleLarge, color = hc.text)
            Text("Monthly Grocery & Utility Estimate", style = MaterialTheme.typography.bodySmall, color = hc.muted)
            items.forEach { (label, cost) ->
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(label, style = MaterialTheme.typography.bodyMedium, color = hc.text)
                    Text(cost, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Bold, color = hc.text)
                }
            }
        }
    }
}
