package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.security.OnboardingV2Helpers
import org.nostrcivic.mobile.spec.UiSpecBundle
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.ui.components.HorizonCard
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

/**
 * Crisp high-contrast Fingerprint vector drawn natively on a solid accent container
 * so it stays clearly visible in both light & dark themes.
 */
@Composable
fun HighContrastFingerprintBadge(modifier: Modifier = Modifier) {
    val hc = LocalHorizonColors.current
    Box(
        modifier = modifier
            .size(48.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(hc.accent2),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.size(28.dp)) {
            val w = size.width
            val h = size.height
            val stroke = Stroke(width = 2.4.dp.toPx(), cap = StrokeCap.Round)
            drawArc(Color.White, 200f, 140f, false, Offset(w * 0.1f, h * 0.08f), Size(w * 0.8f, h * 0.84f), style = stroke)
            drawArc(Color.White, 195f, 150f, false, Offset(w * 0.22f, h * 0.22f), Size(w * 0.56f, h * 0.68f), style = stroke)
            drawArc(Color.White, 180f, 180f, false, Offset(w * 0.34f, h * 0.36f), Size(w * 0.32f, h * 0.44f), style = stroke)
            drawLine(Color.White, Offset(w * 0.5f, h * 0.50f), Offset(w * 0.5f, h * 0.88f), strokeWidth = 2.4.dp.toPx(), cap = StrokeCap.Round)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OnboardingWizardScreen(
    state: HorizonUiState,
    spec: UiSpecBundle,
    biometricAvailable: Boolean,
    onSelectLanguage: (String) -> Unit,
    onToggleEasyView: () -> Unit,
    onCheckHandle: (String) -> Unit,
    onSaveNameAndHandle: (String, String) -> Boolean,
    onEnableBiometric: (String, onDone: () -> Unit) -> Unit,
    onSaveSinglePin: (String, onDone: () -> Unit) -> Unit,
    onRequestBackupWords: () -> Unit,
    onRestoreWords: (String, onDone: () -> Unit) -> Unit,
    onOpenHelp: () -> Unit,
    onOpenAdvanced: () -> Unit,
    onOpenQrScanner: () -> Unit = {},
    onOpenExtraLock: () -> Unit,
    onRequestEmailOtp: (String) -> Unit = {},
    onVerifyEmailOtp: (String, String) -> Unit = { _, _ -> },
    onDismiss: () -> Unit = {},
    onPrivateGoogleClick: () -> Unit,
    onFinish: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var step by remember { mutableIntStateOf(1) } // 1..4, 5=restoreWords
    var showExisting by remember { mutableStateOf(false) }
    var name by remember(state.displayName) {
        mutableStateOf(if (state.displayName == "Citizen") "" else state.displayName)
    }
    var handle by remember(state.handle) {
        mutableStateOf(if (state.handle == "@neighbor") "" else state.handle.trimStart('@'))
    }
    var emailInput by remember { mutableStateOf("") }
    var emailCodeInput by remember { mutableStateOf("") }
    var showPinFallback by remember { mutableStateOf(false) }
    var pinInput by remember { mutableStateOf("") }
    var showPin by remember { mutableStateOf(false) }
    var showEmailOtp by remember { mutableStateOf(false) }
    var showPowerUser by remember { mutableStateOf(false) }
    var wordsInput by remember { mutableStateOf("") }

    LaunchedEffect(state.emailVerified, state.googleReturningUser) {
        if (step == 1 && state.emailVerified && !state.googleReturningUser) {
            step = 2
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(hc.bg)
            .padding(20.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.Center
    ) {
        HorizonCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("SiON Account", style = MaterialTheme.typography.labelLarge, color = hc.muted)
                TextButton(onClick = onDismiss) { Text("× Keep Browsing", color = hc.accent) }
            }
            if (!state.onboardingPromptReason.isNullOrBlank()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(hc.accentSoft)
                        .padding(horizontal = 10.dp, vertical = 8.dp)
                ) {
                    Text(state.onboardingPromptReason, style = MaterialTheme.typography.bodySmall, color = hc.text)
                }
            }
            if (step == 1 || step == 2) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(hc.surface2)
                        .padding(4.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    val isIn = step == 1
                    Button(
                        onClick = { step = 1 },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = if (isIn) hc.accent2 else Color.Transparent),
                        elevation = null
                    ) { Text("Sign In", color = if (isIn) Color.White else hc.muted) }
                    Button(
                        onClick = { step = 2 },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = if (!isIn) hc.accent2 else Color.Transparent),
                        elevation = null
                    ) { Text("Create Account", color = if (!isIn) Color.White else hc.muted) }
                }
            }
            when (step) {
                1 -> {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Box(
                                modifier = Modifier
                                    .size(36.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(hc.accent2),
                                contentAlignment = Alignment.Center
                            ) { Text("S", color = Color.White, fontWeight = FontWeight.ExtraBold) }
                            Text("Welcome back to SiON", style = MaterialTheme.typography.titleMedium, color = hc.text, fontWeight = FontWeight.Bold)
                        }
                        OutlinedButton(onClick = onToggleEasyView) {
                            Text(if (state.easyView) "Aa+ ON" else "Aa+")
                        }
                    }

                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        spec.languages.take(6).forEach { lang ->
                            val active = lang.code == state.language
                            OutlinedButton(
                                onClick = { onSelectLanguage(lang.code) },
                                colors = if (active) ButtonDefaults.outlinedButtonColors(containerColor = hc.accent.copy(alpha = 0.14f)) else ButtonDefaults.outlinedButtonColors()
                            ) { Text(lang.nativeName, maxLines = 1) }
                        }
                    }

                    if (state.emailOtpStatus.isNotBlank()) {
                        Text(
                            state.emailOtpStatus,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (state.emailVerified) hc.green else hc.muted
                        )
                    }

                    Button(
                        onClick = onOpenQrScanner,
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) { Text("Link from Other Phone (Scan QR)", color = Color.White) }

                    OutlinedButton(onClick = onPrivateGoogleClick, modifier = Modifier.fillMaxWidth()) {
                        Text("Continue with Google (Private · Zero Email Stored)")
                    }

                    OutlinedButton(onClick = { step = 5 }, modifier = Modifier.fillMaxWidth()) {
                        Text("Restore with Backup Word Card (12 Words)")
                    }

                    TextButton(onClick = { showPowerUser = !showPowerUser }) {
                        Text(if (showPowerUser) "Hide Power-User Signers" else "Power Users: External Signer (bunker://)", color = hc.muted)
                    }
                    if (showPowerUser) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(onClick = onOpenQrScanner, modifier = Modifier.fillMaxWidth()) {
                                Text("Scan bunker:// External Signer QR")
                            }
                            OutlinedButton(onClick = onOpenAdvanced, modifier = Modifier.fillMaxWidth()) {
                                Text("Manual Pairing & Advanced Options")
                            }
                        }
                    }
                }

                2 -> {
                    Text("Step 1 of 2", style = MaterialTheme.typography.labelMedium, color = hc.muted)
                    Text("What should we call you?", style = MaterialTheme.typography.titleLarge, color = hc.text, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("Your Name") },
                        placeholder = { Text("Ramesh Sharma") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = handle,
                        onValueChange = {
                            handle = it.lowercase().trimStart('@')
                            onCheckHandle(handle)
                        },
                        label = { Text("Pick a Username") },
                        placeholder = { Text("ramesh") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (state.handleCheckMessage.isNotBlank()) {
                        Text(
                            state.handleCheckMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (state.handleAvailable == true) hc.green else hc.muted
                        )
                    }
                    if (state.handleSuggestions.isNotEmpty()) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            state.handleSuggestions.forEach { sug ->
                                OutlinedButton(onClick = {
                                    handle = sug
                                    onCheckHandle(sug)
                                }) { Text("@$sug") }
                            }
                        }
                    }
                    // Primary 1-tap Private Google verification directly on Step 1
                    OutlinedButton(onClick = onPrivateGoogleClick, modifier = Modifier.fillMaxWidth()) {
                        Text("Verify Privately with Google (1 Tap · Zero Email Stored)")
                    }
                    TextButton(onClick = { showEmailOtp = !showEmailOtp }) {
                        Text(if (showEmailOtp) "Hide Email Code" else "Or verify with a 6-digit Email Code", color = hc.muted)
                    }
                    if (showEmailOtp) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(hc.surface2)
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text("Gmail / Email Verification (Zero Email Stored)", style = MaterialTheme.typography.labelMedium, color = hc.muted)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedTextField(
                                    value = emailInput,
                                    onValueChange = { emailInput = it },
                                    label = { Text("you@gmail.com") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f)
                                )
                                OutlinedButton(onClick = { onRequestEmailOtp(emailInput) }) { Text("Send") }
                            }
                            if (!state.emailVerified) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    OutlinedTextField(
                                        value = emailCodeInput,
                                        onValueChange = { emailCodeInput = it.filter(Char::isDigit).take(6) },
                                        label = { Text("6-digit code") },
                                        singleLine = true,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Button(
                                        onClick = { onVerifyEmailOtp(emailInput, emailCodeInput) },
                                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                                    ) { Text("Verify", color = Color.White) }
                                }
                            }
                        }
                    }
                    if (state.emailOtpStatus.isNotBlank()) {
                        Text(state.emailOtpStatus, style = MaterialTheme.typography.bodySmall, color = if (state.emailVerified) hc.green else hc.muted)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { step = 1 }) { Text("← Back") }
                        Button(
                            onClick = {
                                if (onSaveNameAndHandle(name, handle)) {
                                    step = 3
                                }
                            },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                        ) { Text("Looks Good →", color = Color.White) }
                    }
                }

                3 -> {
                    Text("Step 2 of 2 · Easy Unlock", style = MaterialTheme.typography.labelMedium, color = hc.muted)
                    Text("Unlock with Your Fingerprint", style = MaterialTheme.typography.titleLarge, color = hc.text, fontWeight = FontWeight.Bold)
                    Text("Unlock SiON with a tap — no password to remember.", style = MaterialTheme.typography.bodyMedium, color = hc.muted)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(hc.surface2)
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        HighContrastFingerprintBadge()
                        Column {
                            Text("Fingerprint / Face Unlock", style = MaterialTheme.typography.titleSmall, color = hc.text, fontWeight = FontWeight.Bold)
                            Text("Quick, private, stays on your device", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                        }
                    }
                    OutlinedTextField(
                        value = pinInput,
                        onValueChange = { pinInput = it },
                        label = { Text("Simple 6-digit PIN") },
                        visualTransformation = if (showPin) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            TextButton(onClick = { showPin = !showPin }) {
                                Text(if (showPin) "Hide" else "Show")
                            }
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (biometricAvailable) {
                        Button(
                            onClick = {
                                val p = pinInput
                                onSaveSinglePin(p) {
                                    onEnableBiometric(p) { step = 4 }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                        ) { Text("Save PIN & Turn On Fingerprint", color = Color.White) }
                        OutlinedButton(
                            onClick = { onSaveSinglePin(pinInput) { step = 4 } },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Save PIN Only →") }
                    } else {
                        Button(
                            onClick = { onSaveSinglePin(pinInput) { step = 4 } },
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                        ) { Text("Save PIN & Continue →", color = Color.White) }
                    }
                    TextButton(onClick = onOpenHelp, modifier = Modifier.align(Alignment.CenterHorizontally)) {
                        Text("How does SiON keep my account safe?", color = hc.accent)
                    }
                }

                4 -> {
                    Text("✓ Welcome to SiON!", style = MaterialTheme.typography.titleLarge, color = hc.green, fontWeight = FontWeight.Bold)
                    Text("${state.displayName} (${state.handle})", style = MaterialTheme.typography.titleMedium, color = hc.text)
                    Text("Optional — do whenever you like:", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    if (!state.backupWordsPreview.isNullOrBlank()) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(hc.surface2)
                                .padding(12.dp)
                        ) {
                            Text("Your Backup Word Card (write on paper):", style = MaterialTheme.typography.labelMedium, color = hc.text, fontWeight = FontWeight.Bold)
                            Text(state.backupWordsPreview, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace, color = hc.text)
                        }
                    }
                    OutlinedButton(onClick = onRequestBackupWords, modifier = Modifier.fillMaxWidth()) {
                        Text("Save Backup Word Card (12 Words)")
                    }
                    OutlinedButton(onClick = onOpenAdvanced, modifier = Modifier.fillMaxWidth()) {
                        Text("Link Another Device (QR Code)")
                    }
                    OutlinedButton(onClick = onOpenExtraLock, modifier = Modifier.fillMaxWidth()) {
                        Text("Extra Privacy Lock (Optional)")
                    }
                    Button(
                        onClick = onFinish,
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                    ) { Text("Open SiON →", color = Color.White) }
                }

                5 -> {
                    val wordCount = wordsInput.trim().split(Regex("\\s+")).filter { it.isNotBlank() }.size
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Restore with Backup Word Card", style = MaterialTheme.typography.titleMedium, color = hc.text, fontWeight = FontWeight.Bold)
                        Text("$wordCount / 12", style = MaterialTheme.typography.labelMedium, color = if (wordCount == 12) hc.green else hc.muted, fontWeight = FontWeight.Bold)
                    }
                    Text("Enter your 12 saved words separated by spaces.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    OutlinedTextField(
                        value = wordsInput,
                        onValueChange = { wordsInput = it },
                        label = { Text("12 Backup Words") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { step = 1 }) { Text("← Back") }
                        Button(
                            onClick = { onRestoreWords(wordsInput) { step = 3 } },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                        ) { Text("Restore Account", color = Color.White) }
                    }
                }
            }

            if (!state.errorBanner.isNullOrBlank()) {
                Text(state.errorBanner, color = hc.danger, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
fun HelpCenterDialog(onDismiss: () -> Unit) {
    val hc = LocalHorizonColors.current
    var expandedId by remember { mutableStateOf(OnboardingV2Helpers.HELP_ARTICLES.first().id) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("How SiON Keeps You Safe") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OnboardingV2Helpers.HELP_ARTICLES.forEach { art ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(hc.surface2)
                            .clickable { expandedId = if (expandedId == art.id) "" else art.id }
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(art.title, style = MaterialTheme.typography.titleSmall, color = hc.text, fontWeight = FontWeight.Bold)
                        if (expandedId == art.id) {
                            Text(art.body, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}

@Composable
fun AdvancedSyncDialog(
    state: HorizonUiState,
    onCreatePairQr: () -> Unit = {},
    onOpenQrScanner: () -> Unit = {},
    onConnectBunker: (String) -> Unit,
    onPrivateGoogleClick: () -> Unit,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var bunkerInput by remember { mutableStateOf("") }
    val shareHandle = "${state.handle.trimStart('@')}@siranetwork.org"
    val qrBitmap = remember(state.pairQrUri) {
        state.pairQrUri?.let { uri ->
            runCatching { org.nostrcivic.mobile.security.QrPairingCodec.encodeQrBitmap(uri, 420) }.getOrNull()
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Sync, Backup & Advanced") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Column(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(hc.surface2).padding(10.dp)) {
                    Text("Share Your Handle on Other Apps", style = MaterialTheme.typography.labelLarge, color = hc.text, fontWeight = FontWeight.Bold)
                    Text(shareHandle, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = hc.muted)
                }
                Column(
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(hc.surface2).padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text("Link Another Device (QR Code)", style = MaterialTheme.typography.labelLarge, color = hc.text, fontWeight = FontWeight.Bold)
                    Text("Valid for 5 minutes. Encrypted end-to-end before leaving this phone.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    Button(
                        onClick = onCreatePairQr,
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Create Link QR Code", color = Color.White) }
                    OutlinedButton(onClick = onOpenQrScanner, modifier = Modifier.fillMaxWidth()) {
                        Text("Scan QR Code with Camera")
                    }
                    if (qrBitmap != null) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(Color.White)
                                .padding(12.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            androidx.compose.foundation.Image(
                                bitmap = qrBitmap.asImageBitmap(),
                                contentDescription = "Device linking QR code",
                                modifier = Modifier.size(196.dp)
                            )
                        }
                    }
                    if (state.pairStatusMessage.isNotBlank()) {
                        Text(state.pairStatusMessage, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                }
                OutlinedButton(onClick = onPrivateGoogleClick, modifier = Modifier.fillMaxWidth()) {
                    Text("Continue Privately with Google")
                }
                OutlinedTextField(
                    value = bunkerInput,
                    onValueChange = { bunkerInput = it },
                    label = { Text("External Signer (bunker://)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onOpenQrScanner, modifier = Modifier.weight(1f)) {
                        Text("Scan QR")
                    }
                    OutlinedButton(onClick = { onConnectBunker(bunkerInput) }, modifier = Modifier.weight(1f)) {
                        Text("Connect")
                    }
                }
                if (state.bunkerStatus.isNotBlank()) {
                    Text(state.bunkerStatus, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}
