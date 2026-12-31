package org.nostrcivic.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.launch
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.state.HorizonView
import org.nostrcivic.mobile.state.PhotoAttachment
import org.nostrcivic.mobile.state.SionHorizonController
import org.nostrcivic.mobile.state.VaultMode
import org.nostrcivic.mobile.ui.screens.AccountSafetyDialog
import org.nostrcivic.mobile.ui.screens.AdvancedSyncDialog
import org.nostrcivic.mobile.ui.screens.AppsHubScreen
import org.nostrcivic.mobile.ui.screens.BazaarScreen
import org.nostrcivic.mobile.ui.screens.CivicFixScreen
import org.nostrcivic.mobile.ui.screens.DecoyHouseholdLedgerScreen
import org.nostrcivic.mobile.ui.screens.ExploreScreen
import org.nostrcivic.mobile.ui.screens.FeedScreen
import org.nostrcivic.mobile.ui.screens.HelpCenterDialog
import org.nostrcivic.mobile.ui.screens.OnboardingWizardScreen
import org.nostrcivic.mobile.ui.screens.PhoneNodeScreen
import org.nostrcivic.mobile.ui.screens.PinLockScreen
import org.nostrcivic.mobile.ui.screens.PollsScreen
import org.nostrcivic.mobile.ui.screens.PrivateChatScreen
import org.nostrcivic.mobile.ui.theme.HorizonTheme
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun HorizonApp(
    controller: SionHorizonController,
    diskTierLabel: String = "",
    edgeGalleryInstalled: Boolean = false,
    biometricAvailable: Boolean = false,
    onBiometricEnroll: (String, (Boolean) -> Unit) -> Unit = { _, cb -> cb(false) },
    onBiometricUnlock: ((String?) -> Unit) -> Unit = { it(null) },
    onPrivateGoogleClick: () -> Unit = { controller.notifyPrivateGooglePending() },
    onOpenOrGetEdgeGallery: () -> Unit = {},
    onTakeCameraPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onPickGalleryPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onToggleVoiceRecord: (Boolean, (String) -> Unit) -> Unit
) {
    val state by controller.state.collectAsState()
    val spec = controller.spec
    val isRtl = spec.isRtl(state.language)

    HorizonTheme(
        darkTheme = state.darkTheme,
        easyView = state.easyView,
        isRtl = isRtl
    ) {
        val hc = LocalHorizonColors.current

        when (state.vaultMode) {
            VaultMode.DECOY_READ_ONLY -> DecoyHouseholdLedgerScreen()
            VaultMode.LOCKED -> {
                PinLockScreen(
                    errorBanner = state.errorBanner,
                    biometricEnabled = state.biometricEnabled && biometricAvailable,
                    onBiometricUnlock = {
                        onBiometricUnlock { decryptedPin ->
                            if (!decryptedPin.isNullOrEmpty()) {
                                // Always unlock through Rust Argon2id + lockout + clock-rollback + duress wipe!
                                controller.unlockWithPin(decryptedPin)
                            }
                        }
                    },
                    onOpenHelp = { controller.setHelpDialogVisible(true) },
                    onUnlock = controller::unlockWithPin
                )
                if (state.showHelpDialog) {
                    HelpCenterDialog(onDismiss = { controller.setHelpDialogVisible(false) })
                }
            }
            VaultMode.UNLOCKED -> {
                // Guest Browsing First: ONLY show OnboardingWizardScreen when user explicitly opens Sign In
                // or taps an interactive action (never trap visitors on a welcome wall!).
                if (state.showOnboardingSheet) {
                    val uiScope = rememberCoroutineScope()
                    OnboardingWizardScreen(
                        state = state,
                        spec = spec,
                        biometricAvailable = biometricAvailable,
                        onSelectLanguage = controller::setLanguage,
                        onToggleEasyView = controller::toggleEasyView,
                        onCheckHandle = controller::checkHandleAvailability,
                        onSaveNameAndHandle = controller::saveOnboardingNameAndHandle,
                        onEnableBiometric = { pinForWrap, onDone ->
                            onBiometricEnroll(pinForWrap) { ok ->
                                if (ok) {
                                    controller.enableBiometric { uiScope.launch { onDone() } }
                                }
                            }
                        },
                        onSaveSinglePin = { pin, onDone ->
                            controller.saveSinglePin(pin) { uiScope.launch { onDone() } }
                        },
                        onRequestBackupWords = controller::requestBackupWords,
                        onRestoreWords = { words, onDone ->
                            controller.restoreFromWords(words) { uiScope.launch { onDone() } }
                        },
                        onOpenHelp = { controller.setHelpDialogVisible(true) },
                        onOpenAdvanced = { controller.setAdvancedDialogVisible(true) },
                        onOpenQrScanner = { controller.setQrScannerVisible(true) },
                        onOpenExtraLock = {
                            controller.finishOnboarding()
                            controller.setAccountDialogVisible(true)
                        },
                        onRequestEmailOtp = controller::requestEmailOtp,
                        onVerifyEmailOtp = controller::verifyEmailOtp,
                        onDismiss = controller::dismissOnboardingSheet,
                        onPrivateGoogleClick = onPrivateGoogleClick,
                        onFinish = controller::finishOnboarding
                    )
                    if (state.showHelpDialog) {
                        HelpCenterDialog(onDismiss = { controller.setHelpDialogVisible(false) })
                    }
                    if (state.showAdvancedDialog) {
                        AdvancedSyncDialog(
                            state = state,
                            onCreatePairQr = controller::createDevicePairQr,
                            onOpenQrScanner = { controller.setQrScannerVisible(true) },
                            onConnectBunker = controller::connectBunker,
                            onPrivateGoogleClick = onPrivateGoogleClick,
                            onDismiss = { controller.setAdvancedDialogVisible(false) }
                        )
                    }
                    if (state.showQrScannerDialog) {
                        org.nostrcivic.mobile.ui.screens.QrScannerDialog(
                            onScanned = controller::handleQrScanResult,
                            onDismiss = { controller.setQrScannerVisible(false) }
                        )
                    }
                    return@HorizonTheme
                }
                var langMenuOpen by remember { mutableStateOf(false) }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(hc.bg)
                        .statusBarsPadding()
                        .navigationBarsPadding()
                ) {
                    // SiON Horizon Top Pill Header
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(hc.surface)
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.clickable { controller.setView(HorizonView.FEED) }
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(34.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(Brush.linearGradient(listOf(hc.accent, hc.accent2))),
                                contentAlignment = Alignment.Center
                            ) {
                                Text("S", color = Color.White, fontWeight = FontWeight.ExtraBold)
                            }
                            Column {
                                Text("SION", style = MaterialTheme.typography.titleMedium, color = hc.text, fontWeight = FontWeight.Bold)
                                Text(
                                    if (state.relayLive) controller.t("liveOnline", "Live") else controller.t("liveOffline", "Offline Ready"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (state.relayLive) hc.green else hc.muted
                                )
                            }
                        }

                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            HeaderPill("Aa+", active = state.easyView, onClick = controller::toggleEasyView)
                            HeaderPill(if (state.darkTheme) "Light" else "Dark", active = false, onClick = controller::toggleTheme)
                            Box {
                                val langMeta = spec.languageMeta(state.language)
                                val langLabel = if (langMeta.nativeName.length <= 7) langMeta.nativeName else langMeta.code.substringBefore("-").uppercase()
                                HeaderPill(
                                    langLabel,
                                    active = false,
                                    onClick = { langMenuOpen = true }
                                )
                                DropdownMenu(expanded = langMenuOpen, onDismissRequest = { langMenuOpen = false }) {
                                    spec.languages.forEach { lang ->
                                        DropdownMenuItem(
                                            text = { Text("${lang.nativeName} (${lang.englishName})") },
                                            onClick = {
                                                controller.setLanguage(lang.code)
                                                langMenuOpen = false
                                            }
                                        )
                                    }
                                }
                            }
                            if (controller.isSignedIn()) {
                                Box(
                                    modifier = Modifier
                                        .size(34.dp)
                                        .clip(CircleShape)
                                        .background(hc.accentSoft)
                                        .border(1.dp, hc.border, CircleShape)
                                        .clickable { controller.setAccountDialogVisible(true) },
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        state.displayName.take(2).uppercase(),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = hc.accent,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            } else {
                                HeaderPill("Sign In", active = true) {
                                    controller.openOnboardingSheet("Sign in or create an account to post, comment, and chat.")
                                }
                            }
                        }
                    }

                    // Primary 3-Pill Sub-Header (Feed | Explore | Apps)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(hc.surface)
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        NavPill(
                            label = controller.t("navFeed", "Feed"),
                            active = state.activeView == HorizonView.FEED,
                            modifier = Modifier.weight(1f),
                            onClick = { controller.setView(HorizonView.FEED) }
                        )
                        NavPill(
                            label = controller.t("navExplore", "Explore"),
                            active = state.activeView == HorizonView.EXPLORE,
                            modifier = Modifier.weight(1f),
                            onClick = { controller.setView(HorizonView.EXPLORE) }
                        )
                        NavPill(
                            label = controller.t("navApps", "Apps"),
                            active = state.activeView == HorizonView.APPS,
                            modifier = Modifier.weight(1f),
                            onClick = { controller.setView(HorizonView.APPS) }
                        )
                    }

                    // Active View Body (toast/error float as overlay so lists never shift vertically!)
                    Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                        when (state.activeView) {
                            HorizonView.FEED -> FeedScreen(
                                state = state,
                                posts = controller.getVisiblePosts(exploreMode = false),
                                t = controller::t,
                                onSetFilter = controller::setFeedFilter,
                                onSetSort = controller::setFeedSort,
                                onPublish = { txt, ai, att ->
                                    if (controller.requireSignedIn("Sign in or create an account to share a post.")) {
                                        controller.publishPost(txt, ai, att)
                                    }
                                },
                                onLike = { id ->
                                    if (controller.requireSignedIn("Sign in or create an account to react to posts.")) {
                                        controller.toggleLike(id)
                                    }
                                },
                                onReact = { id, rx ->
                                    if (controller.requireSignedIn("Sign in or create an account to react to posts.")) {
                                        controller.toggleReaction(id, rx)
                                    }
                                },
                                onRepost = { id ->
                                    if (controller.requireSignedIn("Sign in or create an account to repost.")) {
                                        controller.toggleRepost(id)
                                    }
                                },
                                onReply = { id, txt ->
                                    if (controller.requireSignedIn("Sign in or create an account to comment or reply.")) {
                                        controller.addReply(id, txt)
                                    }
                                },
                                onFollow = { pk ->
                                    if (controller.requireSignedIn("Sign in or create an account to follow neighbors.")) {
                                        controller.toggleFollow(pk)
                                    }
                                },
                                onTakeCameraPhoto = onTakeCameraPhoto,
                                onPickGalleryPhoto = onPickGalleryPhoto,
                                onToggleVoiceRecord = onToggleVoiceRecord
                            )
                            HorizonView.EXPLORE -> ExploreScreen(
                                state = state,
                                posts = controller.getVisiblePosts(exploreMode = true),
                                t = controller::t,
                                onSearchChange = controller::setSearchQuery
                            )
                            HorizonView.APPS -> AppsHubScreen(
                                state = state,
                                modules = spec.modules,
                                t = controller::t,
                                onOpenView = controller::setView,
                                onToggleModule = controller::setModuleEnabled
                            )
                            HorizonView.CIVIC_FIX -> CivicFixScreen(
                                state = state,
                                spec = spec,
                                t = controller::t,
                                onChangeRole = controller::setReporterRole,
                                onSelectLocation = controller::selectLocation,
                                onSubmitReport = { ruleId, title, summary, att ->
                                    controller.submitCivicReport(ruleId, title, summary, att)
                                },
                                onCosign = controller::cosignIssue,
                                onTakeCameraPhoto = onTakeCameraPhoto,
                                onPickGalleryPhoto = onPickGalleryPhoto,
                                onBack = { controller.setView(HorizonView.FEED) }
                            )
                            HorizonView.POLLS -> PollsScreen(
                                state = state,
                                t = controller::t,
                                onVote = controller::votePoll,
                                onCreatePoll = controller::createPoll,
                                onBack = { controller.setView(HorizonView.FEED) }
                            )
                            HorizonView.BAZAAR -> BazaarScreen(
                                state = state,
                                t = controller::t,
                                onSupportAd = controller::supportLocalAd,
                                onBack = { controller.setView(HorizonView.FEED) }
                            )
                            HorizonView.PRIVATE_CHAT -> PrivateChatScreen(
                                state = state,
                                t = controller::t,
                                onCreateRoom = controller::createChatRoom,
                                onInviteMember = controller::inviteMemberToRoom,
                                onSendRoomMsg = controller::sendGroupMessage,
                                onSendDm = controller::sendDirectMessage,
                                onBack = { controller.setView(HorizonView.FEED) }
                            )
                            HorizonView.PHONE_NODE -> PhoneNodeScreen(
                                state = state,
                                spec = spec,
                                diskTierLabel = diskTierLabel,
                                edgeGalleryInstalled = edgeGalleryInstalled,
                                onOpenOrGetEdgeGallery = onOpenOrGetEdgeGallery,
                                onRunDiagnostics = controller::runDiagnostics,
                                onRunContributionCheck = controller::recordLocalContributionCheck,
                                onUpdateSliders = controller::updateGovernorSliders,
                                onSelectNodePreset = controller::selectNodePreset,
                                onSetDataPlan = controller::setDataPlan,
                                onUpdateEarningsInputs = controller::updateNodeEarningsInputs,
                                onApplyGovernor = controller::applyGovernor,
                                onSetSiraRole = controller::setSiraRole,
                                onSetScraperConsent = controller::setScraperIpConsent,
                                onVerifyBirthYear = controller::verifyBirthYear,
                                onAddRelay = controller::addBackupRelay,
                                onRemoveRelay = controller::removeBackupRelay,
                                onSearchGazette = controller::searchGazette,
                                onOpenMiniApp = controller::openWaterMiniApp,
                                onCloseMiniApp = controller::closeMiniApp,
                                onBack = { controller.setView(HorizonView.FEED) }
                            )
                        }

                        if (!state.errorBanner.isNullOrBlank()) {
                            Surface(
                                modifier = Modifier
                                    .align(Alignment.BottomCenter)
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 6.dp),
                                shape = RoundedCornerShape(14.dp),
                                color = hc.surface,
                                shadowElevation = 6.dp
                            ) {
                                Row(
                                    modifier = Modifier
                                        .background(hc.danger.copy(alpha = 0.16f))
                                        .padding(horizontal = 12.dp, vertical = 8.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(state.errorBanner!!, style = MaterialTheme.typography.bodySmall, color = hc.danger, modifier = Modifier.weight(1f))
                                    TextButton(onClick = controller::clearError) { Text("Dismiss", color = hc.danger) }
                                }
                            }
                        } else if (!state.statusToast.isNullOrBlank()) {
                            Surface(
                                modifier = Modifier
                                    .align(Alignment.BottomCenter)
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 6.dp),
                                shape = RoundedCornerShape(14.dp),
                                color = hc.surface2,
                                shadowElevation = 6.dp
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(state.statusToast!!, style = MaterialTheme.typography.bodySmall, color = hc.text, modifier = Modifier.weight(1f))
                                    TextButton(onClick = controller::clearToast) { Text("OK", color = hc.accent) }
                                }
                            }
                        }
                    }

                    // Floating Bottom App Dock (Apps is in top nav pill; scrollable single-line chips protect 360dp / Aa+)
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        shape = RoundedCornerShape(999.dp),
                        color = hc.surface,
                        tonalElevation = 4.dp,
                        shadowElevation = 6.dp
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState())
                                .padding(horizontal = 6.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            DockChip(controller.t("navFeed", "Feed"), state.activeView == HorizonView.FEED) { controller.setView(HorizonView.FEED) }
                            if ("private_chat" in state.enabledModules) {
                                DockChip("Chat", state.activeView == HorizonView.PRIVATE_CHAT) { controller.setView(HorizonView.PRIVATE_CHAT) }
                            }
                            if ("civic_fix" in state.enabledModules) {
                                DockChip("Civic", state.activeView == HorizonView.CIVIC_FIX) { controller.setView(HorizonView.CIVIC_FIX) }
                            }
                            if ("polls" in state.enabledModules) {
                                DockChip("Polls", state.activeView == HorizonView.POLLS) { controller.setView(HorizonView.POLLS) }
                            }
                            if ("bazaar" in state.enabledModules) {
                                DockChip("Bazaar", state.activeView == HorizonView.BAZAAR) { controller.setView(HorizonView.BAZAAR) }
                            }
                            if ("phone_node" in state.enabledModules) {
                                DockChip("Node", state.activeView == HorizonView.PHONE_NODE) { controller.setView(HorizonView.PHONE_NODE) }
                            }
                        }
                    }
                }

                if (state.showAccountDialog) {
                    AccountSafetyDialog(
                        state = state,
                        biometricAvailable = biometricAvailable,
                        onSaveProfile = controller::saveProfile,
                        onSavePins = { primary, duress -> controller.savePins(primary, duress) },
                        onEnableBiometric = { pin ->
                            val resolved = pin.ifBlank { controller.getVolatileSessionPin() }
                            if (resolved.length < 4) {
                                controller.saveSinglePin("") // triggers clear inline validation error
                            } else {
                                onBiometricEnroll(resolved) { ok ->
                                    if (ok) controller.enableBiometric()
                                }
                            }
                        },
                        onOpenHelp = { controller.setHelpDialogVisible(true) },
                        onOpenAdvanced = { controller.setAdvancedDialogVisible(true) },
                        onLockNow = controller::lockScreen,
                        onDismiss = { controller.setAccountDialogVisible(false) }
                    )
                }
                if (state.showHelpDialog) {
                    HelpCenterDialog(onDismiss = { controller.setHelpDialogVisible(false) })
                }
                if (state.showAdvancedDialog) {
                    AdvancedSyncDialog(
                        state = state,
                        onCreatePairQr = controller::createDevicePairQr,
                        onOpenQrScanner = { controller.setQrScannerVisible(true) },
                        onConnectBunker = controller::connectBunker,
                        onPrivateGoogleClick = onPrivateGoogleClick,
                        onDismiss = { controller.setAdvancedDialogVisible(false) }
                    )
                }
                if (state.showQrScannerDialog) {
                    org.nostrcivic.mobile.ui.screens.QrScannerDialog(
                        onScanned = controller::handleQrScanResult,
                        onDismiss = { controller.setQrScannerVisible(false) }
                    )
                }
            }
        }
    }
}

@Composable
private fun HeaderPill(label: String, active: Boolean, onClick: () -> Unit) {
    val hc = LocalHorizonColors.current
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(if (active) hc.accent else hc.surface2)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp)
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodySmall,
            color = if (active) Color.White else hc.text,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun NavPill(label: String, active: Boolean, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val hc = LocalHorizonColors.current
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(if (active) hc.accentSoft else hc.surface2)
            .clickable(onClick = onClick)
            .padding(vertical = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodySmall,
            color = if (active) hc.accent else hc.muted,
            fontWeight = FontWeight.Bold
        )
    }
}

@Composable
private fun DockChip(label: String, active: Boolean, onClick: () -> Unit) {
    val hc = LocalHorizonColors.current
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(if (active) hc.accent else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 8.dp)
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodySmall,
            color = if (active) Color.White else hc.muted,
            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}
