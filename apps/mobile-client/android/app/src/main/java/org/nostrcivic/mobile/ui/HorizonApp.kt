package org.nostrcivic.mobile.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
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
import androidx.compose.ui.platform.LocalContext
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
    val context = LocalContext.current

    HorizonTheme(
        darkTheme = state.darkTheme,
        easyView = state.easyView,
        isRtl = isRtl,
        palette = state.themePalette,
        colorSchemeMode = state.colorSchemeMode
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
                var menuOpen by remember { mutableStateOf(false) }
                var langMenuOpen by remember { mutableStateOf(false) }
                var showMutedWordsDialog by remember { mutableStateOf(false) }
                var headerConfirmExitMode by remember { mutableStateOf<String?>(null) } // "signout" | "switch"
                val viewTitle = when (state.activeView) {
                    HorizonView.FEED -> controller.t("navFeed", "Home")
                    HorizonView.EXPLORE -> controller.t("navExplore", "Explore")
                    HorizonView.CIVIC_FIX -> "Civic"
                    HorizonView.PRIVATE_CHAT -> "Messages"
                    HorizonView.APPS -> controller.t("navApps", "Apps")
                    HorizonView.POLLS -> "Polls"
                    HorizonView.BAZAAR -> "Bazaar"
                    HorizonView.PHONE_NODE -> "Phone Node"
                    HorizonView.PROFILE -> "Profile"
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(hc.bg)
                        .statusBarsPadding()
                        .navigationBarsPadding()
                ) {
                    // Slim Mobile Top Bar (matches Web PWA v38 / X.com mockup 1:1)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(hc.surface)
                            .padding(horizontal = 12.dp, vertical = 8.dp),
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
                                    .size(32.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(hc.accent2),
                                contentAlignment = Alignment.Center
                            ) {
                                Text("S", color = Color.White, fontWeight = FontWeight.ExtraBold)
                            }
                            Column {
                                Text(viewTitle, style = MaterialTheme.typography.titleMedium, color = hc.text, fontWeight = FontWeight.Bold)
                                Text(
                                    if (state.relayLive) controller.t("liveOnline", "Live") else controller.t("liveOffline", "Offline Ready"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (state.relayLive) hc.green else hc.muted
                                )
                            }
                        }

                        // SINGLE Combined Account + Menu pill (Theme, Aa+, Language, Beta, Sign In/Account)
                        Box {
                            Row(
                                modifier = Modifier
                                    .clip(CircleShape)
                                    .background(hc.surface2)
                                    .border(1.dp, hc.border, CircleShape)
                                    .clickable { menuOpen = true }
                                    .padding(start = 10.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text("☰", style = MaterialTheme.typography.bodyMedium, color = hc.text)
                                Box(
                                    modifier = Modifier
                                        .size(28.dp)
                                        .clip(CircleShape)
                                        .background(hc.accent2),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        if (controller.isSignedIn()) state.displayName.take(2).uppercase() else "?",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color.White,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            if (controller.isSignedIn()) "Account & Safety Lock" else "Sign In / Join SiON",
                                            color = hc.accent,
                                            fontWeight = FontWeight.Bold
                                        )
                                    },
                                    onClick = {
                                        menuOpen = false
                                        if (controller.isSignedIn()) {
                                            controller.setAccountDialogVisible(true)
                                        } else {
                                            controller.openOnboardingSheet("Sign in or create an account to post, comment, and chat.")
                                        }
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("Appearance: ${state.themePalette.label} · ${state.colorSchemeMode.label}") },
                                    onClick = {
                                        val entries = org.nostrcivic.mobile.state.HorizonThemePalette.entries
                                        val next = entries[(entries.indexOf(state.themePalette) + 1) % entries.size]
                                        controller.setThemePalette(next)
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("Look: ${state.colorSchemeMode.label}") },
                                    onClick = {
                                        val modes = org.nostrcivic.mobile.state.HorizonColorSchemeMode.entries
                                        val next = modes[(modes.indexOf(state.colorSchemeMode) + 1) % modes.size]
                                        controller.setColorSchemeMode(next)
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("Aa+ Big Text: ${if (state.easyView) "ON" else "OFF"}") },
                                    onClick = { controller.toggleEasyView() }
                                )
                                DropdownMenuItem(
                                    text = { Text("SiON Air Mode: ${if (state.airMode) "ON" else "OFF"}") },
                                    onClick = { controller.toggleAirMode() }
                                )
                                DropdownMenuItem(
                                    text = {
                                        val langMeta = spec.languageMeta(state.language)
                                        Text("Language: ${langMeta.nativeName}")
                                    },
                                    onClick = {
                                        menuOpen = false
                                        langMenuOpen = true
                                    }
                                )
                                if (controller.isSignedIn()) {
                                    DropdownMenuItem(
                                        text = { Text("Muted Words & Threads") },
                                        onClick = { menuOpen = false; showMutedWordsDialog = true }
                                    )
                                    DropdownMenuItem(
                                        text = { Text("Lock Screen") },
                                        onClick = { menuOpen = false; controller.lockScreen() }
                                    )
                                    DropdownMenuItem(
                                        text = { Text("Switch Account") },
                                        onClick = { menuOpen = false; headerConfirmExitMode = "switch" }
                                    )
                                    DropdownMenuItem(
                                        text = { Text("Sign Out", color = hc.danger) },
                                        onClick = { menuOpen = false; headerConfirmExitMode = "signout" }
                                    )
                                }
                                DropdownMenuItem(
                                    text = { Text("About & Help") },
                                    onClick = {
                                        menuOpen = false
                                        controller.setHelpDialogVisible(true)
                                    }
                                )
                            }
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
                                onPublishWithAttachment = { txt, ai, att, photo ->
                                    if (controller.requireSignedIn("Sign in or create an account to share a post.")) {
                                        controller.publishPost(txt, ai, att, photo)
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
                                onReply = { id, txt, parentReplyId ->
                                    if (controller.requireSignedIn("Sign in or create an account to comment or reply.")) {
                                        controller.addReply(id, txt, parentReplyId)
                                    }
                                },
                                onFollow = { pk ->
                                    if (controller.requireSignedIn("Sign in or create an account to follow neighbors.")) {
                                        controller.toggleFollow(pk)
                                    }
                                },
                                onCopyLink = { post ->
                                    val link = "https://sionhub.com/?post=${post.id.lowercase()}"
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                    cm?.setPrimaryClip(ClipData.newPlainText("SiON Post Link", link))
                                    controller.showStatusToast("Post link copied")
                                },
                                onCopyText = { post ->
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                    cm?.setPrimaryClip(ClipData.newPlainText("SiON Post Text", post.text))
                                    controller.showStatusToast("Post text copied")
                                },
                                onSendViaChat = { post, roomId, recipientPk ->
                                    if (controller.requireSignedIn("Sign in to send posts via chat.")) {
                                        controller.sendPostViaChat(post, roomId = roomId, recipientPubkey = recipientPk)
                                    }
                                },
                                onToggleBookmark = controller::toggleBookmark,
                                onTogglePin = controller::togglePinPost,
                                onTranslate = controller::translatePost,
                                onToggleMuteThread = controller::toggleMuteThread,
                                onOpenMutedWords = { showMutedWordsDialog = true },
                                onSaveInteractionGate = controller::savePostInteractionGate,
                                onSetComposerGate = controller::setComposerGate,
                                onStartQuotePost = controller::startQuotePost,
                                onClearQuotePost = controller::clearComposerQuote,
                                onDeletePost = controller::deleteOwnPost,
                                onOpenProfile = controller::openProfile,
                                onConfirmFollowToReply = controller::publishScopedFollowAttestation,
                                onQuickCreateList = {
                                    controller.openProfile(null)
                                    controller.setProfileTab("lists")
                                },
                                onRevealMutedPost = controller::revealMutedPost,
                                myPubkeyHex = controller.getCurrentPubkeyHex(),
                                signedIn = controller.isSignedIn(),
                                onOpenSignIn = { controller.openOnboardingSheet("Sign in to view this post.") },
                                onShare = { post ->
                                    val shareText = if (Regex("^[0-9a-fA-F]{64}$").matches(post.id)) {
                                        "https://sionhub.com/?post=${post.id.lowercase()}"
                                    } else {
                                        "${post.author}: ${post.text.take(180)} — https://sionhub.com/"
                                    }
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                    cm?.setPrimaryClip(ClipData.newPlainText("SiON Post", shareText))
                                    controller.showStatusToast("Link copied to share")
                                    val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                        type = "text/plain"
                                        putExtra(Intent.EXTRA_TEXT, shareText)
                                    }
                                    runCatching { context.startActivity(Intent.createChooser(sendIntent, "Share SiON post")) }
                                },
                                onClearFocusedPost = controller::clearFocusedPost,
                                onLoadMediaBytes = controller::loadVerifiedBlossomImageBytes,
                                onOpenVerifiedMediaUrl = { relUrl ->
                                    val safe = org.nostrcivic.mobile.security.MediaImetaParser.isSafeSameOriginBlossomUrl(relUrl)
                                    if (safe != null) {
                                        val fullUrl = "${org.nostrcivic.mobile.security.MediaImetaParser.DEFAULT_ORIGIN}${safe.first}"
                                        val viewIntent = Intent(Intent.ACTION_VIEW, android.net.Uri.parse(fullUrl))
                                        runCatching { context.startActivity(viewIntent) }
                                            .onFailure { controller.showStatusToast("No app available to open this media.") }
                                    } else {
                                        controller.showStatusToast("Blocked unsafe media link.")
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
                            HorizonView.PROFILE -> org.nostrcivic.mobile.ui.screens.ProfileScreen(
                                state = state,
                                myPubkeyHex = controller.getCurrentPubkeyHex(),
                                onSetTab = controller::setProfileTab,
                                onFollow = controller::toggleFollow,
                                onSaveList = controller::saveUserList,
                                onDeleteList = controller::deleteUserList,
                                onToggleBookmark = controller::toggleBookmark,
                                onTogglePin = controller::togglePinPost,
                                onBack = { controller.setView(HorizonView.FEED) }
                            )
                        }

                        if (showMutedWordsDialog) {
                            org.nostrcivic.mobile.ui.screens.MutedWordsDialog(
                                mutedWords = state.mutedWords,
                                mutedThreadIds = state.mutedThreadIds,
                                posts = state.posts,
                                onAddWord = controller::addMutedWord,
                                onRemoveWord = controller::removeMutedWord,
                                onUnmuteThread = controller::toggleMuteThread,
                                onDismiss = { showMutedWordsDialog = false }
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

                    // Clean 5-Icon Bottom Bar (matches Web PWA v38 / X.com mockup 1:1)
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        color = hc.surface,
                        tonalElevation = 2.dp
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .border(width = 1.dp, color = hc.border, shape = RoundedCornerShape(0.dp))
                                .padding(horizontal = 4.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceEvenly,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            listOf(
                                Triple(HorizonView.FEED, "Home", "⌂"),
                                Triple(HorizonView.EXPLORE, "Explore", "⌕"),
                                Triple(HorizonView.CIVIC_FIX, "Civic", "⛨"),
                                Triple(HorizonView.PRIVATE_CHAT, "Messages", "💬"),
                                Triple(HorizonView.APPS, "Apps", "⊞"),
                                Triple(HorizonView.PROFILE, "Profile", "👤")
                            ).forEach { (dest, label, glyph) ->
                                val active = state.activeView == dest
                                Column(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable {
                                            if (dest == HorizonView.PROFILE) {
                                                if (controller.requireSignedIn("Sign in to view your Profile, Bookmarks & Lists.")) {
                                                    controller.openProfile(null)
                                                }
                                            } else {
                                                controller.setView(dest)
                                            }
                                        }
                                        .padding(vertical = 6.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally
                                ) {
                                    Text(glyph, color = if (active) hc.accent else hc.muted, fontWeight = FontWeight.Bold)
                                    Text(
                                        label,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = if (active) hc.accent else hc.muted,
                                        fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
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
                        onOpenMutedWords = {
                            controller.setAccountDialogVisible(false)
                            showMutedWordsDialog = true
                        },
                        onOpenHelp = { controller.setHelpDialogVisible(true) },
                        onOpenAdvanced = { controller.setAdvancedDialogVisible(true) },
                        onToggleBetaOptIn = controller::toggleBetaOptIn,
                        onSetColorSchemeMode = controller::setColorSchemeMode,
                        onSetThemePalette = controller::setThemePalette,
                        onSetInactivityTimeoutMs = controller::setInactivityTimeoutMs,
                        onLockNow = controller::lockScreen,
                        onSignOut = { controller.signOutLocal(openSignIn = false) },
                        onSwitchAccount = { controller.signOutLocal(openSignIn = true) },
                        onDismiss = { controller.setAccountDialogVisible(false) }
                    )
                }
                if (headerConfirmExitMode != null) {
                    val isSwitch = headerConfirmExitMode == "switch"
                    androidx.compose.material3.AlertDialog(
                        onDismissRequest = { headerConfirmExitMode = null },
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
                                headerConfirmExitMode = null
                                controller.signOutLocal(openSignIn = isSwitch)
                            }) { Text(if (isSwitch) "Sign Out & Switch" else "Sign Out Locally", color = hc.danger) }
                        },
                        dismissButton = {
                            TextButton(onClick = { headerConfirmExitMode = null }) { Text("Cancel") }
                        }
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
                if (state.pendingOverwritePairCode != null) {
                    AlertDialog(
                        onDismissRequest = { controller.cancelPendingQrOverwrite() },
                        title = { Text("Replace Signed-In Account?") },
                        text = { Text("You're already signed in on this device. Linking this QR will replace your local session.") },
                        confirmButton = {
                            Button(onClick = { controller.confirmPendingQrOverwrite() }) {
                                Text("Replace Account")
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { controller.cancelPendingQrOverwrite() }) {
                                Text("Cancel")
                            }
                        }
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
