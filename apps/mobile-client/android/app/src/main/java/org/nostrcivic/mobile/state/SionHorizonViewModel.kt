package org.nostrcivic.mobile.state

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import org.nostrcivic.mobile.data.CivicEngineRepository
import org.nostrcivic.mobile.net.RelayPostEvent
import org.nostrcivic.mobile.net.SionNetworkClient
import org.nostrcivic.mobile.security.MiniAppSandbox
import org.nostrcivic.mobile.security.AltchaSolver
import org.nostrcivic.mobile.security.OnboardingV2Helpers
import org.nostrcivic.mobile.security.RelayUrlValidator
import org.nostrcivic.mobile.security.UnsealResult
import org.nostrcivic.mobile.security.VaultPreferencesStore
import org.nostrcivic.mobile.spec.UiSpecBundle
import org.nostrcivic.mobile.spec.UiSpecLoader
import java.net.URI
import java.security.SecureRandom
import java.util.UUID

enum class HorizonView {
    FEED, EXPLORE, APPS, CIVIC_FIX, POLLS, BAZAAR, PRIVATE_CHAT, PHONE_NODE, PROFILE
}

enum class FeedFilter { FOR_YOU, FOLLOWING, NEARBY }
enum class FeedSort { LATEST, LIKES, NEARBY, POPULAR }
enum class AgeTier { MINOR_UNDER18, ADULT_18_PLUS }
enum class VaultMode { UNLOCKED, LOCKED, DECOY_READ_ONLY }

data class PhotoAttachment(
    val note: String,
    val jpegBytes: ByteArray,
    val rgbWidth: Int,
    val rgbHeight: Int,
    val rgbPreviewBytes: ByteArray
)

data class SocialReply(
    val id: String,
    val author: String,
    val text: String,
    val pubkey: String = "",
    val createdAt: Long = 0L,
    val parentId: String? = null,
    val rootId: String? = null
)

enum class NodePreset(val label: String, val dailyGb: Int, val activeHours: Int, val storageGb: Int, val tempTenthsC: Int, val minBatteryPct: Int) {
    OPTIMAL("Optimal", 5, 6, 10, 370, 30),
    HIGH_EARNING("High-Earning", 15, 10, 25, 385, 20),
    CUSTOM("Custom", 5, 6, 10, 370, 30)
}

enum class DataPlanType(val label: String, val allowsCellularCdn: Boolean) {
    UNLIMITED_5G("Unlimited 5G", true),
    FIBER_WIFI("Fiber Wi-Fi", true),
    CAPPED_4G("Capped 4G", false)
}

data class EarningsEstimate(
    val cellularCdnAllowed: Boolean = true,
    val dailyLowInr: Int = 4,
    val dailyHighInr: Int = 7,
    val monthlyLowInr: Int = 146,
    val monthlyHighInr: Int = 213,
    val rechargeCoveragePct: Int = 61,
    val message: String = "Estimated earnings offset ~61% of your ₹349 monthly plan — connect idle Wi-Fi or more hours to earn more."
)

fun computeEarningsEstimate(
    plan: DataPlanType,
    dailyDataCapGb: Int,
    activeHoursPerDay: Int,
    ratePaisePerGib: Int = 200,
    monthlyRechargeInr: Int = 349
): EarningsEstimate {
    if (!plan.allowsCellularCdn) {
        return EarningsEstimate(
            cellularCdnAllowed = false,
            dailyLowInr = 0,
            dailyHighInr = 0,
            monthlyLowInr = 0,
            monthlyHighInr = 0,
            rechargeCoveragePct = 0,
            message = "Cellular CDN paused on capped 4G plan to protect your data pack — switch to Wi-Fi or Unlimited 5G to earn."
        )
    }
    val safeGb = dailyDataCapGb.coerceIn(1, 50).toLong()
    val hourFactorPct = (activeHoursPerDay.coerceIn(1, 24).coerceAtMost(8)).toLong() * 100L / 8L
    val rate = ratePaisePerGib.coerceIn(1, 10_000).toLong()
    val dailyLowPaise = (safeGb * hourFactorPct * 65L * rate) / (100L * 100L)
    val dailyHighPaise = (safeGb * hourFactorPct * 95L * rate) / (100L * 100L)
    val monthlyLowPaise = dailyLowPaise * 30L
    val monthlyHighPaise = dailyHighPaise * 30L
    val coveragePct = if (monthlyRechargeInr > 0) {
        ((monthlyHighPaise * 100L) / (monthlyRechargeInr.toLong() * 100L)).toInt()
    } else 0
    val msg = if (coveragePct >= 100) {
        "Estimated earnings can cover ~$coveragePct% of your ₹$monthlyRechargeInr monthly plan."
    } else {
        "Estimated earnings offset ~$coveragePct% of your ₹$monthlyRechargeInr monthly plan — connect idle Wi-Fi or more hours to earn more."
    }
    return EarningsEstimate(
        cellularCdnAllowed = true,
        dailyLowInr = (dailyLowPaise / 100L).toInt(),
        dailyHighInr = (dailyHighPaise / 100L).toInt(),
        monthlyLowInr = (monthlyLowPaise / 100L).toInt(),
        monthlyHighInr = (monthlyHighPaise / 100L).toInt(),
        rechargeCoveragePct = coveragePct,
        message = msg
    )
}

enum class CivicReactionType(
    val code: String,
    val emoji: String,
    val nip25Content: String,
    val labelKey: String,
    val defaultLabel: String
) {
    SUPPORT("support", "❤️", "+", "reactSupport", "Like"),
    HELPFUL("helpful", "💡", "💡", "reactHelpful", "Insightful"),
    URGENT("urgent", "🚨", "🚨", "reactUrgent", "Urgent"),
    IMPACT("impact", "👀", "👀", "reactImpact", "Happening here too"),
    DISAGREE("disagree", "👎", "👎", "reactDisagree", "Disagree"),
    DISSENT("dissent", "😠", "😠", "reactDissent", "Dissent");

    companion object {
        fun fromCode(code: String?): CivicReactionType? = entries.firstOrNull { it.code == code }
    }
}

data class SocialPost(
    val id: String,
    val author: String,
    val authorPubkey: String,
    val wardId: String,
    val reporterRole: String,
    val text: String,
    val createdAtSec: Long,
    val authorHandle: String = "",
    val likes: Int = 0,
    val likedByMe: Boolean = false,
    val reposts: Int = 0,
    val repostedByMe: Boolean = false,
    val myReactions: Set<CivicReactionType> = emptySet(),
    val reactionCounts: Map<CivicReactionType, Int> = emptyMap(),
    val aiEdited: Boolean = false,
    val attachmentNote: String? = null,
    val fromRelay: Boolean = false,
    val replies: List<SocialReply> = emptyList(),
    val mediaAttachments: List<org.nostrcivic.mobile.security.MediaAttachment> = emptyList(),
    val quarantinedMedia: List<org.nostrcivic.mobile.security.QuarantinedMediaItem> = emptyList(),
    val quotedPostId: String? = null,
    val loggedInOnly: Boolean = false,
    val mentionedPubkeys: List<String> = emptyList()
)

data class CivicIssueItem(
    val id: String,
    val ruleId: String,
    val categoryLabel: String,
    val title: String,
    val summary: String,
    val wardId: String,
    val geohash7: String,
    val reporterRole: String,
    val slaDays: Int,
    val cosigns: Int = 1,
    val attachmentNote: String? = null
)

data class PollItem(
    val id: String,
    val question: String,
    val options: List<Pair<String, Int>>,
    val votedIndex: Int? = null
)

data class BazaarNotice(
    val id: String,
    val shopName: String,
    val detail: String,
    val sponsored: Boolean,
    val rewardPts: Int
)

data class ChatMessage(val id: String, val sender: String, val text: String, val encrypted: Boolean = true)

data class ChatRoom(
    val id: String,
    val name: String,
    val members: List<String>,
    val messages: List<ChatMessage>
)

data class HorizonUiState(
    val activeView: HorizonView = HorizonView.FEED,
    val darkTheme: Boolean = true,
    val colorSchemeMode: HorizonColorSchemeMode = HorizonColorSchemeMode.SYSTEM,
    val themePalette: HorizonThemePalette = HorizonThemePalette.HORIZON,
    val inactivityTimeoutMs: Long = InactivitySessionGuard.DEFAULT_TIMEOUT_MS,
    val easyView: Boolean = false,
    val language: String = "en-IN",
    val vaultMode: VaultMode = VaultMode.UNLOCKED,
    val displayName: String = "Citizen",
    val handle: String = "@neighbor",
    val hasPinsConfigured: Boolean = false,
    val hasDuressPinConfigured: Boolean = false,
    val guardianSynced: Boolean = false,
    val selectedStateCode: String = "KA",
    val selectedCityCode: String = "BLR",
    val selectedWardId: String = "IN-KA-BLR-W148",
    val selectedGeohash7: String = "tdr1v9q",
    val reporterRole: String = "resident",
    val enabledModules: Set<String> = emptySet(),
    val feedFilter: FeedFilter = FeedFilter.FOR_YOU,
    val feedSort: FeedSort = FeedSort.LATEST,
    val searchQuery: String = "",
    val relayLive: Boolean = false,
    val relayEndpoint: String = "",
    val pendingOutboxCount: Int = 0,
    val communityCredits: Int = 120,
    val areaScore: Int = 91,
    val ageTier: AgeTier = AgeTier.MINOR_UNDER18,
    val ageStatusMessage: String = "Fail-closed minor-safe defaults active until birth year verified.",
    val posts: List<SocialPost> = emptyList(),
    val followingPubkeys: Set<String> = emptySet(),
    val issues: List<CivicIssueItem> = emptyList(),
    val polls: List<PollItem> = emptyList(),
    val bazaar: List<BazaarNotice> = emptyList(),
    val claimedNoticeIds: Set<String> = emptySet(),
    val chatInviteCode: String = "",
    val chatRooms: List<ChatRoom> = emptyList(),
    val directMessages: List<ChatMessage> = emptyList(),
    val customRelays: List<String> = emptyList(),
    val batterySlider: Int = 80,
    val storageSlider: Int = 100,
    val tempSlider: Int = 300,
    val offlineSim: Boolean = false,
    val nodePreset: NodePreset = NodePreset.OPTIMAL,
    val dataPlan: DataPlanType = DataPlanType.UNLIMITED_5G,
    val dailyDataCapGb: Int = 5,
    val activeHoursPerDay: Int = 6,
    val storageShareGb: Int = 10,
    val monthlyRechargeInr: Int = 349,
    val earningsEstimate: EarningsEstimate = computeEarningsEstimate(DataPlanType.UNLIMITED_5G, 5, 6, 200, 349),
    val siraRoles: Map<String, Boolean> = emptyMap(),
    val scraperIpConsent: Boolean = false,
    val selfTestResults: List<Pair<String, Boolean>> = emptyList(),
    val governorSummary: String = "",
    val gazetteResults: List<String> = emptyList(),
    val reportsFiledCount: Int = 0,
    val cosignsGivenCount: Int = 0,
    val gazetteSearchesCount: Int = 0,
    val cdnChunksVerified: Int = 0,
    val cdnBytesVerified: Long = 0L,
    val computeTasksDone: Int = 0,
    val lastComputeSummary: String = "No compute task run yet",
    val payoutStatusLabel: String = "Rewards are currently paused (preview)",
    val audioRooms: List<String> = listOf("Sunday Park Cleanup Townhall", "Ward 148 Water Supply Check"),
    val transparencySummary: String = "0 active regional holds · 100% orders logged with SLA clock.",
    val miniAppActive: Boolean = false,
    val miniAppStatus: String = "Mini-apps run isolated with zero key/PIN/chat access.",
    val showAccountDialog: Boolean = false,
    val onboardingComplete: Boolean = false,
    val showOnboardingSheet: Boolean = false,
    val onboardingPromptReason: String? = null,
    val betaOptIn: Boolean = false,
    val airMode: Boolean = false,
    val remoteFlags: Map<String, Boolean> = emptyMap(),
    val externalBunkerConnected: Boolean = false,
    val backupConfirmed: Boolean = false,
    val googleReturningUser: Boolean = false,
    val emailOtpStatus: String = "",
    val emailVerified: Boolean = false,
    val biometricEnabled: Boolean = false,
    val handleCheckMessage: String = "",
    val handleAvailable: Boolean? = null,
    val handleSuggestions: List<String> = emptyList(),
    val backupWordsPreview: String? = null,
    val bunkerStatus: String = "",
    val showHelpDialog: Boolean = false,
    val showAdvancedDialog: Boolean = false,
    val showQrScannerDialog: Boolean = false,
    val pendingOverwritePairCode: org.nostrcivic.mobile.security.QrScanResult.PairCode? = null,
    val pairQrUri: String? = null,
    val pairStatusMessage: String = "",
    val accountFeedback: String? = null,
    val accountFeedbackIsError: Boolean = false,
    val busy: Boolean = false,
    val statusToast: String? = null,
    val errorBanner: String? = null,
    val focusedPostId: String? = null,
    val focusedPostStatus: String? = null,
    val bookmarkedPostIds: Set<String> = emptySet(),
    val pinnedPostByPubkey: Map<String, String> = emptyMap(),
    val mutedThreadIds: Set<String> = emptySet(),
    val mutedWords: List<String> = emptyList(),
    val userLists: Map<String, UserPeopleList> = emptyMap(),
    val postGates: Map<String, PostInteractionGate> = emptyMap(),
    val translatedPosts: Map<String, PostTranslationState> = emptyMap(),
    val translatingPostIds: Set<String> = emptySet(),
    val revealedMutedPostIds: Set<String> = emptySet(),
    val myPublicFollows: Set<String> = emptySet(),
    val publicFollowersOfMe: Set<String> = emptySet(),
    val myScopedFollowAttestations: Set<String> = emptySet(),
    val profileTargetPubkey: String? = null,
    val profileTab: String = "posts",
    val composerGate: PostInteractionGate = PostInteractionGate(postId = ""),
    val composerQuotePost: SocialPost? = null
)

class SionHorizonController(
    val spec: UiSpecBundle,
    private val vault: VaultPreferencesStore,
    private val engineRepo: CivicEngineRepository,
    private val networkClient: SionNetworkClient? = null,
    private val currentYear: Int = 2026,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val ioScope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher),
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val wallClockMs: () -> Long = { System.currentTimeMillis() },
    private val onDuressWipe: () -> Unit = {}
) {
    private val sandbox = MiniAppSandbox(clockMs)

    private val defaultEnabledModules: Set<String> =
        spec.modules.filter { it.required || it.defaultEnabled }.map { it.id }.toSet()

    private val defaultSiraRoles: Map<String, Boolean> =
        spec.siraRoleToggles.associate { it.id to it.default }

    private val unlockLock = Any()
    private val stateMutationLock = Any()
    private var unlockInFlight: Boolean = false
    private var failedUnlockAttempts: Int = 0
    @Volatile private var pendingGoogleNonce: String? = null
    @Volatile private var pendingGoogleState: String? = null
    @Volatile private var pendingGoogleIssuedAtMs: Long = 0L
    private var lockoutUntilWallMs: Long = Long.MIN_VALUE
    private var lastFailWallMs: Long = Long.MIN_VALUE
    private var lockoutUntilMonoMs: Long = Long.MIN_VALUE
    private var vaultImportJob: Job? = null
    // Volatile in-memory session PIN & sealed session timestamps (wiped on lock/duress/signOut)
    @Volatile private var unlockedSessionPin: String = ""
    @Volatile private var pendingAutoUnlockPin: String = ""
    @Volatile private var inMemorySessionSealedAtWallMs: Long = 0L
    @Volatile private var inMemorySessionSealedAtMonoMs: Long = 0L
    @Volatile private var inMemorySessionLastWallMs: Long = 0L
    @Volatile private var inMemorySessionLastMonoMs: Long = 0L
    private var authGeneration: Int = 0

    private val authorProfiles = LinkedHashMap<String, AuthorProfile>(64, 0.75f, true)
    private val authorProfileLock = Any()
    private val pendingRepliesLock = Any()
    private val pendingRepliesByRoot = LinkedHashMap<String, MutableList<SocialReply>>()
    private val pendingPostGatesLock = Any()
    private val pendingPostGates = LinkedHashMap<String, PostInteractionGate>() // "$postId:$authorPubkey"
    private val authorGateListsLock = Any()
    private val authorGateLists = LinkedHashMap<String, List<String>>() // local-only postId -> list d-tags
    private val secureRandom = SecureRandom()
    private val _state = MutableStateFlow(buildInitialState())
    val state: StateFlow<HorizonUiState> = _state.asStateFlow()
    private data class MarmotDmSession(val roomId: String, val sentCount: Int, val hTag: String)
    private data class AuthorProfile(val name: String, val handle: String, val createdAt: Long)
    private val peerKeyPackages = LinkedHashMap<String, String>()
    private val marmotDmRooms = LinkedHashMap<String, MarmotDmSession>()
    private val handledWelcomeIds = LinkedHashSet<String>()
    private val blossomCacheLock = Any()
    private val blossomImageCache = LinkedHashMap<String, ByteArray>(16, 0.75f, true)
    private var blossomCacheBytes: Int = 0
    private val maxBlossomCacheBytes: Int = 16 * 1024 * 1024

    private fun clearBlossomImageCache() {
        synchronized(blossomCacheLock) {
            blossomImageCache.clear()
            blossomCacheBytes = 0
        }
    }
    @Volatile var onDuressWipeHook: () -> Unit = {}
    @Volatile var onSignOutHook: () -> Unit = {}
    @Volatile var onClearUiCachesHook: () -> Unit = {}
    private var searchJob: Job? = null
    private val myReactionEventIds = LinkedHashMap<String, String>()
    private val myRepostEventIds = LinkedHashMap<String, String>()
    private val seenReactionRepostEventIds = LinkedHashSet<String>()
    private val outboxLock = Any()

    private var myPubkeyHex: String = (vault.getUnsealedSecret("guardian_npub_hex") ?: "").trim().lowercase()
    private var privateFollowsUpdatedAt: Long = vault.getString("private_follows_updated_at")?.toLongOrNull() ?: 0L
    private var bookmarksUpdatedAt: Long = vault.getString("bookmarks_updated_at")?.toLongOrNull() ?: 0L
    private var mutesUpdatedAt: Long = vault.getString("mutes_updated_at")?.toLongOrNull() ?: 0L
    private var pinUpdatedAt: Long = vault.getString("pin_updated_at")?.toLongOrNull() ?: 0L
    private var ownMarmotKpPublished = false

    private fun readJsonStringList(key: String): List<String> = runCatching {
        val raw = vault.getString(key) ?: return emptyList()
        val arr = JSONArray(raw)
        (0 until arr.length()).mapNotNull { idx -> arr.optString(idx).takeIf { it.isNotEmpty() } }
    }.getOrDefault(emptyList())

    private fun writeJsonStringList(key: String, values: Collection<String>) {
        val arr = JSONArray().apply { values.forEach { put(it) } }
        vault.putString(key, arr.toString())
    }

    private fun readPinnedPostsMap(): Map<String, String> = runCatching {
        val raw = vault.getString("pinned_posts_json") ?: return emptyMap()
        val obj = JSONObject(raw)
        val out = LinkedHashMap<String, String>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val v = obj.optString(k).lowercase()
            if (isHex64(k) && isHex64(v)) out[k.lowercase()] = v
        }
        out
    }.getOrDefault(emptyMap())

    private fun writePinnedPostsMap(map: Map<String, String>) {
        val obj = JSONObject()
        map.forEach { (k, v) -> obj.put(k.lowercase(), v.lowercase()) }
        vault.putString("pinned_posts_json", obj.toString())
    }

    private fun persistAuthorGateListsLocked() {
        val obj = JSONObject()
        authorGateLists.forEach { (pid, lists) ->
            obj.put(pid, JSONArray().apply { lists.take(MAX_ALLOWED_LIST_D_TAGS).forEach { put(it) } })
        }
        vault.putString("author_gate_lists_json", obj.toString())
    }

    private fun loadAuthorGateLists(): Map<String, List<String>> = runCatching {
        val raw = vault.getString("author_gate_lists_json") ?: return emptyMap()
        val obj = JSONObject(raw)
        val out = LinkedHashMap<String, List<String>>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val pid = keys.next().lowercase()
            if (!isHex64(pid)) continue
            val arr = obj.optJSONArray(pid) ?: continue
            val lists = (0 until arr.length().coerceAtMost(MAX_ALLOWED_LIST_D_TAGS))
                .mapNotNull { arr.optString(it).takeIf { s -> s.isNotEmpty() } }
            if (lists.isNotEmpty()) out[pid] = lists
        }
        out
    }.getOrDefault(emptyMap())

    private fun deriveTranslateEndpoint(): String {
        val fallback = "https://sionhub.com/api/translate"
        val rawRelay = networkClient?.activeRelayUrl?.value ?: return fallback
        return runCatching {
            val uri = URI(rawRelay)
            val host = uri.host ?: return fallback
            val scheme = when (uri.scheme?.lowercase()) {
                "wss" -> "https"
                "ws" -> if (org.nostrcivic.mobile.BuildConfig.DEBUG && (host == "127.0.0.1" || host == "localhost")) "http" else return fallback
                else -> return fallback
            }
            val portPart = if (uri.port != -1) ":${uri.port}" else ""
            "$scheme://$host$portPart/api/translate"
        }.getOrDefault(fallback)
    }

    private fun canonicalDmRoomId(pkA: String, pkB: String): String {
        val a = pkA.trim().lowercase()
        val b = pkB.trim().lowercase()
        val hexRe = Regex("^[0-9a-f]{64}$")
        if (!hexRe.matches(a) || !hexRe.matches(b)) return ""
        return if (a <= b) "dm-${a.take(16)}-${b.take(16)}" else "dm-${b.take(16)}-${a.take(16)}"
    }

    companion object {
        private const val MAX_UNLOCK_ATTEMPTS = 5
        private const val LOCKOUT_DURATION_MS = 30_000L
        private const val VAULT_SNAPSHOT_KEY = "rust_vault_snapshot"
        private const val VAULT_LOCKED_KEY = "vault_locked"
        private const val SESSION_ENVELOPE_KEY = "session_envelope_json"
        private const val PIN_LOCKOUT_STATE_KEY = "pin_lockout_state"
        private const val ONBOARDING_COMPLETE_KEY = "onboarding_complete"
        private const val BIOMETRIC_ENABLED_KEY = "biometric_enabled"
        private const val PENDING_SECRET_HEX_KEY = "pending_secret_hex"
        private const val GUARDIAN_SHARE_KEY = "guardian_cloud_share"
        private const val GUARDIAN_NPUB_KEY = "guardian_npub_hex"
        private const val HAS_DURESS_PIN_KEY = "has_duress_pin"
        private const val PENDING_OUTBOX_KEY = "pending_outbox_v1"
        private const val MAX_OUTBOX_ITEMS = 50
        private const val MAX_OUTBOX_BYTES = 512 * 1024
        private const val GUARDIAN_BASE_URL = "https://sionhub.com/api/guardian"
        private const val COMPLIANCE_UPLOAD_URL = "https://sionhub.com/api/compliance/v1/media/upload"
        private const val GOOGLE_OIDC_REDIRECT_URI = "https://sionhub.com/auth/google/callback"
        private const val GOOGLE_OIDC_TTL_MS = 300_000L
    }

    init {
        loadPersistedLockoutState()
        val sealedSnap = vault.getUnsealedSecret(VAULT_SNAPSHOT_KEY)
        if (!sealedSnap.isNullOrBlank()) {
            val resumePin = pendingAutoUnlockPin.also { pendingAutoUnlockPin = "" }
            val startGen = synchronized(unlockLock) { authGeneration }
            synchronized(unlockLock) {
                vaultImportJob = ioScope.launch(ioDispatcher) {
                    val imported = engineRepo.importVaultSnapshot(sealedSnap)
                    val genAfterImport = synchronized(unlockLock) { authGeneration }
                    if (genAfterImport != startGen) return@launch
                    if (imported.isFailure) {
                        if (resumePin.isNotEmpty()) {
                            lockScreen()
                        }
                        _state.update { it.copy(errorBanner = "Stored vault could not be loaded — enter PIN or re-provision.") }
                    } else if (resumePin.isNotEmpty()) {
                        engineRepo.unlockWithPinFull(resumePin, null)
                            .onSuccess { (mode, revokeTok) ->
                                val genAfterUnlock = synchronized(unlockLock) { authGeneration }
                                if (genAfterUnlock != startGen) return@onSuccess
                                when (mode) {
                                    "PRIMARY_CITIZEN" -> {
                                        synchronized(unlockLock) {
                                            if (authGeneration != startGen) return@onSuccess
                                            unlockedSessionPin = resumePin
                                        }
                                        vault.putBooleanSync(VAULT_LOCKED_KEY, false)
                                        _state.update { it.copy(vaultMode = VaultMode.UNLOCKED, errorBanner = null) }
                                        syncAssignedHandleFromGuardian()
                                    }
                                    "DECOY_READ_ONLY" -> {
                                        val npubForRevoke = vault.getUnsealedSecret(GUARDIAN_NPUB_KEY) ?: myPubkeyHex
                                        if (!revokeTok.isNullOrBlank() && npubForRevoke.length == 64) {
                                            val revokeBody = JSONObject()
                                                .put("npub_hex", npubForRevoke)
                                                .put("auth_token", revokeTok)
                                                .toString()
                                            networkClient?.postBoundedJson("$GUARDIAN_BASE_URL/revoke", revokeBody)
                                        }
                                        triggerAtomicDuressWipe()
                                    }
                                    else -> lockScreen()
                                }
                            }
                            .onFailure {
                                if (synchronized(unlockLock) { authGeneration } == startGen) {
                                    lockScreen()
                                }
                            }
                    }
                }
            }
        } else {
            pendingAutoUnlockPin = ""
        }
    }

    private fun tripFailClosedLockoutLocked() {
        val nowWall = wallClockMs()
        val nowMono = clockMs()
        failedUnlockAttempts = MAX_UNLOCK_ATTEMPTS
        lastFailWallMs = if (lastFailWallMs == Long.MIN_VALUE) nowWall else maxOf(lastFailWallMs, nowWall)
        lockoutUntilWallMs = if (lockoutUntilWallMs == Long.MIN_VALUE) {
            lastFailWallMs + LOCKOUT_DURATION_MS
        } else {
            maxOf(lockoutUntilWallMs, lastFailWallMs + LOCKOUT_DURATION_MS)
        }
        lockoutUntilMonoMs = if (lockoutUntilMonoMs == Long.MIN_VALUE) {
            nowMono + LOCKOUT_DURATION_MS
        } else {
            maxOf(lockoutUntilMonoMs, nowMono + LOCKOUT_DURATION_MS)
        }
        persistLockoutStateLocked()
    }

    private fun loadPersistedLockoutState() {
        val raw = when (val res = vault.getUnsealedSecretResult(PIN_LOCKOUT_STATE_KEY)) {
            is UnsealResult.Missing -> return
            is UnsealResult.Corrupt -> {
                synchronized(unlockLock) { tripFailClosedLockoutLocked() }
                return
            }
            is UnsealResult.Ok -> res.value
        }
        val parts = raw.split('|')
        if (parts.size != 3) {
            synchronized(unlockLock) { tripFailClosedLockoutLocked() }
            return
        }
        val attempts = parts[0].toIntOrNull()
        val until = parts[1].toLongOrNull()
        val lastFail = parts[2].toLongOrNull()
        if (attempts == null || attempts !in 0..MAX_UNLOCK_ATTEMPTS || until == null || lastFail == null) {
            synchronized(unlockLock) { tripFailClosedLockoutLocked() }
            return
        }
        synchronized(unlockLock) {
            failedUnlockAttempts = attempts
            lockoutUntilWallMs = until
            lastFailWallMs = lastFail
        }
    }

    private fun persistLockoutStateLocked() {
        val payload = "$failedUnlockAttempts|$lockoutUntilWallMs|$lastFailWallMs"
        vault.putSealedSecret(PIN_LOCKOUT_STATE_KEY, payload)
    }

    private fun clearLockoutStateLocked() {
        failedUnlockAttempts = 0
        lockoutUntilWallMs = Long.MIN_VALUE
        lastFailWallMs = Long.MIN_VALUE
        lockoutUntilMonoMs = Long.MIN_VALUE
        vault.remove(PIN_LOCKOUT_STATE_KEY)
    }

    private fun buildInitialState(): HorizonUiState {
        val savedLang = vault.getString("lang", "en-IN") ?: "en-IN"
        val savedDark = vault.getBoolean("dark_theme", true)
        val savedSchemeMode = vault.getString("color_scheme_mode")?.let { HorizonColorSchemeMode.fromId(it) }
            ?: HorizonColorSchemeMode.SYSTEM
        val savedPalette = HorizonThemePalette.fromId(vault.getString("theme_palette"))
        val savedIdleTimeout = InactivitySessionGuard.normalizeTimeoutMs(
            vault.getString("inactivity_timeout_ms")?.toLongOrNull() ?: InactivitySessionGuard.DEFAULT_TIMEOUT_MS
        )
        val savedEasy = vault.getBoolean("easy_view", false)
        val savedBeta = vault.getBoolean("beta_opt_in", false)
        val savedAir = vault.getBoolean("air_mode", false)
        val savedName = vault.getString("display_name", "Citizen") ?: "Citizen"
        val savedHandle = vault.getString("handle", "@neighbor") ?: "@neighbor"
        val savedMods = vault.getStringSet("enabled_modules")?.let { raw ->
            val allowed = spec.modules.map { it.id }.toSet()
            val required = spec.modules.filter { it.required }.map { it.id }.toSet()
            (raw.intersect(allowed)) + required
        } ?: defaultEnabledModules
        val savedRelays = vault.getStringSet("custom_relays")?.toList().orEmpty()
        val hasVaultSnapshot = !vault.getUnsealedSecret(VAULT_SNAPSHOT_KEY).isNullOrBlank()
        val wasLocked = vault.getBoolean(VAULT_LOCKED_KEY, hasVaultSnapshot)
        // Purge any legacy unsealed session keys so only the hardware-sealed envelope is trusted.
        vault.remove("session_unlock_pin")
        vault.remove("session_last_active_wall_ms")
        vault.remove("session_last_active_mono_ms")
        val rawEnvelope = if (hasVaultSnapshot && !wasLocked) vault.getUnsealedSecret(SESSION_ENVELOPE_KEY) else null
        val envObj = rawEnvelope?.let { runCatching { JSONObject(it) }.getOrNull() }
        val envPin = envObj?.optString("pin", "") ?: ""
        val envSealedWall = envObj?.optLong("sealedAtWallMs", 0L) ?: 0L
        val envSealedMono = envObj?.optLong("sealedAtMonoMs", 0L) ?: 0L
        val envLastWall = envObj?.optLong("lastWallMs", 0L) ?: 0L
        val envLastMono = envObj?.optLong("lastMonoMs", 0L) ?: 0L
        val sessionValid = envObj != null &&
            envObj.optInt("v", 0) == 1 &&
            envPin.length >= 4 &&
            InactivitySessionGuard.isEnvelopeWithinWindow(
                sealedAtWallMs = envSealedWall,
                sealedAtMonoMs = envSealedMono,
                lastWallMs = envLastWall,
                lastMonoMs = envLastMono,
                nowWallMs = wallClockMs(),
                nowMonoMs = clockMs(),
                timeoutMs = savedIdleTimeout
            )
        if (!sessionValid && !rawEnvelope.isNullOrBlank()) {
            vault.remove(SESSION_ENVELOPE_KEY)
        }
        val savedOnboardingComplete = vault.getBoolean(ONBOARDING_COMPLETE_KEY, hasVaultSnapshot)
        val savedBiometricEnabled = vault.getBoolean(BIOMETRIC_ENABLED_KEY, false)
        val savedBunkerConnected = !vault.getString("external_bunker_pubkey").isNullOrBlank()
        val savedBackupConfirmed = vault.getBoolean("backup_words_confirmed", false) || savedBiometricEnabled || savedBunkerConnected
        val savedHasDuress = vault.getBoolean(HAS_DURESS_PIN_KEY, false)
        val savedGuardianSynced = !vault.getUnsealedSecret(GUARDIAN_SHARE_KEY).isNullOrBlank()
        // Fail closed on cold start: NEVER render UNLOCKED before async import + PIN unlock complete.
        val startMode = when {
            hasVaultSnapshot && sessionValid -> {
                pendingAutoUnlockPin = envPin
                inMemorySessionSealedAtWallMs = envSealedWall
                inMemorySessionSealedAtMonoMs = envSealedMono
                inMemorySessionLastWallMs = envLastWall
                inMemorySessionLastMonoMs = envLastMono
                VaultMode.LOCKED
            }
            hasVaultSnapshot || wasLocked -> VaultMode.LOCKED
            else -> VaultMode.UNLOCKED
        }

        val savedTier = if (vault.getString("age_tier") == "adult18_plus") AgeTier.ADULT_18_PLUS else AgeTier.MINOR_UNDER18
        val savedScraperConsent = vault.getBoolean("scraper_ip_consent", false)
        val savedSiraRoles = spec.siraRoleToggles.associate { role ->
            role.id to vault.getBoolean("sira_role_${role.id}", role.default)
        }
        val savedClaimedAds = vault.getStringSet("claimed_ad_ids").orEmpty()
        val savedReportsCount = vault.getString("contrib_reports")?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val savedCosignsCount = vault.getString("contrib_cosigns")?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val savedGazetteCount = vault.getString("contrib_gazette")?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val savedCdnChunks = vault.getString("contrib_cdn_chunks")?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val savedCdnBytes = vault.getString("contrib_cdn_bytes")?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
        val savedComputeTasks = vault.getString("contrib_compute_tasks")?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val savedComputeLast = vault.getString("contrib_compute_last", "No compute task run yet") ?: "No compute task run yet"
        val savedInvite = vault.getString("invite_code") ?: "SION-${UUID.randomUUID().toString().take(8).uppercase()}"
        vault.putString("invite_code", savedInvite)

        val savedBookmarks = readJsonStringList("bookmarked_post_ids").filter { isHex64(it) }.map { it.lowercase() }.take(MAX_BOOKMARKS).toSet()
        val savedPinned = readPinnedPostsMap()
        val savedMutedThreads = readJsonStringList("muted_thread_ids").filter { isHex64(it) }.map { it.lowercase() }.take(MAX_MUTED_THREADS).toSet()
        val savedMutedWords = readJsonStringList("muted_words_json").map { normalizeMuteWord(it) }.filter { it.isNotEmpty() }.take(MAX_MUTED_WORDS)
        val savedAttestations = readJsonStringList("scoped_follow_attestations").filter { isHex64(it) }.map { it.lowercase() }.toSet()
        synchronized(authorGateListsLock) {
            authorGateLists.clear()
            authorGateLists.putAll(loadAuthorGateLists())
        }

        val now = System.currentTimeMillis() / 1000L
        return HorizonUiState(
            activeView = HorizonView.FEED,
            darkTheme = savedDark,
            colorSchemeMode = savedSchemeMode,
            themePalette = savedPalette,
            inactivityTimeoutMs = savedIdleTimeout,
            easyView = savedEasy,
            betaOptIn = savedBeta,
            airMode = savedAir,
            language = savedLang,
            vaultMode = startMode,
            displayName = savedName,
            handle = savedHandle,
            hasPinsConfigured = hasVaultSnapshot,
            hasDuressPinConfigured = savedHasDuress,
            guardianSynced = vault.getBoolean("guardian_synced", savedGuardianSynced),
            onboardingComplete = savedOnboardingComplete,
            externalBunkerConnected = savedBunkerConnected,
            backupConfirmed = savedBackupConfirmed,
            biometricEnabled = savedBiometricEnabled,
            bookmarkedPostIds = savedBookmarks,
            pinnedPostByPubkey = savedPinned,
            mutedThreadIds = savedMutedThreads,
            mutedWords = savedMutedWords,
            myScopedFollowAttestations = savedAttestations,
            enabledModules = savedMods,
            ageTier = savedTier,
            ageStatusMessage = if (savedTier == AgeTier.ADULT_18_PLUS) "Adult mode verified (18+)." else "Fail-closed minor-safe defaults active until birth year verified.",
            customRelays = savedRelays,
            claimedNoticeIds = savedClaimedAds,
            chatInviteCode = savedInvite,
            siraRoles = savedSiraRoles,
            scraperIpConsent = savedScraperConsent,
            reportsFiledCount = savedReportsCount,
            cosignsGivenCount = savedCosignsCount,
            gazetteSearchesCount = savedGazetteCount,
            cdnChunksVerified = savedCdnChunks,
            cdnBytesVerified = savedCdnBytes,
            computeTasksDone = savedComputeTasks,
            lastComputeSummary = savedComputeLast,
            posts = seedPosts(now),
            issues = seedIssues(),
            polls = seedPolls(),
            bazaar = seedBazaar(),
            chatRooms = emptyList()
        )
    }

    private fun isUnlocked(): Boolean = _state.value.vaultMode == VaultMode.UNLOCKED

    private fun seedPosts(now: Long): List<SocialPost> = listOf(
        SocialPost(
            id = "post-1",
            author = "Ananya Rao",
            authorPubkey = "a1".repeat(32),
            wardId = "IN-KA-BLR-W148",
            reporterRole = "resident",
            text = "Morning walk near Ejipura park—new LED streetlights are working smoothly today! #EveningParkWalk",
            createdAtSec = now - 600,
            likes = 14,
            reposts = 3
        ),
        SocialPost(
            id = "post-2",
            author = "Rohan Kulkarni",
            authorPubkey = "b2".repeat(32),
            wardId = "IN-KA-BLR-W148",
            reporterRole = "visitor",
            text = "Slow traffic near Indiranagar 100ft Road metro exit due to drain maintenance. Take 12th Main if heading east. #MorningTraffic #WaterSupply",
            createdAtSec = now - 1800,
            likes = 27,
            reposts = 9
        ),
        SocialPost(
            id = "post-3",
            author = "Lakshmi General",
            authorPubkey = "c3".repeat(32),
            wardId = "IN-KA-BLR-W150",
            reporterRole = "resident",
            text = "Fresh millet & monsoon supplies stocked for weekend bazaar. Open till 10:30 PM. #LocalBazaar #MonsoonPrep",
            createdAtSec = now - 3600,
            likes = 19,
            reposts = 4
        )
    )

    private fun seedIssues(): List<CivicIssueItem> = listOf(
        CivicIssueItem(
            id = "iss-1",
            ruleId = "INFRA_SEWAGE_001",
            categoryLabel = "Drain / Water Leak",
            title = "Storm drain overflow near school gate",
            summary = "Water collects across the pedestrian crossing after rain.",
            wardId = "IN-KA-BLR-W148",
            geohash7 = "tdr1v9q",
            reporterRole = "resident",
            slaDays = 3,
            cosigns = 11
        ),
        CivicIssueItem(
            id = "iss-2",
            ruleId = "INFRA_ROAD_001",
            categoryLabel = "Road Pothole",
            title = "Deep pothole near bus stop #14",
            summary = "Two-wheelers swerving into oncoming lane during peak hours.",
            wardId = "IN-KA-BLR-W148",
            geohash7 = "tdr1v9q",
            reporterRole = "visitor",
            slaDays = 4,
            cosigns = 7
        )
    )

    private fun seedPolls(): List<PollItem> = listOf(
        PollItem(
            id = "poll-1",
            question = "Which local fix should come first this week?",
            options = listOf("School Drain Repair" to 42, "Main Road Potholes" to 37)
        )
    )

    private fun seedBazaar(): List<BazaarNotice> = listOf(
        BazaarNotice("bz-1", "Lakshmi General & Pharmacy", "Ward 148 · Open till 10:30 PM · Home delivery", true, 40),
        BazaarNotice("bz-2", "Shakti Cycle & EV Repair", "Station Road · Instant puncture & battery check", false, 0)
    )

    fun t(key: String, fallback: String? = null): String = spec.t(_state.value.language, key, fallback)

    fun setView(view: HorizonView) {
        if (!isUnlocked()) return
        val authRequired = view != HorizonView.FEED && view != HorizonView.EXPLORE
        if (authRequired && !requireSignedIn("Sign in or create an account to use Messages, Civic Fix, and Apps.")) return
        _state.update { it.copy(activeView = view, errorBanner = null) }
    }

    fun toggleBetaOptIn() {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in to manage beta feature settings.")) return
        val next = !_state.value.betaOptIn
        vault.putBoolean("beta_opt_in", next)
        _state.update { it.copy(betaOptIn = next) }
    }

    fun toggleAirMode() {
        if (!isUnlocked()) return
        val next = !_state.value.airMode
        vault.putBoolean("air_mode", next)
        _state.update {
            it.copy(
                airMode = next,
                statusToast = if (next) "SiON Air low-data mode ON" else "SiON Air mode OFF"
            )
        }
    }

    fun showStatusToast(msg: String) {
        _state.update { it.copy(statusToast = msg) }
    }

    fun toggleTheme() {
        if (!isUnlocked()) return
        val next = !_state.value.darkTheme
        val nextMode = if (next) HorizonColorSchemeMode.DARK else HorizonColorSchemeMode.LIGHT
        vault.putBoolean("dark_theme", next)
        vault.putString("color_scheme_mode", nextMode.id)
        _state.update { it.copy(darkTheme = next, colorSchemeMode = nextMode) }
    }

    fun setColorSchemeMode(mode: HorizonColorSchemeMode) {
        if (!isUnlocked()) return
        vault.putString("color_scheme_mode", mode.id)
        val isDark = mode == HorizonColorSchemeMode.DARK || (mode == HorizonColorSchemeMode.SYSTEM && _state.value.darkTheme)
        vault.putBoolean("dark_theme", isDark)
        _state.update { it.copy(colorSchemeMode = mode, darkTheme = isDark) }
    }

    fun setThemePalette(palette: HorizonThemePalette) {
        if (!isUnlocked()) return
        vault.putString("theme_palette", palette.id)
        _state.update { it.copy(themePalette = palette) }
    }

    fun setInactivityTimeoutMs(timeoutMs: Long) {
        if (!isUnlocked()) return
        val norm = InactivitySessionGuard.normalizeTimeoutMs(timeoutMs)
        vault.putString("inactivity_timeout_ms", norm.toString())
        _state.update { it.copy(inactivityTimeoutMs = norm, statusToast = "Auto-lock set to ${norm / 60_000L} min") }
        val pin = unlockedSessionPin
        if (pin.length >= 4) {
            persistActiveSession(pin, preserveSealedAt = true)
        }
    }

    private fun persistActiveSession(pin: String, preserveSealedAt: Boolean = false) {
        if (pin.length < 4) return
        val nowWall = wallClockMs()
        val nowMono = clockMs()
        val keptSealedWall = inMemorySessionSealedAtWallMs
        val keptSealedMono = inMemorySessionSealedAtMonoMs
        val useKept = preserveSealedAt &&
            keptSealedWall > 0L &&
            nowWall >= keptSealedWall - InactivitySessionGuard.MAX_CLOCK_ROLLBACK_SKEW_MS &&
            (nowWall - keptSealedWall) <= InactivitySessionGuard.MAX_ABSOLUTE_SESSION_AGE_MS
        val sealedWall = if (useKept) keptSealedWall else nowWall
        val sealedMono = if (useKept && keptSealedMono > 0L) keptSealedMono else nowMono
        inMemorySessionSealedAtWallMs = sealedWall
        inMemorySessionSealedAtMonoMs = sealedMono
        inMemorySessionLastWallMs = nowWall
        inMemorySessionLastMonoMs = nowMono
        val payload = JSONObject()
            .put("v", 1)
            .put("pin", pin)
            .put("sealedAtWallMs", sealedWall)
            .put("sealedAtMonoMs", sealedMono)
            .put("lastWallMs", nowWall)
            .put("lastMonoMs", nowMono)
            .toString()
        vault.putSealedSecret(SESSION_ENVELOPE_KEY, payload)
    }

    private fun clearPersistedSession() {
        inMemorySessionSealedAtWallMs = 0L
        inMemorySessionSealedAtMonoMs = 0L
        inMemorySessionLastWallMs = 0L
        inMemorySessionLastMonoMs = 0L
        vault.remove(SESSION_ENVELOPE_KEY)
        vault.remove("session_unlock_pin")
        vault.remove("session_last_active_wall_ms")
        vault.remove("session_last_active_mono_ms")
    }

    fun recordUserActivity() {
        if (!isUnlocked() || !_state.value.hasPinsConfigured) return
        val nowWall = wallClockMs()
        val nowMono = clockMs()
        val sealedWall = inMemorySessionSealedAtWallMs
        val sealedMono = inMemorySessionSealedAtMonoMs
        val prevWall = inMemorySessionLastWallMs
        val prevMono = inMemorySessionLastMonoMs
        if (!InactivitySessionGuard.isEnvelopeWithinWindow(
                sealedAtWallMs = sealedWall,
                sealedAtMonoMs = sealedMono,
                lastWallMs = prevWall,
                lastMonoMs = prevMono,
                nowWallMs = nowWall,
                nowMonoMs = nowMono,
                timeoutMs = _state.value.inactivityTimeoutMs
            )
        ) {
            lockScreen()
            return
        }
        if (prevWall > 0L && nowWall >= prevWall && (nowWall - prevWall) < 10_000L) return
        if (nowWall >= prevWall) {
            inMemorySessionLastWallMs = nowWall
            inMemorySessionLastMonoMs = nowMono
            val pin = unlockedSessionPin
            if (pin.length >= 4) {
                persistActiveSession(pin, preserveSealedAt = true)
            }
        }
    }

    fun checkInactivityAutoLock() {
        if (!_state.value.hasPinsConfigured || _state.value.vaultMode != VaultMode.UNLOCKED) return
        if (!InactivitySessionGuard.isEnvelopeWithinWindow(
                sealedAtWallMs = inMemorySessionSealedAtWallMs,
                sealedAtMonoMs = inMemorySessionSealedAtMonoMs,
                lastWallMs = inMemorySessionLastWallMs,
                lastMonoMs = inMemorySessionLastMonoMs,
                nowWallMs = wallClockMs(),
                nowMonoMs = clockMs(),
                timeoutMs = _state.value.inactivityTimeoutMs
            )
        ) {
            lockScreen()
        }
    }

    fun toggleEasyView() {
        if (!isUnlocked()) return
        val next = !_state.value.easyView
        vault.putBoolean("easy_view", next)
        _state.update { it.copy(easyView = next) }
    }

    fun setLanguage(code: String) {
        if (!isUnlocked()) return
        if (spec.languages.none { it.code == code }) return
        vault.putString("lang", code)
        _state.update { it.copy(language = code) }
    }

    fun setModuleEnabled(moduleId: String, enabled: Boolean) {
        if (!isUnlocked()) return
        val mod = spec.modules.firstOrNull { it.id == moduleId } ?: return
        if (mod.required) return
        if (mod.requiresMicroRelay && !engineRepo.enableMicroRelay && enabled) {
            _state.update { it.copy(errorBanner = "Background relay is disabled in the Play-safe SiON Horizon build.") }
            return
        }
        val next = _state.value.enabledModules.toMutableSet()
        if (enabled) next.add(moduleId) else next.remove(moduleId)
        vault.putStringSet("enabled_modules", next)
        _state.update {
            it.copy(
                enabledModules = next,
                errorBanner = null,
                statusToast = "${if (enabled) "Enabled" else "Hidden"} ${t(mod.titleKey, mod.id)}"
            )
        }
    }

    fun setFeedFilter(filter: FeedFilter) {
        if (!isUnlocked()) return
        _state.update { it.copy(feedFilter = filter) }
    }

    fun setFeedSort(sort: FeedSort) {
        if (!isUnlocked()) return
        _state.update { it.copy(feedSort = sort) }
    }

    private fun loadOutboxFrames(): MutableList<String> {
        val raw = vault.getUnsealedSecret(PENDING_OUTBOX_KEY) ?: return mutableListOf()
        return runCatching {
            val arr = JSONArray(raw)
            MutableList(arr.length().coerceAtMost(MAX_OUTBOX_ITEMS)) { i -> arr.optString(i) }
                .filterTo(mutableListOf()) { it.isNotBlank() }
        }.getOrDefault(mutableListOf())
    }

    private fun saveOutboxFrames(frames: List<String>) {
        if (frames.isEmpty()) {
            vault.remove(PENDING_OUTBOX_KEY)
            _state.update { it.copy(pendingOutboxCount = 0) }
            return
        }
        val capped = frames.takeLast(MAX_OUTBOX_ITEMS)
        val arr = JSONArray()
        var total = 0
        for (f in capped) {
            total += f.length
            if (total > MAX_OUTBOX_BYTES) break
            arr.put(f)
        }
        vault.putSealedSecret(PENDING_OUTBOX_KEY, arr.toString())
        _state.update { it.copy(pendingOutboxCount = arr.length()) }
    }

    private fun clearOutbox() {
        synchronized(outboxLock) {
            vault.remove(PENDING_OUTBOX_KEY)
        }
        _state.update { it.copy(pendingOutboxCount = 0) }
    }

    private fun publishOrQueueSignedEvent(signedEvent: JSONObject): Boolean {
        val frame = JSONArray().put("EVENT").put(signedEvent).toString()
        val sent = networkClient?.sendEventFrame(frame) ?: false
        if (!sent) {
            synchronized(outboxLock) {
                val cur = loadOutboxFrames()
                cur.add(frame)
                saveOutboxFrames(cur)
            }
        }
        return sent
    }

    private fun flushOutbox() {
        val client = networkClient ?: return
        val remaining = mutableListOf<String>()
        val snapshot = synchronized(outboxLock) { loadOutboxFrames() }
        if (snapshot.isEmpty()) return
        for (frame in snapshot) {
            if (!client.sendEventFrame(frame)) {
                remaining.add(frame)
            }
        }
        synchronized(outboxLock) { saveOutboxFrames(remaining) }
    }

    private suspend fun signEventWithGuardianOrVault(
        kind: Int,
        tags: List<List<String>>,
        content: String,
        nowUtc: Long = wallClockMs() / 1000L
    ): Result<JSONObject> {
        if (_state.value.guardianSynced) {
            val client = networkClient ?: return Result.failure(IllegalStateException("Network client unavailable."))
            val tokInfo = engineRepo.getGuardianAuthToken().getOrElse { return Result.failure(it) }
            val npubHex = tokInfo.optString("npub_xonly_hex")
            val authTok = tokInfo.optString("auth_token")
            if (npubHex.length != 64 || authTok.isBlank()) {
                return Result.failure(IllegalStateException("Guardian session token unavailable."))
            }
            val r1Body = JSONObject()
                .put("npub_hex", npubHex)
                .put("auth_token", authTok)
                .toString()
            val r1Str = client.postBoundedJson("$GUARDIAN_BASE_URL/round1", r1Body).getOrElse {
                return Result.failure(IllegalStateException("Could not reach Guardian signer — action not downgraded: ${it.message}"))
            }
            val r1 = JSONObject(r1Str)
            val begun = engineRepo.frostrRemoteSignBegin(
                createdAt = nowUtc,
                kind = kind,
                tags = tags,
                content = content,
                guardianCommitment = r1.getJSONObject("commitment")
            ).getOrElse { return Result.failure(it) }
            val r2Body = JSONObject()
                .put("npub_hex", npubHex)
                .put("auth_token", authTok)
                .put("session_id", r1.getString("session_id"))
                .put("signing_package", begun.getJSONObject("signing_package"))
                .toString()
            val r2Str = client.postBoundedJson("$GUARDIAN_BASE_URL/round2", r2Body).getOrElse {
                return Result.failure(IllegalStateException("Guardian round2 failed — action not downgraded: ${it.message}"))
            }
            val r2 = JSONObject(r2Str)
            return engineRepo.frostrRemoteSignFinish(
                localSessionId = begun.getString("local_session_id"),
                guardianPartialSig = r2.getJSONObject("partial_signature")
            )
        }
        return if (kind == 1 && tags.none { it.firstOrNull() == "e" || it.firstOrNull() == "quarantined-media" }) {
            val aiEdited = tags.any { it.firstOrNull() == "ai" }
            engineRepo.signSocialNote(content, _state.value.selectedWardId, _state.value.reporterRole, aiEdited, nowUtc)
        } else {
            engineRepo.signPrivacyEvent(kind, tags, content, nowUtc)
        }
    }

    private suspend fun uploadPhotoToCompliance(jpegBytes: ByteArray): Result<JSONObject> {
        val client = networkClient ?: return Result.failure(IllegalStateException("Network unavailable"))
        if (jpegBytes.size > 12 * 1024 * 1024) {
            return Result.failure(IllegalArgumentException("Photo exceeds 12 MiB limit."))
        }
        val b64 = java.util.Base64.getEncoder().encodeToString(jpegBytes)
        val body = JSONObject()
            .put("mime_type", "image/jpeg")
            .put("filename", "photo.jpg")
            .put("image_base64", b64)
            .toString()
        return client.postBoundedJson(COMPLIANCE_UPLOAD_URL, body).mapCatching { JSONObject(it) }
    }

    fun setSearchQuery(q: String) {
        if (!isUnlocked()) return
        _state.update { it.copy(searchQuery = q.take(80)) }
        searchJob?.cancel()
        val clean = q.trim()
        if (clean.length >= 2) {
            searchJob = ioScope.launch(ioDispatcher) {
                kotlinx.coroutines.delay(300L)
                val client = networkClient ?: return@launch
                val encoded = java.net.URLEncoder.encode(clean, "UTF-8")
                client.fetchBoundedJson("https://sionhub.com/api/search?q=$encoded&limit=30").onSuccess { raw ->
                    val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return@onSuccess
                    val arr = obj.optJSONArray("results") ?: return@onSuccess
                    val tookMs = obj.optDouble("took_ms", 0.0)
                    val totalIdx = obj.optInt("total_indexed", 0)
                    val merged = mutableListOf<SocialPost>()
                    for (i in 0 until arr.length()) {
                        val item = arr.optJSONObject(i) ?: continue
                        val id = item.optString("id")
                        if (id.length != 64) continue
                        merged.add(
                            SocialPost(
                                id = id,
                                author = item.optString("authorName", "Member"),
                                authorPubkey = item.optString("pubkey"),
                                wardId = "",
                                reporterRole = "resident",
                                text = item.optString("content"),
                                createdAtSec = item.optLong("created_at"),
                                fromRelay = true
                            )
                        )
                    }
                    if (merged.isNotEmpty() && _state.value.searchQuery.trim().equals(clean, ignoreCase = true)) {
                        _state.update { s ->
                            val existingIds = s.posts.mapTo(mutableSetOf()) { it.id }
                            val novel = merged.filter { it.id !in existingIds }
                            s.copy(
                                posts = s.posts + novel,
                                statusToast = "Found ${merged.size} across $totalIdx posts (${tookMs} ms)"
                            )
                        }
                    }
                }
            }
        }
    }

    fun clearToast() = _state.update { it.copy(statusToast = null) }
    fun clearError() = _state.update { it.copy(errorBanner = null) }

    fun setAccountDialogVisible(visible: Boolean) {
        if (!isUnlocked() && visible) return
        _state.update {
            it.copy(
                showAccountDialog = visible,
                accountFeedback = if (visible) null else it.accountFeedback
            )
        }
    }

    fun getVolatileSessionPin(): String = unlockedSessionPin

    fun setQrScannerVisible(visible: Boolean) {
        _state.update { it.copy(showQrScannerDialog = visible) }
    }

    fun createDevicePairQr() {
        val snap = vault.getUnsealedSecret(VAULT_SNAPSHOT_KEY) ?: ""
        ioScope.launch(ioDispatcher) {
            val keyHex = org.nostrcivic.mobile.security.QrPairingCodec.generateRandomHex(32)
            val claimToken = org.nostrcivic.mobile.security.QrPairingCodec.generateRandomHex(16)
            val claimSha = org.nostrcivic.mobile.security.QrPairingCodec.sha256Hex(claimToken)
            val payload = JSONObject()
                .put("handle", _state.value.handle)
                .put("name", _state.value.displayName)
                .put("pubkeyHex", vault.getUnsealedSecret(GUARDIAN_NPUB_KEY) ?: "")
                .put("snapshot", snap)
                .put("guardianEnrolled", _state.value.guardianSynced)
                .toString()
            val ct = org.nostrcivic.mobile.security.QrPairingCodec.encryptPairingPayload(
                payload,
                org.nostrcivic.mobile.security.QrPairingCodec.hexToBytes(keyHex),
                aad = "SION-QR-PAIR-V2|$claimSha"
            )
            val body = JSONObject()
                .put("ciphertext_b64", ct)
                .put("claim_token_sha256", claimSha)
                .toString()
            val client = networkClient ?: SionNetworkClient()
            client.postBoundedJson("$GUARDIAN_BASE_URL/pair/create", body).onSuccess { respStr ->
                runCatching {
                    val pairId = JSONObject(respStr).getString("pair_id")
                    val uri = org.nostrcivic.mobile.security.QrPairingCodec.buildPairingUri(pairId, claimToken, keyHex)
                    vault.putBoolean("backup_words_confirmed", true)
                    _state.update {
                        it.copy(
                            pairQrUri = uri,
                            backupConfirmed = true,
                            pairStatusMessage = "Scan on your other device · Code $pairId · valid 5 min",
                            errorBanner = null,
                            statusToast = "QR link ready (valid 5 min)"
                        )
                    }
                }.onFailure { err ->
                    _state.update { it.copy(pairStatusMessage = "Invalid response: ${err.message}", errorBanner = "QR creation failed: ${err.message}") }
                }
            }.onFailure { err ->
                _state.update { it.copy(pairStatusMessage = "Could not create QR link: ${err.message}", errorBanner = "Could not create QR link: ${err.message}") }
            }
        }
    }

    fun handleQrScanResult(result: org.nostrcivic.mobile.security.QrScanResult) {
        _state.update { it.copy(showQrScannerDialog = false) }
        when (result) {
            is org.nostrcivic.mobile.security.QrScanResult.BunkerUri -> connectBunker(result.uri)
            is org.nostrcivic.mobile.security.QrScanResult.PairCode -> {
                if (isSignedIn()) {
                    _state.update { it.copy(pendingOverwritePairCode = result) }
                    return
                }
                applyPairCode(result)
            }
            is org.nostrcivic.mobile.security.QrScanResult.Invalid -> {
                _state.update { it.copy(errorBanner = result.error) }
            }
        }
    }

    fun confirmPendingQrOverwrite() {
        val pending = _state.value.pendingOverwritePairCode ?: return
        _state.update { it.copy(pendingOverwritePairCode = null) }
        applyPairCode(pending)
    }

    fun cancelPendingQrOverwrite() {
        _state.update { it.copy(pendingOverwritePairCode = null) }
    }

    internal fun applyPairedPayloadJson(decoded: JSONObject): Result<Unit> {
        val snap = decoded.optString("snapshot", "").trim()
        val hasGuardian = decoded.optBoolean("guardianEnrolled", false)
        if (snap.isNotBlank()) {
            // Validate & seal to Hardware Keystore FIRST, rolling back Keystore if Rust rejects the snapshot
            val prevSnap = vault.getUnsealedSecret(VAULT_SNAPSHOT_KEY)
            if (!vault.putSealedSecret(VAULT_SNAPSHOT_KEY, snap)) {
                return Result.failure(IllegalStateException("Hardware Keystore could not seal paired vault."))
            }
            synchronized(unlockLock) {
                vaultImportJob?.cancel()
                vaultImportJob = null
            }
            engineRepo.importVaultSnapshot(snap).getOrElse { err ->
                if (prevSnap != null) vault.putSealedSecret(VAULT_SNAPSHOT_KEY, prevSnap)
                else vault.remove(VAULT_SNAPSHOT_KEY)
                return Result.failure(err)
            }
            vault.remove("biometric_sealed_pin")
            vault.remove(GUARDIAN_SHARE_KEY)
            clearOutbox()
            synchronized(marmotDmRooms) { marmotDmRooms.clear() }
            synchronized(handledWelcomeIds) { handledWelcomeIds.clear() }
            synchronized(peerKeyPackages) { peerKeyPackages.clear() }
            synchronized(authorProfileLock) { authorProfiles.clear() }
            synchronized(myReactionEventIds) { myReactionEventIds.clear() }
            synchronized(myRepostEventIds) { myRepostEventIds.clear() }
            synchronized(seenReactionRepostEventIds) { seenReactionRepostEventIds.clear() }
            clearBlossomImageCache()
            onClearUiCachesHook()
            privateFollowsUpdatedAt = 0L
            ownMarmotKpPublished = false
            vault.putBoolean(BIOMETRIC_ENABLED_KEY, false)
            vault.putBoolean(HAS_DURESS_PIN_KEY, false)
            vault.putBoolean("guardian_synced", hasGuardian)
            synchronized(unlockLock) {
                clearLockoutStateLocked()
                authGeneration += 1
                pendingAutoUnlockPin = ""
                unlockedSessionPin = ""
            }
            clearPersistedSession()
            vault.putBooleanSync(VAULT_LOCKED_KEY, true)
        }
        val dName = decoded.optString("name", "").take(40)
        val dHandle = decoded.optString("handle", "").take(32)
        val dPub = decoded.optString("pubkeyHex", "")
        if (dName.isNotBlank()) vault.putString("display_name", dName)
        if (dHandle.isNotBlank()) vault.putString("handle", dHandle)
        if (dPub.length == 64) {
            vault.putSealedSecret(GUARDIAN_NPUB_KEY, dPub)
            myPubkeyHex = dPub.lowercase()
        } else if (snap.isNotBlank()) {
            vault.remove(GUARDIAN_NPUB_KEY)
            myPubkeyHex = ""
        }
        vault.putBoolean(ONBOARDING_COMPLETE_KEY, true)
        _state.update {
            it.copy(
                displayName = dName.ifBlank { it.displayName },
                handle = dHandle.ifBlank { it.handle },
                hasPinsConfigured = snap.isNotBlank() || it.hasPinsConfigured,
                guardianSynced = if (snap.isNotBlank()) hasGuardian else it.guardianSynced,
                biometricEnabled = if (snap.isNotBlank()) false else it.biometricEnabled,
                hasDuressPinConfigured = if (snap.isNotBlank()) false else it.hasDuressPinConfigured,
                directMessages = if (snap.isNotBlank()) emptyList() else it.directMessages,
                chatRooms = if (snap.isNotBlank()) emptyList() else it.chatRooms,
                followingPubkeys = if (snap.isNotBlank()) emptySet() else it.followingPubkeys,
                onboardingComplete = true,
                showOnboardingSheet = false,
                onboardingPromptReason = null,
                showAdvancedDialog = false,
                vaultMode = if (snap.isNotBlank()) VaultMode.LOCKED else it.vaultMode,
                errorBanner = null,
                statusToast = if (snap.isNotBlank()) "Device linked! Enter your Account PIN to unlock." else "Device linked!"
            )
        }
        if (snap.isBlank() && myPubkeyHex.length == 64) {
            syncAssignedHandleFromGuardian()
        }
        return Result.success(Unit)
    }

    private fun applyPairCode(result: org.nostrcivic.mobile.security.QrScanResult.PairCode) {
        ioScope.launch(ioDispatcher) {
            val body = JSONObject()
                .put("pair_id", result.pairId)
                .put("claim_token", result.claimToken)
                .toString()
            val client = networkClient ?: SionNetworkClient()
            client.postBoundedJson("$GUARDIAN_BASE_URL/pair/claim", body).onSuccess { respStr ->
                runCatching {
                    val ct = JSONObject(respStr).getString("ciphertext_b64")
                    val keyBytes = org.nostrcivic.mobile.security.QrPairingCodec.hexToBytes(result.keyHex)
                    val claimSha = org.nostrcivic.mobile.security.QrPairingCodec.sha256Hex(result.claimToken)
                    val decodedStr = org.nostrcivic.mobile.security.QrPairingCodec.decryptPairingPayload(
                        ct,
                        keyBytes,
                        aad = "SION-QR-PAIR-V2|$claimSha",
                        allowLegacyNoAad = false
                    )
                    applyPairedPayloadJson(JSONObject(decodedStr)).getOrThrow()
                }.onFailure { err ->
                    _state.update { it.copy(errorBanner = "Device linking failed: ${err.message}", pairStatusMessage = "Device linking failed: ${err.message}") }
                }
            }.onFailure { err ->
                _state.update { it.copy(errorBanner = "Device linking failed: ${err.message}", pairStatusMessage = "Device linking failed: ${err.message}") }
            }
        }
    }

    fun setHelpDialogVisible(visible: Boolean) {
        if (_state.value.vaultMode == VaultMode.DECOY_READ_ONLY && visible) return
        _state.update { it.copy(showHelpDialog = visible) }
    }

    fun setAdvancedDialogVisible(visible: Boolean) {
        if (_state.value.vaultMode == VaultMode.DECOY_READ_ONLY && visible) return
        _state.update { it.copy(showAdvancedDialog = visible) }
    }

    fun checkHandleAvailability(rawHandle: String) {
        val trimmed = rawHandle.trim().trimStart('@').lowercase()
        if (trimmed.isEmpty()) {
            _state.update { it.copy(handleCheckMessage = "", handleAvailable = null, handleSuggestions = emptyList()) }
            return
        }
        val check = OnboardingV2Helpers.validateHandle(trimmed)
        if (!check.ok) {
            _state.update {
                it.copy(
                    handleCheckMessage = check.reason,
                    handleAvailable = false,
                    handleSuggestions = OnboardingV2Helpers.suggestHandles(trimmed)
                )
            }
            return
        }
        _state.update {
            it.copy(
                handleCheckMessage = "@${check.handle} looks great and is ready to use!",
                handleAvailable = true,
                handleSuggestions = emptyList()
            )
        }
    }

    fun saveOnboardingNameAndHandle(rawName: String, rawHandle: String): Boolean {
        val cleanName = rawName.trim().take(40)
        if (cleanName.isEmpty()) {
            _state.update { it.copy(errorBanner = "Please tell us what to call you.") }
            return false
        }
        val cleanHandleRaw = rawHandle.trim().trimStart('@').lowercase()
        val finalHandle = if (cleanHandleRaw.isEmpty()) {
            val derived = cleanName.lowercase().filter { it in 'a'..'z' || it in '0'..'9' }.take(16).ifEmpty { "member" }
            if (OnboardingV2Helpers.validateHandle(derived).ok) derived else OnboardingV2Helpers.suggestHandles(derived).firstOrNull() ?: "member_in"
        } else {
            val check = OnboardingV2Helpers.validateHandle(cleanHandleRaw)
            if (!check.ok) {
                _state.update {
                    it.copy(
                        errorBanner = check.reason,
                        handleCheckMessage = check.reason,
                        handleAvailable = false,
                        handleSuggestions = OnboardingV2Helpers.suggestHandles(cleanHandleRaw)
                    )
                }
                return false
            }
            check.handle
        }
        vault.putString("display_name", cleanName)
        vault.putString("handle", "@$finalHandle")
        _state.update {
            it.copy(
                displayName = cleanName,
                handle = "@$finalHandle",
                handleCheckMessage = "@$finalHandle is ready!",
                handleAvailable = true,
                handleSuggestions = emptyList(),
                errorBanner = null
            )
        }
        return true
    }

    fun enableBiometric(onDone: () -> Unit = {}) {
        if (_state.value.vaultMode == VaultMode.DECOY_READ_ONLY) return
        if (!_state.value.hasPinsConfigured) {
            _state.update { it.copy(errorBanner = "Save your Account PIN first before turning on Fingerprint Unlock.") }
            return
        }
        vault.putBoolean(BIOMETRIC_ENABLED_KEY, true)
        vault.putBoolean("backup_words_confirmed", true)
        _state.update {
            it.copy(
                biometricEnabled = true,
                backupConfirmed = true,
                accountFeedback = "✓ Fingerprint Unlock is active!",
                accountFeedbackIsError = false,
                errorBanner = null,
                statusToast = "Fingerprint Unlock turned on."
            )
        }
        onDone()
    }

    fun requestBackupWords() {
        if (!isUnlocked()) return
        val existingPreview = _state.value.backupWordsPreview
        if (!existingPreview.isNullOrBlank()) {
            _state.update { it.copy(statusToast = "Write these 12 words on paper and store safely.") }
            return
        }
        if (_state.value.hasPinsConfigured) {
            _state.update {
                it.copy(
                    statusToast = "Backup words were shown once when creating your vault. Use Link Another Device or Safety Settings."
                )
            }
            return
        }
        if (!vault.getUnsealedSecret(PENDING_SECRET_HEX_KEY).isNullOrBlank()) {
            _state.update {
                it.copy(statusToast = "Restored account key is already queued — set your Account PIN to finish.")
            }
            return
        }
        ioScope.launch(ioDispatcher) {
            val res = engineRepo.generateRecoveryWords()
            res.onSuccess { obj ->
                val words = obj.optString("words", "")
                val secretHex = obj.optString("secret_hex", "")
                if (words.isBlank() || secretHex.isBlank()) {
                    _state.update { it.copy(errorBanner = "Could not generate backup words.") }
                    return@launch
                }
                vault.putSealedSecret(PENDING_SECRET_HEX_KEY, secretHex)
                vault.putBoolean("backup_words_confirmed", true)
                _state.update {
                    it.copy(
                        backupWordsPreview = words,
                        backupConfirmed = true,
                        errorBanner = null,
                        statusToast = "Write these 12 words on paper and store safely."
                    )
                }
            }.onFailure { err ->
                _state.update { it.copy(errorBanner = "Backup word card error: ${err.message}") }
            }
        }
    }

    fun restoreFromWords(wordsInput: String, onDone: () -> Unit = {}) {
        val norm = wordsInput.trim().lowercase().replace(Regex("\\s+"), " ")
        if (norm.split(' ').size != 12) {
            _state.update { it.copy(errorBanner = "Please enter exactly 12 backup words separated by spaces.") }
            return
        }
        ioScope.launch(ioDispatcher) {
            val res = engineRepo.restoreFromRecoveryWords(norm)
            res.onSuccess { obj ->
                val secretHex = obj.optString("secret_hex", "")
                val npubHex = obj.optString("npub_xonly_hex", "")
                if (secretHex.length != 64 || npubHex.length != 64) {
                    _state.update { it.copy(errorBanner = "Restored account key was invalid.") }
                    return@launch
                }
                if (!vault.putSealedSecret(PENDING_SECRET_HEX_KEY, secretHex)) {
                    _state.update { it.copy(errorBanner = "Hardware Keystore could not seal restored key.") }
                    return@launch
                }
                vault.putSealedSecret(GUARDIAN_NPUB_KEY, npubHex)
                myPubkeyHex = npubHex.lowercase()
                _state.update {
                    it.copy(
                        errorBanner = null,
                        statusToast = "Account restored! Set Fingerprint or a PIN to continue."
                    )
                }
                onDone()
            }.onFailure { err ->
                _state.update { it.copy(errorBanner = "Could not verify those 12 words: ${err.message}") }
            }
        }
    }

    fun hasConfirmedBackup(): Boolean =
        _state.value.backupConfirmed ||
            _state.value.biometricEnabled ||
            _state.value.externalBunkerConnected ||
            vault.getBoolean("backup_words_confirmed", false)

    /**
     * Safe local sign-out (NEVER calls Guardian /revoke and NEVER enters DECOY_READ_ONLY).
     * Clears local session & credentials while leaving Guardian Cloud Backup (Share #2) active.
     */
    fun signOutLocal(openSignIn: Boolean = false) {
        for (k in listOf(
            VAULT_SNAPSHOT_KEY,
            VAULT_LOCKED_KEY,
            PENDING_SECRET_HEX_KEY,
            GUARDIAN_SHARE_KEY,
            GUARDIAN_NPUB_KEY,
            "signup_email_proof_token",
            "external_bunker_pubkey",
            "private_follows_updated_at",
            "biometric_sealed_pin",
            "passkey_1p_enrolled",
            "passkey_cred_id",
            "local_sk_vault",
            "bookmarked_post_ids",
            "bookmarks_updated_at",
            "pinned_posts_json",
            "pin_updated_at",
            "muted_thread_ids",
            "muted_words_json",
            "mutes_updated_at",
            "scoped_follow_attestations",
            "author_gate_lists_json",
            SESSION_ENVELOPE_KEY,
            "session_unlock_pin",
            "session_last_active_wall_ms",
            "session_last_active_mono_ms",
        )) {
            vault.remove(k)
        }
        vault.putBoolean(ONBOARDING_COMPLETE_KEY, false)
        vault.putBoolean(BIOMETRIC_ENABLED_KEY, false)
        vault.putBoolean(HAS_DURESS_PIN_KEY, false)
        vault.putBoolean("backup_words_confirmed", false)
        vault.putBoolean("beta_opt_in", false)
        vault.putStringSet("external_bunker_relays", emptySet())
        vault.putString("display_name", "Citizen")
        vault.putString("handle", "@neighbor")
        synchronized(unlockLock) {
            vaultImportJob?.cancel()
            vaultImportJob = null
            authGeneration += 1
            pendingAutoUnlockPin = ""
            unlockedSessionPin = ""
            ownMarmotKpPublished = false
        }
        clearPersistedSession()
        synchronized(marmotDmRooms) { marmotDmRooms.clear() }
        synchronized(handledWelcomeIds) { handledWelcomeIds.clear() }
        synchronized(peerKeyPackages) { peerKeyPackages.clear() }
        synchronized(authorProfileLock) { authorProfiles.clear() }
        clearOutbox()
        synchronized(myReactionEventIds) { myReactionEventIds.clear() }
        synchronized(myRepostEventIds) { myRepostEventIds.clear() }
        synchronized(seenReactionRepostEventIds) { seenReactionRepostEventIds.clear() }
        synchronized(pendingRepliesLock) { pendingRepliesByRoot.clear() }
        synchronized(pendingPostGatesLock) { pendingPostGates.clear() }
        synchronized(authorGateListsLock) { authorGateLists.clear() }
        clearBlossomImageCache()
        onClearUiCachesHook()
        privateFollowsUpdatedAt = 0L
        bookmarksUpdatedAt = 0L
        mutesUpdatedAt = 0L
        pinUpdatedAt = 0L
        myPubkeyHex = ""
        onSignOutHook()
        _state.update {
            it.copy(
                vaultMode = VaultMode.UNLOCKED,
                displayName = "Citizen",
                handle = "@neighbor",
                hasPinsConfigured = false,
                hasDuressPinConfigured = false,
                guardianSynced = false,
                bookmarkedPostIds = emptySet(),
                pinnedPostByPubkey = emptyMap(),
                mutedThreadIds = emptySet(),
                mutedWords = emptyList(),
                userLists = emptyMap(),
                postGates = emptyMap(),
                translatedPosts = emptyMap(),
                translatingPostIds = emptySet(),
                revealedMutedPostIds = emptySet(),
                myPublicFollows = emptySet(),
                publicFollowersOfMe = emptySet(),
                myScopedFollowAttestations = emptySet(),
                profileTargetPubkey = null,
                profileTab = "posts",
                activeView = HorizonView.FEED,
                focusedPostId = null,
                focusedPostStatus = null,
                composerGate = PostInteractionGate(postId = ""),
                composerQuotePost = null,
                biometricEnabled = false,
                externalBunkerConnected = false,
                backupConfirmed = false,
                betaOptIn = false,
                googleReturningUser = false,
                emailVerified = false,
                emailOtpStatus = "",
                onboardingComplete = false,
                showAccountDialog = false,
                showAdvancedDialog = false,
                showOnboardingSheet = openSignIn,
                pendingOverwritePairCode = null,
                directMessages = emptyList(),
                chatRooms = emptyList(),
                followingPubkeys = emptySet(),
                onboardingPromptReason = if (openSignIn) "Signed out safely. Sign in or create another account." else null,
                accountFeedback = null,
                backupWordsPreview = null,
                pairQrUri = null,
                statusToast = if (openSignIn) "Signed out — pick or create an account." else "✓ Signed out locally. Your Cloud Backup (Share #2) stays safe."
            )
        }
    }

    fun isSignedIn(): Boolean =
        _state.value.onboardingComplete || _state.value.hasPinsConfigured || _state.value.externalBunkerConnected

    fun requireSignedIn(reason: String = "Sign in or create an account to continue."): Boolean {
        if (isSignedIn()) return true
        _state.update {
            it.copy(showOnboardingSheet = true, onboardingPromptReason = reason)
        }
        return false
    }

    fun openOnboardingSheet(reason: String? = null) {
        _state.update { it.copy(showOnboardingSheet = true, onboardingPromptReason = reason) }
    }

    fun dismissOnboardingSheet() {
        _state.update { it.copy(showOnboardingSheet = false, onboardingPromptReason = null) }
    }

    fun requestEmailOtp(rawEmail: String) {
        val email = rawEmail.trim().lowercase()
        if (!email.contains('@') || !email.contains('.')) {
            _state.update { it.copy(emailOtpStatus = "Enter a valid Gmail / email address.") }
            return
        }
        _state.update { it.copy(emailOtpStatus = "Checking device (anti-bot)…") }
        ioScope.launch(ioDispatcher) {
            val client = networkClient ?: SionNetworkClient()
            val challengeJson = client.fetchBoundedJson("$GUARDIAN_BASE_URL/auth/altcha/challenge")
                .getOrElse { err ->
                    _state.update { it.copy(emailOtpStatus = err.message ?: "Could not start anti-bot check.") }
                    return@launch
                }
            val altcha = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                runCatching { AltchaSolver.solveFromJson(challengeJson) }
            }.getOrElse { err ->
                _state.update { it.copy(emailOtpStatus = err.message ?: "Anti-bot check failed.") }
                return@launch
            }
            _state.update { it.copy(emailOtpStatus = "Sending 6-digit code…") }
            val body = JSONObject()
                .put("email", email)
                .put("purpose", "signup")
                .put("altcha", altcha)
                .toString()
            client.postBoundedJson("$GUARDIAN_BASE_URL/auth/email-otp/request", body).onSuccess { respStr ->
                val obj = runCatching { JSONObject(respStr) }.getOrNull()
                val fbMode = obj?.optString("fallback_mode", "").orEmpty()
                if (obj != null && (fbMode == "altcha_pow_only" || fbMode == "altcha_passkey") && obj.optString("signup_proof_token", "").isNotBlank()) {
                    val tok = obj.optString("signup_proof_token", "")
                    if (tok.isNotBlank()) vault.putSealedSecret("signup_email_proof_token", tok)
                    _state.update {
                        it.copy(
                            emailVerified = true,
                            emailOtpStatus = obj.optString("message", "✓ Device verified! Continue setting up your Fingerprint or PIN.")
                        )
                    }
                } else {
                    _state.update { it.copy(emailOtpStatus = "✓ 6-digit code sent! Check your inbox (valid 10 min).") }
                }
            }.onFailure { err ->
                _state.update { it.copy(emailOtpStatus = err.message ?: "Could not send code right now.") }
            }
        }
    }

    fun verifyEmailOtp(rawEmail: String, rawCode: String) {
        val email = rawEmail.trim().lowercase()
        val code = rawCode.trim()
        if (code.length != 6 || code.any { !it.isDigit() }) {
            _state.update { it.copy(emailOtpStatus = "Enter the 6-digit code from your email.") }
            return
        }
        ioScope.launch(ioDispatcher) {
            val body = JSONObject().put("email", email).put("code", code).put("purpose", "signup").toString()
            val client = networkClient ?: SionNetworkClient()
            client.postBoundedJson("$GUARDIAN_BASE_URL/auth/email-otp/verify", body).onSuccess { respStr ->
                val tok = runCatching { JSONObject(respStr).optString("signup_proof_token", "") }.getOrDefault("")
                if (tok.isNotBlank()) vault.putSealedSecret("signup_email_proof_token", tok)
                _state.update {
                    it.copy(
                        emailVerified = true,
                        emailOtpStatus = "✓ Email verified! Your email address is NOT stored."
                    )
                }
            }.onFailure { err ->
                _state.update { it.copy(emailOtpStatus = err.message ?: "Incorrect or expired code.") }
            }
        }
    }

    fun connectBunker(rawUri: String) {
        val parsed = OnboardingV2Helpers.validateBunkerUri(rawUri)
        if (!parsed.ok) {
            _state.update { it.copy(bunkerStatus = parsed.error, errorBanner = parsed.error) }
            return
        }
        _state.update {
            it.copy(
                bunkerStatus = "External bunker signing is available on Web (sionhub.com). Use Scan QR Link on Android to sign in safely.",
                errorBanner = "Use Scan QR Link on Android — remote bunker signing is Web-only in this build."
            )
        }
    }

    fun finishOnboarding() {
        vault.putBoolean(ONBOARDING_COMPLETE_KEY, true)
        _state.update {
            it.copy(
                onboardingComplete = true,
                showOnboardingSheet = false,
                onboardingPromptReason = null,
                backupWordsPreview = null,
                errorBanner = null,
                statusToast = "Welcome to SiON!"
            )
        }
    }

    internal fun seedPendingGoogleChallengeForTest(nonce: String, state: String, issuedAtMs: Long = clockMs()) {
        pendingGoogleNonce = nonce
        pendingGoogleState = state
        pendingGoogleIssuedAtMs = issuedAtMs
    }

    fun startPrivateGoogleSignIn(onLaunchAuthUrl: (String) -> Unit) {
        _state.update { it.copy(emailOtpStatus = "Connecting to Google Sign-In…") }
        ioScope.launch(ioDispatcher) {
            val client = networkClient ?: SionNetworkClient()
            val respStr = client.fetchBoundedJson("$GUARDIAN_BASE_URL/auth/google/config")
                .getOrElse {
                    _state.update {
                        it.copy(
                            emailOtpStatus = "Google Sign-In is temporarily unavailable — use Email Code or Passkey.",
                            statusToast = "Google Sign-In is temporarily unavailable."
                        )
                    }
                    return@launch
                }
            val cfg = runCatching { JSONObject(respStr) }.getOrNull()
            val enabled = cfg?.optBoolean("enabled", false) == true
            val clientId = cfg?.optString("client_id", "").orEmpty().trim()
            val nonce = cfg?.optString("nonce", "").orEmpty().trim()
            val state = cfg?.optString("state", "").orEmpty().trim()
            if (!enabled || clientId.isBlank() || nonce.isBlank() || state.isBlank()) {
                _state.update {
                    it.copy(
                        emailOtpStatus = "Google Sign-In is temporarily unavailable — create an account in 10 seconds or use Passkey / QR.",
                        statusToast = "Google Sign-In is temporarily unavailable."
                    )
                }
                return@launch
            }
            pendingGoogleNonce = nonce
            pendingGoogleState = state
            pendingGoogleIssuedAtMs = clockMs()
            fun enc(v: String): String = java.net.URLEncoder.encode(v, "UTF-8")
            val authUrl = "https://accounts.google.com/o/oauth2/v2/auth" +
                "?client_id=${enc(clientId)}" +
                "&redirect_uri=${enc(GOOGLE_OIDC_REDIRECT_URI)}" +
                "&response_type=id_token" +
                "&scope=openid" +
                "&nonce=${enc(nonce)}" +
                "&state=${enc(state)}" +
                "&prompt=select_account"
            onLaunchAuthUrl(authUrl)
        }
    }

    fun handleGoogleOidcCallbackUri(rawUri: String): Boolean {
        val parsed = org.nostrcivic.mobile.security.MediaImetaParser.parseGoogleOidcCallbackUri(rawUri)
            ?: return false
        val (idToken, state, error) = parsed
        val expectedState = pendingGoogleState
        val expectedNonce = pendingGoogleNonce
        val issuedAt = pendingGoogleIssuedAtMs
        // Single-use: clear pending challenge immediately on any callback attempt.
        pendingGoogleState = null
        pendingGoogleNonce = null
        pendingGoogleIssuedAtMs = 0L

        val expired = expectedState.isNullOrBlank() ||
            expectedNonce.isNullOrBlank() ||
            clockMs() - issuedAt > GOOGLE_OIDC_TTL_MS
        if (expired || state.isNullOrBlank() || state != expectedState) {
            _state.update {
                it.copy(
                    emailOtpStatus = "Google sign-in session expired or did not match. Please try again.",
                    statusToast = "Google sign-in session mismatch."
                )
            }
            return true
        }
        if (!error.isNullOrBlank() || idToken.isNullOrBlank()) {
            _state.update {
                it.copy(
                    emailOtpStatus = "Google sign-in was cancelled.",
                    statusToast = "Google sign-in was cancelled."
                )
            }
            return true
        }
        _state.update { it.copy(emailOtpStatus = "Verifying Google sign-in…") }
        ioScope.launch(ioDispatcher) {
            val client = networkClient ?: SionNetworkClient()
            val body = JSONObject()
                .put("id_token", idToken)
                .put("nonce", expectedNonce)
                .toString()
            client.postBoundedJson("$GUARDIAN_BASE_URL/zklogin/verify", body).onSuccess { respStr ->
                val obj = runCatching { JSONObject(respStr) }.getOrNull()
                val tok = obj?.optString("signup_proof_token", "").orEmpty()
                if (obj?.optBoolean("ok", false) == true && tok.isNotBlank()) {
                    vault.putSealedSecret("signup_email_proof_token", tok)
                    val returning = obj.optBoolean("returning_user", false)
                    val msg = if (returning) {
                        "✓ Welcome back! Use Sign In → Scan QR or 12-Word Backup to restore your existing account, or continue below for a new handle."
                    } else {
                        obj.optString("message", "✓ Verified with Google! Your Gmail address is NOT stored.")
                    }
                    _state.update {
                        it.copy(
                            emailVerified = true,
                            googleReturningUser = returning,
                            emailOtpStatus = msg,
                            statusToast = msg
                        )
                    }
                } else {
                    _state.update {
                        it.copy(
                            emailOtpStatus = "Could not verify Google sign-in. Try again or use Email Code.",
                            statusToast = "Google sign-in could not be verified."
                        )
                    }
                }
            }.onFailure { err ->
                _state.update {
                    it.copy(
                        emailOtpStatus = err.message ?: "Could not verify Google sign-in. Try again or use Email Code.",
                        statusToast = "Google sign-in could not be verified."
                    )
                }
            }
        }
        return true
    }

    fun notifyPrivateGooglePending() {
        _state.update {
            it.copy(
                statusToast = "Private Google Sign-In is temporarily unavailable. Create an account in 10 seconds or use Passkey / QR."
            )
        }
    }

    fun setRelayConnected(connected: Boolean, url: String?) {
        _state.update { it.copy(relayLive = connected, relayEndpoint = url ?: it.relayEndpoint) }
        if (connected) {
            ioScope.launch(ioDispatcher) { flushOutbox() }
        }
        if (connected && isSignedIn() && !ownMarmotKpPublished) {
            publishOwnMarmotKeyPackage()
        }
        if (connected && isSignedIn()) {
            syncAssignedHandleFromGuardian()
        }
    }

    fun publishOwnMarmotKeyPackage() {
        if (!isUnlocked() || !isSignedIn()) return
        ownMarmotKpPublished = true
        ioScope.launch(ioDispatcher) {
            engineRepo.createMarmotKeyPackage().onSuccess { (kpId, kpJson) ->
                engineRepo.signPrivacyEvent(
                    kind = 443,
                    tags = listOf(listOf("d", kpId.ifBlank { "default" })),
                    content = kpJson
                ).onSuccess { signedEv ->
                    networkClient?.sendEventFrame(JSONArray().put("EVENT").put(signedEv).toString())
                }.onFailure { ownMarmotKpPublished = false }
            }.onFailure { ownMarmotKpPublished = false }
        }
    }

    internal fun getCachedAuthorProfileForTest(pubkeyHex: String): Pair<String, String>? {
        val key = pubkeyHex.trim().lowercase()
        synchronized(authorProfileLock) {
            return authorProfiles[key]?.let { it.name to it.handle }
        }
    }

    private fun upsertAuthorProfile(pubkeyHex: String, name: String, handle: String, createdAt: Long): Boolean {
        val key = pubkeyHex.trim().lowercase()
        if (key.length != 64) return false
        synchronized(authorProfileLock) {
            val prev = authorProfiles[key]
            if (prev != null && prev.createdAt > createdAt) return false
            authorProfiles[key] = AuthorProfile(name.take(40), handle.take(32), createdAt)
            if (authorProfiles.size > 500) {
                val it = authorProfiles.entries.iterator()
                if (it.hasNext()) {
                    it.next()
                    it.remove()
                }
            }
        }
        return true
    }

    private fun publishOwnProfileMetadata() {
        if (!isUnlocked() || !isSignedIn()) return
        val s = _state.value
        val cleanHandle = s.handle.trim().trimStart('@').lowercase()
        val meta = JSONObject()
            .put("name", s.displayName)
            .put("display_name", s.displayName)
            .put("handle", if (cleanHandle.isNotBlank()) "@$cleanHandle" else s.handle)
        if (Regex("^[a-z0-9][a-z0-9_-]{1,22}[a-z0-9]$").matches(cleanHandle)) {
            meta.put("nip05", "$cleanHandle@siranetwork.org")
        }
        val nowSec = wallClockMs() / 1000L
        if (myPubkeyHex.length == 64) {
            upsertAuthorProfile(myPubkeyHex, s.displayName, meta.optString("handle"), nowSec)
        }
        ioScope.launch(ioDispatcher) {
            signEventWithGuardianOrVault(
                kind = 0,
                tags = emptyList(),
                content = meta.toString(),
                nowUtc = nowSec
            ).onSuccess { signedEv ->
                publishOrQueueSignedEvent(signedEv)
            }
        }
    }

    internal fun applySyncedGuardianHandle(rawHandle: String, publishKind0: Boolean = true): Boolean {
        val clean = rawHandle.trim().trimStart('@').lowercase()
        if (!Regex("^[a-z0-9][a-z0-9_-]{1,22}[a-z0-9]$").matches(clean)) return false
        val authHandle = "@$clean"
        val cur = _state.value
        val oldHandleNoAt = cur.handle.trim().trimStart('@').lowercase()
        val handleChanged = cur.handle.trim().lowercase() != authHandle
        val nextName = if (
            handleChanged &&
            (cur.displayName.isBlank() ||
                cur.displayName == "Citizen" ||
                cur.displayName == "Neighborhood Member" ||
                cur.displayName.lowercase() == oldHandleNoAt)
        ) {
            clean
        } else {
            cur.displayName
        }
        if (handleChanged) {
            vault.putString("handle", authHandle)
            if (nextName != cur.displayName) {
                vault.putString("display_name", nextName)
            }
        }
        val nowSec = wallClockMs() / 1000L
        if (myPubkeyHex.length == 64) {
            upsertAuthorProfile(myPubkeyHex, nextName, authHandle, nowSec)
        }
        _state.update { s ->
            val updatedPosts = if (myPubkeyHex.length == 64) {
                s.posts.map { p ->
                    if (p.authorPubkey.equals(myPubkeyHex, ignoreCase = true)) {
                        p.copy(author = nextName, authorHandle = authHandle)
                    } else p
                }
            } else s.posts
            s.copy(
                displayName = nextName,
                handle = authHandle,
                posts = updatedPosts
            )
        }
        if (publishKind0 && isUnlocked()) {
            publishOwnProfileMetadata()
        }
        return true
    }

    fun syncAssignedHandleFromGuardian() {
        if (!isSignedIn() || myPubkeyHex.length != 64) return
        val pk = myPubkeyHex.lowercase()
        ioScope.launch(ioDispatcher) {
            val client = networkClient ?: return@launch
            client.fetchBoundedJson("$GUARDIAN_BASE_URL/handles/by-pubkey?pubkey=$pk").onSuccess { raw ->
                val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return@onSuccess
                if (obj.optBoolean("found", false)) {
                    val h = obj.optString("handle", "")
                    if (h.isNotBlank()) {
                        applySyncedGuardianHandle(h, publishKind0 = true)
                    }
                }
            }
        }
    }

    fun onIncomingRelayEvent(ev: RelayPostEvent) {
        if (!isUnlocked()) return
        when (ev.kind) {
            0 -> {
                val authorPk = ev.pubkey.trim().lowercase()
                if (authorPk.length == 64 && ev.content.length in 2..4096) {
                    runCatching {
                        val meta = JSONObject(ev.content)
                        val name = meta.optString("display_name").ifBlank { meta.optString("name", "Member") }.take(40)
                        val handle = meta.optString("handle", "@${authorPk.take(8)}").take(32)
                        val ts = if (ev.createdAt > 0) ev.createdAt else 0L
                        if (upsertAuthorProfile(authorPk, name, handle, ts)) {
                            _state.update { s ->
                                s.copy(
                                    posts = s.posts.map { p ->
                                        if (p.authorPubkey.equals(authorPk, ignoreCase = true)) {
                                            p.copy(author = name, authorHandle = handle)
                                        } else p
                                    }
                                )
                            }
                        }
                    }
                }
                return
            }
            443 -> {
                val peerPk = ev.pubkey.trim().lowercase()
                if (peerPk.length == 64 && ev.content.isNotBlank() && ev.content.length < 4096) {
                    runCatching {
                        val kp = JSONObject(ev.content)
                        if (kp.optString("identity_xonly_pubkey_hex").equals(peerPk, ignoreCase = true)) {
                            synchronized(peerKeyPackages) {
                                if (peerKeyPackages.size >= 500) {
                                    peerKeyPackages.entries.firstOrNull()?.key?.let { peerKeyPackages.remove(it) }
                                }
                                peerKeyPackages[peerPk] = ev.content
                            }
                        }
                    }
                }
                return
            }
            444 -> {
                // Plaintext kind:444 DM Welcomes are rejected; 1:1 DM Welcomes must be gift-wrapped in kind:1059
                return
            }
            1059 -> {
                if (myPubkeyHex.isBlank() || !ev.pTag.equals(myPubkeyHex, ignoreCase = true)) return
                if (ev.rawJson.isBlank()) return
                val evId = ev.id.trim()
                if (evId.isNotEmpty()) {
                    synchronized(handledWelcomeIds) {
                        if (evId in handledWelcomeIds) return
                        if (handledWelcomeIds.size >= 500) {
                            handledWelcomeIds.firstOrNull()?.let { handledWelcomeIds.remove(it) }
                        }
                        handledWelcomeIds.add(evId)
                    }
                }
                ioScope.launch(ioDispatcher) {
                    val giftWrap = runCatching { JSONObject(ev.rawJson) }.getOrNull() ?: return@launch
                    engineRepo.nip17UnwrapDmSelf(giftWrap).onSuccess { (rawSender, content, rumorTs) ->
                        val senderPk = rawSender.trim().lowercase()
                        val nowSec = wallClockMs() / 1000L
                        val trimmed = content.trim()
                        if (trimmed.startsWith("{")) {
                            val parsed = runCatching { JSONObject(trimmed) }.getOrNull()
                            if (parsed != null && parsed.optString("type") == "sion_marmot_dm_welcome") {
                                val welcomeFrame = parsed.optJSONObject("welcome_frame") ?: return@onSuccess
                                val expectedRoom = canonicalDmRoomId(myPubkeyHex, senderPk)
                                val fresh = kotlin.math.abs(nowSec - rumorTs) <= 7L * 86_400L
                                if (expectedRoom.isBlank() || parsed.optString("room_id") != expectedRoom || !fresh) {
                                    return@onSuccess
                                }
                                val alreadyActive = synchronized(marmotDmRooms) { senderPk in marmotDmRooms }
                                if (alreadyActive) return@onSuccess
                                if (senderPk in _state.value.followingPubkeys) {
                                    engineRepo.joinMarmotRoomFromWelcome(welcomeFrame).onSuccess { joined ->
                                        val roomId = joined.optString("room_id")
                                        val hTag = joined.optString("blinded_h_tag")
                                        if (roomId == expectedRoom) {
                                            synchronized(marmotDmRooms) {
                                                if (marmotDmRooms.size >= 100) {
                                                    marmotDmRooms.entries.firstOrNull()?.key?.let { marmotDmRooms.remove(it) }
                                                }
                                                marmotDmRooms[senderPk] = MarmotDmSession(roomId, 0, hTag)
                                            }
                                        }
                                    }
                                } else {
                                    _state.update { it.copy(statusToast = "Private message request from ${senderPk.take(8)}…") }
                                }
                                return@onSuccess
                            }
                        }
                        if (trimmed.isNotEmpty()) {
                            val msg = ChatMessage(
                                evId.take(8).ifBlank { UUID.randomUUID().toString().take(8) },
                                "Peer ${senderPk.take(8)}",
                                trimmed.take(500),
                                false
                            )
                            _state.update { it.copy(directMessages = it.directMessages + msg) }
                        }
                    }
                }
                return
            }
            445 -> {
                if (ev.content.isBlank()) return
                val sessions = synchronized(marmotDmRooms) { marmotDmRooms.entries.map { it.key to it.value } }
                if (sessions.isEmpty()) return
                ioScope.launch(ioDispatcher) {
                    val frame = runCatching { JSONObject(ev.content) }.getOrNull() ?: return@launch
                    for ((peerPk, session) in sessions) {
                        val dec = engineRepo.decryptMarmotMessage(session.roomId, frame).getOrNull()
                        if (dec != null) {
                            val senderShort = dec.optString("sender_pubkey_hex").take(6).ifBlank { peerPk.take(6) }
                            val plaintext = dec.optString("plaintext_utf8")
                            if (plaintext.isNotEmpty()) {
                                val msg = ChatMessage(
                                    ev.id.take(8).ifBlank { UUID.randomUUID().toString().take(8) },
                                    "Peer $senderShort (Forward-Secret)",
                                    plaintext,
                                    false
                                )
                                _state.update { it.copy(directMessages = it.directMessages + msg) }
                            }
                            return@launch
                        }
                        val upd = engineRepo.applyMarmotCommit(session.roomId, frame).getOrNull()
                        if (upd != null) {
                            val newHTag = upd.optString("blinded_h_tag").ifBlank { session.hTag }
                            synchronized(marmotDmRooms) {
                                marmotDmRooms[peerPk] = session.copy(hTag = newHTag)
                            }
                            return@launch
                        }
                    }
                }
                return
            }
            3 -> {
                val evPk = ev.pubkey.trim().lowercase()
                if (myPubkeyHex.isNotBlank() && isHex64(evPk)) {
                    if (evPk == myPubkeyHex) {
                        val validFollows = ev.pTags.filter { isHex64(it) }.map { it.lowercase() }.toSet()
                        _state.update { it.copy(myPublicFollows = validFollows) }
                    } else {
                        val followsMe = ev.pTags.any { it.equals(myPubkeyHex, ignoreCase = true) }
                        _state.update { s ->
                            val next = if (followsMe) s.publicFollowersOfMe + evPk else s.publicFollowersOfMe - evPk
                            s.copy(publicFollowersOfMe = next)
                        }
                    }
                }
                return
            }
            5 -> {
                val delPk = ev.pubkey.trim().lowercase()
                val delIds = ev.eTags.mapNotNull { it.getOrNull(1)?.lowercase() }.toSet()
                for (aVal in ev.aTags) {
                    if (aVal.startsWith("33892:")) {
                        val parts = aVal.split(":")
                        val owner = parts.getOrNull(1)?.lowercase().orEmpty()
                        val target = parts.getOrNull(2)?.lowercase().orEmpty()
                        if (owner == delPk && isHex64(target)) {
                            if (owner == myPubkeyHex) {
                                _state.update { s ->
                                    val next = s.myScopedFollowAttestations - target
                                    writeJsonStringList("scoped_follow_attestations", next)
                                    s.copy(myScopedFollowAttestations = next)
                                }
                            } else if (target == myPubkeyHex) {
                                _state.update { s -> s.copy(publicFollowersOfMe = s.publicFollowersOfMe - owner) }
                            }
                        }
                    }
                }
                if (delIds.isNotEmpty()) {
                    synchronized(pendingRepliesLock) {
                        for ((_, list) in pendingRepliesByRoot) {
                            list.removeAll { it.id.lowercase() in delIds && it.pubkey.equals(delPk, ignoreCase = true) }
                        }
                    }
                    synchronized(authorGateListsLock) {
                        var listsChanged = false
                        delIds.forEach { if (authorGateLists.remove(it) != null) listsChanged = true }
                        if (listsChanged) persistAuthorGateListsLocked()
                    }
                    _state.update { s ->
                        val deletedOwnPostIds = s.posts
                            .filter { it.id.lowercase() in delIds && it.authorPubkey.equals(delPk, ignoreCase = true) }
                            .map { it.id.lowercase() }
                            .toSet()
                        val nextPosts = s.posts
                            .filterNot { it.id.lowercase() in delIds && it.authorPubkey.equals(delPk, ignoreCase = true) }
                            .map { p ->
                                val filtered = p.replies.filterNot {
                                    it.id.lowercase() in delIds && it.pubkey.equals(delPk, ignoreCase = true)
                                }
                                if (filtered.size == p.replies.size) p else p.copy(replies = filtered)
                            }
                        val nextBookmarks = if (deletedOwnPostIds.isNotEmpty()) {
                            val b = s.bookmarkedPostIds - deletedOwnPostIds
                            if (b.size != s.bookmarkedPostIds.size) writeJsonStringList("bookmarked_post_ids", b)
                            b
                        } else s.bookmarkedPostIds
                        val nextPins = if (deletedOwnPostIds.isNotEmpty() && s.pinnedPostByPubkey[delPk] in deletedOwnPostIds) {
                            val pm = s.pinnedPostByPubkey - delPk
                            writePinnedPostsMap(pm)
                            pm
                        } else s.pinnedPostByPubkey
                        val nextGates = if (deletedOwnPostIds.isNotEmpty()) s.postGates - deletedOwnPostIds else s.postGates
                        s.copy(
                            posts = nextPosts,
                            bookmarkedPostIds = nextBookmarks,
                            pinnedPostByPubkey = nextPins,
                            postGates = nextGates
                        )
                    }
                }
                return
            }
            10000 -> {
                if (myPubkeyHex.isNotBlank() && ev.pubkey.equals(myPubkeyHex, ignoreCase = true) && ev.createdAt > mutesUpdatedAt && ev.content.isNotBlank()) {
                    ioScope.launch(ioDispatcher) {
                        engineRepo.nip44DecryptSelf(myPubkeyHex, ev.content).onSuccess { plain ->
                            runCatching {
                                val obj = JSONObject(plain)
                                val tArr = obj.optJSONArray("threads")
                                val threads = mutableSetOf<String>()
                                if (tArr != null) {
                                    for (i in 0 until tArr.length().coerceAtMost(MAX_MUTED_THREADS)) {
                                        val tid = tArr.optString(i).lowercase()
                                        if (isHex64(tid)) threads.add(tid)
                                    }
                                }
                                val wArr = obj.optJSONArray("words")
                                val words = mutableListOf<String>()
                                if (wArr != null) {
                                    for (i in 0 until wArr.length().coerceAtMost(MAX_MUTED_WORDS)) {
                                        val w = normalizeMuteWord(wArr.optString(i))
                                        if (w.isNotEmpty()) words.add(w)
                                    }
                                }
                                synchronized(stateMutationLock) {
                                    if (ev.createdAt > mutesUpdatedAt) {
                                        mutesUpdatedAt = ev.createdAt
                                        vault.putString("mutes_updated_at", mutesUpdatedAt.toString())
                                        writeJsonStringList("muted_thread_ids", threads)
                                        writeJsonStringList("muted_words_json", words)
                                        _state.update { it.copy(mutedThreadIds = threads, mutedWords = words) }
                                    }
                                }
                            }
                        }
                    }
                }
                return
            }
            10001 -> {
                val evPk = ev.pubkey.trim().lowercase()
                if (isHex64(evPk)) {
                    synchronized(stateMutationLock) {
                        if (evPk == myPubkeyHex && ev.createdAt <= pinUpdatedAt) return
                        val pinId = ev.eTags.firstOrNull()?.getOrNull(1)?.lowercase()
                        if (evPk == myPubkeyHex) {
                            pinUpdatedAt = ev.createdAt
                            vault.putString("pin_updated_at", pinUpdatedAt.toString())
                        }
                        _state.update { s ->
                            val next = s.pinnedPostByPubkey.toMutableMap()
                            if (pinId != null && isHex64(pinId)) next[evPk] = pinId else next.remove(evPk)
                            writePinnedPostsMap(next)
                            s.copy(pinnedPostByPubkey = next)
                        }
                    }
                }
                return
            }
            10003 -> {
                if (myPubkeyHex.isNotBlank() && ev.pubkey.equals(myPubkeyHex, ignoreCase = true) && ev.createdAt > bookmarksUpdatedAt && ev.content.isNotBlank()) {
                    ioScope.launch(ioDispatcher) {
                        engineRepo.nip44DecryptSelf(myPubkeyHex, ev.content).onSuccess { plain ->
                            runCatching {
                                val arr = JSONObject(plain).optJSONArray("ids")
                                val ids = mutableSetOf<String>()
                                if (arr != null) {
                                    for (i in 0 until arr.length().coerceAtMost(MAX_BOOKMARKS)) {
                                        val id = arr.optString(i).lowercase()
                                        if (isHex64(id)) ids.add(id)
                                    }
                                }
                                synchronized(stateMutationLock) {
                                    if (ev.createdAt > bookmarksUpdatedAt) {
                                        bookmarksUpdatedAt = ev.createdAt
                                        vault.putString("bookmarks_updated_at", bookmarksUpdatedAt.toString())
                                        writeJsonStringList("bookmarked_post_ids", ids)
                                        _state.update { it.copy(bookmarkedPostIds = ids) }
                                    }
                                }
                            }
                        }
                    }
                }
                return
            }
            33891 -> {
                val dTag = ev.dTag?.trim()?.lowercase() ?: return
                if (!isHex64(dTag)) return
                val evPk = ev.pubkey.trim().lowercase()
                val parsedBase = PostInteractionGate.parseAndValidate(dTag, ev.content, evPk, ev.createdAt) ?: return
                val knownPost = _state.value.posts.firstOrNull { it.id.equals(dTag, ignoreCase = true) }
                if (knownPost == null) {
                    val pKey = "$dTag:$evPk"
                    synchronized(pendingPostGatesLock) {
                        val prevPending = pendingPostGates[pKey]
                        if (prevPending == null || ev.createdAt > prevPending.updatedAt) {
                            if (pKey !in pendingPostGates && pendingPostGates.size >= 200) {
                                pendingPostGates.entries.firstOrNull()?.key?.let { pendingPostGates.remove(it) }
                            }
                            pendingPostGates[pKey] = parsedBase
                        }
                    }
                    return
                }
                if (!knownPost.authorPubkey.equals(evPk, ignoreCase = true)) return
                val localLists = if (evPk == myPubkeyHex) synchronized(authorGateListsLock) { authorGateLists[dTag].orEmpty() } else emptyList()
                val parsed = if (localLists.isNotEmpty()) parsedBase.copy(allowedListDTags = localLists) else parsedBase
                _state.update { s ->
                    val prev = s.postGates[dTag]
                    if (prev != null && (prev.authorPubkey != evPk || ev.createdAt <= prev.updatedAt)) s
                    else s.copy(postGates = s.postGates + (dTag to parsed))
                }
                return
            }
            33892 -> {
                val targetPk = ev.dTag?.trim()?.lowercase() ?: return
                if (!isHex64(targetPk)) return
                val evPk = ev.pubkey.trim().lowercase()
                if (myPubkeyHex.isNotBlank() && evPk == myPubkeyHex) {
                    _state.update { s ->
                        val next = s.myScopedFollowAttestations + targetPk
                        writeJsonStringList("scoped_follow_attestations", next)
                        s.copy(myScopedFollowAttestations = next)
                    }
                } else if (myPubkeyHex.isNotBlank() && targetPk == myPubkeyHex && isHex64(evPk)) {
                    _state.update { it.copy(publicFollowersOfMe = it.publicFollowersOfMe + evPk) }
                }
                return
            }
            30000 -> {
                val dTag = ev.dTag.orEmpty()
                if (dTag == "sion-private-follows" &&
                    myPubkeyHex.isNotBlank() &&
                    ev.pubkey.equals(myPubkeyHex, ignoreCase = true) &&
                    ev.createdAt > privateFollowsUpdatedAt &&
                    ev.content.isNotBlank()
                ) {
                    ioScope.launch(ioDispatcher) {
                        engineRepo.decryptPrivateFollows(ev.content).onSuccess { pks ->
                            val valid = pks.filter { Regex("^[0-9a-f]{64}$").matches(it) }.toSet()
                            synchronized(stateMutationLock) {
                                if (ev.createdAt > privateFollowsUpdatedAt) {
                                    privateFollowsUpdatedAt = ev.createdAt
                                    vault.putString("private_follows_updated_at", privateFollowsUpdatedAt.toString())
                                    _state.update { it.copy(followingPubkeys = valid) }
                                }
                            }
                        }
                    }
                } else if (dTag.startsWith("sion-list:") &&
                    myPubkeyHex.isNotBlank() &&
                    ev.pubkey.equals(myPubkeyHex, ignoreCase = true) &&
                    ev.content.isNotBlank()
                ) {
                    val prev = _state.value.userLists[dTag]
                    if (prev != null && ev.createdAt <= prev.updatedAt) return
                    ioScope.launch(ioDispatcher) {
                        engineRepo.nip44DecryptSelf(myPubkeyHex, ev.content).onSuccess { plain ->
                            runCatching {
                                val obj = JSONObject(plain)
                                val name = obj.optString("name").trim().take(48)
                                val deleted = obj.optBoolean("deleted", false)
                                val mArr = obj.optJSONArray("members")
                                val members = mutableListOf<String>()
                                if (mArr != null) {
                                    for (i in 0 until mArr.length().coerceAtMost(MAX_MEMBERS_PER_LIST)) {
                                        val pk = mArr.optString(i).lowercase()
                                        if (isHex64(pk)) members.add(pk)
                                    }
                                }
                                val hObj = obj.optJSONObject("member_handles")
                                val incomingHandles = mutableMapOf<String, String>()
                                if (hObj != null) {
                                    val keys = hObj.keys()
                                    while (keys.hasNext() && incomingHandles.size < MAX_MEMBERS_PER_LIST) {
                                        val k = keys.next().lowercase()
                                        val v = sanitizeListMemberHandle(hObj.optString(k))
                                        if (isHex64(k) && v != null) incomingHandles[k] = v
                                    }
                                }
                                _state.update { s ->
                                    val cur = s.userLists[dTag]
                                    if (cur != null && ev.createdAt <= cur.updatedAt) return@update s
                                    val next = s.userLists.toMutableMap()
                                    if (deleted) {
                                        next.remove(dTag)
                                    } else if (name.isNotEmpty() && (next.size < MAX_USER_LISTS || dTag in next)) {
                                        val mergedHandles = (cur?.memberHandles.orEmpty()) + incomingHandles
                                        next[dTag] = UserPeopleList(dTag, name, members, ev.createdAt, mergedHandles)
                                    }
                                    s.copy(userLists = next)
                                }
                            }
                        }
                    }
                }
                return
            }
        }
        val clean = ev.content.trim()
        when (ev.kind) {
            1 -> {
                val rootId = (ev.rootEventId ?: ev.eTag)?.lowercase()
                val parentId = (ev.replyEventId ?: rootId)?.lowercase()
                val evIdLow = ev.id.lowercase()
                if (!rootId.isNullOrBlank() && isHex64(rootId) && clean.isNotEmpty() && rootId != evIdLow && parentId != evIdLow && evIdLow != _state.value.focusedPostId?.lowercase()) {
                    val cachedProfile = synchronized(authorProfileLock) {
                        authorProfiles[ev.pubkey.trim().lowercase()]
                    }
                    val replyAuthor = cachedProfile?.name ?: "Member ${ev.pubkey.take(6)}"
                    val replyObj = SocialReply(
                        id = evIdLow,
                        author = replyAuthor,
                        text = clean.take(MAX_REPLY_CHARS),
                        pubkey = ev.pubkey.lowercase(),
                        createdAt = ev.createdAt,
                        parentId = parentId ?: rootId,
                        rootId = rootId
                    )
                    val hasRoot = _state.value.posts.any { it.id.equals(rootId, ignoreCase = true) }
                    if (!hasRoot) {
                        synchronized(pendingRepliesLock) {
                            if (pendingRepliesByRoot.size >= MAX_PENDING_REPLY_ROOTS && rootId !in pendingRepliesByRoot) {
                                pendingRepliesByRoot.entries.firstOrNull()?.key?.let { pendingRepliesByRoot.remove(it) }
                            }
                            val buf = pendingRepliesByRoot.getOrPut(rootId) { mutableListOf() }
                            if (buf.none { it.id.equals(evIdLow, ignoreCase = true) } && buf.size < MAX_PENDING_REPLIES_PER_ROOT) {
                                buf.add(replyObj)
                            }
                        }
                        return
                    }
                    _state.update { s ->
                        s.copy(
                            posts = s.posts.map { p ->
                                if (!p.id.equals(rootId, ignoreCase = true)) p
                                else if (p.replies.any { it.id.equals(evIdLow, ignoreCase = true) }) p
                                else p.copy(
                                    replies = (p.replies + replyObj)
                                        .sortedWith(compareBy({ it.createdAt }, { it.id.lowercase() }))
                                        .take(MAX_REPLIES_PER_THREAD)
                                )
                            }
                        )
                    }
                    return
                }
            }
            6 -> {
                val evId = ev.id.trim()
                if (evId.isNotEmpty()) {
                    synchronized(seenReactionRepostEventIds) {
                        if (evId in seenReactionRepostEventIds) return
                        if (seenReactionRepostEventIds.size >= 2000) {
                            seenReactionRepostEventIds.firstOrNull()?.let { seenReactionRepostEventIds.remove(it) }
                        }
                        seenReactionRepostEventIds.add(evId)
                    }
                }
                val targetId = ev.eTag
                if (!targetId.isNullOrBlank()) {
                    _state.update { s ->
                        s.copy(posts = s.posts.map { p ->
                            if (p.id.equals(targetId, ignoreCase = true)) p.copy(reposts = p.reposts + 1) else p
                        })
                    }
                }
                return
            }
            7 -> {
                val evId = ev.id.trim()
                if (evId.isNotEmpty()) {
                    synchronized(seenReactionRepostEventIds) {
                        if (evId in seenReactionRepostEventIds) return
                        if (seenReactionRepostEventIds.size >= 2000) {
                            seenReactionRepostEventIds.firstOrNull()?.let { seenReactionRepostEventIds.remove(it) }
                        }
                        seenReactionRepostEventIds.add(evId)
                    }
                }
                val targetId = ev.eTag
                val rx = CivicReactionType.fromCode(ev.civicReactionTag) ?: CivicReactionType.SUPPORT
                if (!targetId.isNullOrBlank()) {
                    _state.update { s ->
                        val updatedPosts = s.posts.map { p ->
                            if (!p.id.equals(targetId, ignoreCase = true)) p
                            else {
                                val nextCounts = p.reactionCounts.toMutableMap()
                                nextCounts[rx] = (nextCounts[rx] ?: 0) + 1
                                p.copy(
                                    reactionCounts = nextCounts,
                                    likes = if (rx == CivicReactionType.SUPPORT) p.likes + 1 else p.likes
                                )
                            }
                        }
                        val updatedIssues = s.issues.map { iss ->
                            if (iss.id == targetId) iss.copy(cosigns = iss.cosigns + 1) else iss
                        }
                        s.copy(posts = updatedPosts, issues = updatedIssues)
                    }
                }
                return
            }
            1068 -> {
                if (ev.optionTags.size >= 2 && clean.isNotEmpty()) {
                    _state.update { s ->
                        if (s.polls.any { it.id == ev.id }) s
                        else s.copy(
                            polls = listOf(
                                PollItem(
                                    id = ev.id,
                                    question = clean.take(120),
                                    options = ev.optionTags.map { (_, label) -> label.take(50) to 0 }
                                )
                            ) + s.polls.take(49)
                        )
                    }
                }
                return
            }
            33880 -> {
                val title = ev.titleTag?.take(100) ?: clean.take(100)
                if (title.isNotEmpty()) {
                    _state.update { s ->
                        if (s.issues.any { it.id == ev.id }) s
                        else s.copy(
                            issues = listOf(
                                CivicIssueItem(
                                    id = ev.id,
                                    ruleId = ev.ruleTag ?: "INFRA_GEN_001",
                                    categoryLabel = ev.ruleTag ?: "Civic Issue",
                                    title = title,
                                    summary = clean.take(500),
                                    wardId = ev.wardTag ?: s.selectedWardId,
                                    geohash7 = ev.gTag ?: s.selectedGeohash7,
                                    reporterRole = "resident",
                                    slaDays = ev.slaTag ?: 3,
                                    cosigns = 1
                                )
                            ) + s.issues.take(99)
                        )
                    }
                }
                return
            }
        }
        if (ev.content.isBlank() && ev.mediaAttachments.isEmpty() && ev.quarantinedMedia.isEmpty()) return
        val existing = _state.value.posts
        if (existing.any { it.id == ev.id }) return
        val cachedProfile = synchronized(authorProfileLock) {
            authorProfiles[ev.pubkey.trim().lowercase()]
        }
        val pidLow = ev.id.lowercase()
        val evPkLow = ev.pubkey.trim().lowercase()
        val drainedReplies = synchronized(pendingRepliesLock) {
            pendingRepliesByRoot.remove(pidLow)?.toList().orEmpty()
        }
        val drainedGate = synchronized(pendingPostGatesLock) {
            val match = pendingPostGates["$pidLow:$evPkLow"]
            val prefix = "$pidLow:"
            pendingPostGates.keys.filter { it.startsWith(prefix) }.forEach { pendingPostGates.remove(it) }
            match
        }
        val post = SocialPost(
            id = ev.id,
            author = cachedProfile?.name ?: "Member ${ev.pubkey.take(6)}",
            authorPubkey = ev.pubkey,
            wardId = ev.wardTag ?: _state.value.selectedWardId,
            reporterRole = "resident",
            text = ev.content.take(4000),
            createdAtSec = if (ev.createdAt > 0) ev.createdAt else System.currentTimeMillis() / 1000L,
            authorHandle = cachedProfile?.handle ?: "@${ev.pubkey.take(8)}",
            fromRelay = true,
            replies = drainedReplies
                .distinctBy { it.id.lowercase() }
                .sortedWith(compareBy({ it.createdAt }, { it.id.lowercase() }))
                .take(MAX_REPLIES_PER_THREAD),
            mediaAttachments = ev.mediaAttachments,
            quarantinedMedia = ev.quarantinedMedia,
            quotedPostId = ev.qTag,
            loggedInOnly = ev.visibilityTag == "logged_in",
            mentionedPubkeys = ev.pTags
        )
        _state.update { s ->
            val clearFocused = s.focusedPostId == ev.id
            val nextGates = if (drainedGate != null) {
                val curGate = s.postGates[pidLow]
                if (curGate == null || drainedGate.updatedAt > curGate.updatedAt) {
                    val localLists = if (evPkLow == myPubkeyHex) synchronized(authorGateListsLock) { authorGateLists[pidLow].orEmpty() } else emptyList()
                    val promoted = if (localLists.isNotEmpty()) drainedGate.copy(allowedListDTags = localLists) else drainedGate
                    s.postGates + (pidLow to promoted)
                } else s.postGates
            } else s.postGates
            s.copy(
                posts = listOf(post) + s.posts.take(99),
                postGates = nextGates,
                focusedPostStatus = if (clearFocused) null else s.focusedPostStatus
            )
        }
    }

    fun openDeepLinkUri(rawUri: String) {
        if (!isUnlocked()) return
        if (handleGoogleOidcCallbackUri(rawUri)) return
        val parsed = org.nostrcivic.mobile.security.MediaImetaParser.parsePostDeepLink(rawUri)
        if (!parsed.present) return
        if (!parsed.valid || parsed.postId == null) {
            _state.update {
                it.copy(
                    activeView = HorizonView.FEED,
                    focusedPostId = null,
                    focusedPostStatus = "This post link is invalid."
                )
            }
            return
        }
        val pid = parsed.postId
        val alreadyLoaded = _state.value.posts.any { it.id == pid }
        _state.update {
            it.copy(
                activeView = HorizonView.FEED,
                focusedPostId = pid,
                focusedPostStatus = if (alreadyLoaded) null else "Loading shared post…"
            )
        }
        if (!alreadyLoaded) {
            networkClient?.requestPostById(pid)
        }
    }

    fun clearFocusedPost() {
        _state.update { it.copy(focusedPostId = null, focusedPostStatus = null) }
    }

    suspend fun loadVerifiedBlossomImageBytes(relPath: String): ByteArray? {
        val safe = org.nostrcivic.mobile.security.MediaImetaParser.isSafeSameOriginBlossomUrl(relPath) ?: return null
        val path = safe.first
        synchronized(blossomCacheLock) {
            blossomImageCache[path]?.let { return it }
        }
        val client = networkClient ?: return null
        val fullUrl = "${org.nostrcivic.mobile.security.MediaImetaParser.DEFAULT_ORIGIN}$path"
        val bytes = client.fetchBoundedBytes(fullUrl, maxBytes = 8 * 1024 * 1024).getOrNull() ?: return null
        val expectedSha = Regex("^/api/cdn/blossom/([0-9a-f]{64})$", RegexOption.IGNORE_CASE)
            .matchEntire(path)
            ?.groupValues
            ?.get(1)
        if (expectedSha != null) {
            val actualSha = org.nostrcivic.mobile.security.QrPairingCodec.sha256Hex(bytes)
            if (!actualSha.equals(expectedSha, ignoreCase = true)) {
                return null
            }
        }
        synchronized(blossomCacheLock) {
            blossomImageCache.remove(path)?.let { prev -> blossomCacheBytes -= prev.size }
            if (bytes.size <= maxBlossomCacheBytes) {
                blossomImageCache[path] = bytes
                blossomCacheBytes += bytes.size
                val it = blossomImageCache.entries.iterator()
                while (blossomCacheBytes > maxBlossomCacheBytes && it.hasNext()) {
                    val eldest = it.next()
                    blossomCacheBytes -= eldest.value.size
                    it.remove()
                }
            }
        }
        return bytes
    }

    fun getVisiblePosts(exploreMode: Boolean = false): List<SocialPost> {
        val s = _state.value
        val focused = s.focusedPostId
        if (!exploreMode && focused != null) {
            val match = s.posts.filter { it.id == focused }
            if (match.isNotEmpty()) return match
        }
        val viewerPk = myPubkeyHex.lowercase()
        val signedIn = isSignedIn()
        var list = s.posts.filter { p ->
            val isOwn = p.authorPubkey == "self" || (viewerPk.isNotBlank() && p.authorPubkey.equals(viewerPk, ignoreCase = true))
            val pidLow = p.id.lowercase()
            if (!isOwn && (pidLow in s.mutedThreadIds || matchesMutedRule(p.text, s.mutedWords))) return@filter false
            val gate = s.postGates[pidLow]
            if (!isOwn && ((gate?.loggedInOnly == true) || p.loggedInOnly) && !signedIn) return@filter false
            true
        }
        if (exploreMode && s.searchQuery.isNotBlank()) {
            val q = s.searchQuery.lowercase()
            list = list.filter {
                it.text.lowercase().contains(q) ||
                    it.author.lowercase().contains(q) ||
                    it.wardId.lowercase().contains(q)
            }
        } else if (!exploreMode) {
            list = when (s.feedFilter) {
                FeedFilter.FOR_YOU -> list
                FeedFilter.FOLLOWING -> list.filter { it.authorPubkey in s.followingPubkeys }
                FeedFilter.NEARBY -> list.filter { it.wardId == s.selectedWardId }
            }
        }
        return when (s.feedSort) {
            FeedSort.LATEST -> list.sortedByDescending { it.createdAtSec }
            FeedSort.LIKES -> list.sortedByDescending { it.likes }
            FeedSort.NEARBY -> list.sortedByDescending { if (it.wardId == s.selectedWardId) 1 else 0 }
            FeedSort.POPULAR -> list.sortedByDescending { it.likes + (it.reposts * 2) + it.replies.size }
        }
    }

    fun publishPost(
        text: String,
        aiEdited: Boolean = false,
        attachmentNote: String? = null,
        photoAttachment: PhotoAttachment? = null
    ) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to share a post.")) return
        val trimmed = text.trim()
        if (trimmed.isEmpty() && photoAttachment == null) return
        val s = _state.value
        val nowSec = wallClockMs() / 1000L
        ioScope.launch(ioDispatcher) {
            val tags = mutableListOf(
                listOf("ward", s.selectedWardId),
                listOf("role", s.reporterRole)
            )
            if (aiEdited) tags.add(listOf("ai", "edited"))
            val quoteTarget = s.composerQuotePost
            if (quoteTarget != null && isHex64(quoteTarget.id)) {
                tags.add(listOf("q", quoteTarget.id.lowercase(), "", quoteTarget.authorPubkey.lowercase()))
                if (isHex64(quoteTarget.authorPubkey)) tags.add(listOf("p", quoteTarget.authorPubkey.lowercase(), "", "quote"))
            }
            val pendingGate = s.composerGate
            if (pendingGate.loggedInOnly) {
                tags.add(listOf("sion-visibility", "logged_in"))
            }
            var resolvedNote = attachmentNote
            if (photoAttachment != null) {
                val up = uploadPhotoToCompliance(photoAttachment.jpegBytes)
                up.onSuccess { obj ->
                    val sha = obj.optString("sha256_hex", "")
                    val verdict = obj.optString("verdict", "pending_human_review_2h")
                    if (sha.isNotBlank()) {
                        tags.add(listOf("quarantined-media", sha, "image/jpeg", verdict))
                        resolvedNote = "Photo submitted for safety review (${photoAttachment.jpegBytes.size / 1024} KB)"
                    }
                }.onFailure { err ->
                    _state.update { it.copy(errorBanner = "Photo upload failed: ${err.message}") }
                    return@launch
                }
            }
            val signedRes = signEventWithGuardianOrVault(
                kind = 1,
                tags = tags,
                content = trimmed.take(500),
                nowUtc = nowSec
            )
            val signedEvent = signedRes.getOrElse { err ->
                _state.update {
                    it.copy(errorBanner = "Could not sign post: ${err.message ?: "engine rejected"}")
                }
                return@launch
            }
            val postId = signedEvent.optString("id")
            val pubkey = signedEvent.optString("pubkey")
            if (postId.isBlank() || pubkey.isBlank()) {
                _state.update { it.copy(errorBanner = "Signed event missing required id/pubkey.") }
                return@launch
            }
            val sent = publishOrQueueSignedEvent(signedEvent)
            val post = SocialPost(
                id = postId,
                author = s.displayName,
                authorPubkey = pubkey,
                wardId = s.selectedWardId,
                reporterRole = s.reporterRole,
                text = trimmed.take(500),
                createdAtSec = nowSec,
                authorHandle = s.handle,
                aiEdited = aiEdited,
                attachmentNote = resolvedNote,
                quotedPostId = quoteTarget?.id?.lowercase(),
                loggedInOnly = pendingGate.loggedInOnly
            )
            _state.update {
                it.copy(
                    posts = listOf(post) + it.posts,
                    communityCredits = it.communityCredits + 5,
                    composerQuotePost = null,
                    composerGate = PostInteractionGate(postId = ""),
                    errorBanner = null,
                    statusToast = if (sent) "Signed & posted live to relay (+5 pts)" else "Signed locally — queued for relay (+5 pts)"
                )
            }
            if (!pendingGate.isDefault && isHex64(postId)) {
                savePostInteractionGate(postId, pendingGate.copy(postId = postId.lowercase()))
            }
        }
    }

    fun toggleReaction(postId: String, reaction: CivicReactionType) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to react to posts.")) return
        val targetPost = _state.value.posts.firstOrNull { it.id == postId }
        val wasActive = targetPost?.let { reaction in it.myReactions || (reaction == CivicReactionType.SUPPORT && it.likedByMe) } ?: false
        val rxKey = "$postId:${reaction.code}"
        _state.update { s ->
            s.copy(
                posts = s.posts.map { p ->
                    if (p.id != postId) return@map p
                    val active = reaction in p.myReactions || (reaction == CivicReactionType.SUPPORT && p.likedByMe)
                    val baseCount = p.reactionCounts[reaction]
                        ?: if (reaction == CivicReactionType.SUPPORT) p.likes else 0
                    val nextCount = if (active) (baseCount - 1).coerceAtLeast(0) else baseCount + 1
                    val nextMy = if (active) p.myReactions - reaction else p.myReactions + reaction
                    val nextCounts = p.reactionCounts.toMutableMap().apply { put(reaction, nextCount) }
                    val nextSupport = nextCounts[CivicReactionType.SUPPORT] ?: p.likes
                    p.copy(
                        myReactions = nextMy,
                        reactionCounts = nextCounts,
                        likes = if (reaction == CivicReactionType.SUPPORT) nextSupport else p.likes,
                        likedByMe = CivicReactionType.SUPPORT in nextMy
                    )
                }
            )
        }
        if (Regex("^[0-9a-fA-F]{64}$").matches(postId)) {
            ioScope.launch(ioDispatcher) {
                if (wasActive) {
                    val prevEvId = synchronized(myReactionEventIds) { myReactionEventIds.remove(rxKey) }
                    if (!prevEvId.isNullOrBlank()) {
                        signEventWithGuardianOrVault(5, listOf(listOf("e", prevEvId)), "undo reaction")
                            .onSuccess { publishOrQueueSignedEvent(it) }
                    }
                } else {
                    val tags = mutableListOf(listOf("e", postId))
                    val authorPk = targetPost?.authorPubkey.orEmpty()
                    if (Regex("^[0-9a-fA-F]{64}$").matches(authorPk)) tags.add(listOf("p", authorPk))
                    tags.add(listOf("civic-reaction", reaction.code))
                    signEventWithGuardianOrVault(7, tags, reaction.nip25Content)
                        .onSuccess { ev ->
                            val id = ev.optString("id")
                            if (id.isNotBlank()) synchronized(myReactionEventIds) { myReactionEventIds[rxKey] = id }
                            publishOrQueueSignedEvent(ev)
                        }
                }
            }
        }
    }

    fun toggleLike(postId: String) {
        toggleReaction(postId, CivicReactionType.SUPPORT)
    }

    fun toggleRepost(postId: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to repost.")) return
        val targetPost = _state.value.posts.firstOrNull { it.id == postId }
        val wasActive = targetPost?.repostedByMe ?: false
        _state.update { s ->
            s.copy(
                posts = s.posts.map { p ->
                    if (p.id != postId) p
                    else {
                        val nextActive = !p.repostedByMe
                        val nextCount = if (p.repostedByMe) (p.reposts - 1).coerceAtLeast(0) else p.reposts + 1
                        p.copy(repostedByMe = nextActive, reposts = nextCount)
                    }
                }
            )
        }
        if (Regex("^[0-9a-fA-F]{64}$").matches(postId)) {
            ioScope.launch(ioDispatcher) {
                if (wasActive) {
                    val prevEvId = synchronized(myRepostEventIds) { myRepostEventIds.remove(postId) }
                    if (!prevEvId.isNullOrBlank()) {
                        signEventWithGuardianOrVault(5, listOf(listOf("e", prevEvId)), "undo repost")
                            .onSuccess { publishOrQueueSignedEvent(it) }
                    }
                } else {
                    val tags = mutableListOf(listOf("e", postId))
                    val authorPk = targetPost?.authorPubkey.orEmpty()
                    if (Regex("^[0-9a-fA-F]{64}$").matches(authorPk)) tags.add(listOf("p", authorPk))
                    signEventWithGuardianOrVault(6, tags, "")
                        .onSuccess { ev ->
                            val id = ev.optString("id")
                            if (id.isNotBlank()) synchronized(myRepostEventIds) { myRepostEventIds[postId] = id }
                            publishOrQueueSignedEvent(ev)
                        }
                }
            }
        }
    }

    fun addReply(postId: String, text: String, parentReplyId: String? = null) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to comment or reply.")) return
        val clean = text.trim().take(MAX_REPLY_CHARS)
        if (clean.isEmpty()) return
        val targetPost = _state.value.posts.firstOrNull { it.id == postId }
        val author = _state.value.displayName
        val localId = UUID.randomUUID().toString().take(6)
        val nowSec = wallClockMs() / 1000L
        val targetParent = parentReplyId?.takeIf { isHex64(it) && !it.equals(postId, ignoreCase = true) }?.lowercase()
        val parentPubkey = if (targetParent != null) {
            targetPost?.replies?.firstOrNull { it.id.equals(targetParent, ignoreCase = true) }?.pubkey.orEmpty()
        } else {
            targetPost?.authorPubkey.orEmpty()
        }
        val replyObj = SocialReply(
            id = localId,
            author = author,
            text = clean,
            pubkey = myPubkeyHex,
            createdAt = nowSec,
            parentId = targetParent ?: postId.lowercase(),
            rootId = postId.lowercase()
        )
        _state.update { s ->
            s.copy(
                posts = s.posts.map { p ->
                    if (p.id != postId) p
                    else p.copy(
                        replies = (p.replies + replyObj)
                            .sortedWith(compareBy({ it.createdAt }, { it.id.lowercase() }))
                            .take(MAX_REPLIES_PER_THREAD)
                    )
                }
            )
        }
        if (isHex64(postId)) {
            ioScope.launch(ioDispatcher) {
                val tags = mutableListOf(listOf("e", postId.lowercase(), "", "root"))
                if (targetParent != null) {
                    tags.add(listOf("e", targetParent, "", "reply"))
                }
                if (isHex64(parentPubkey)) tags.add(listOf("p", parentPubkey.lowercase()))
                signEventWithGuardianOrVault(1, tags, clean, nowUtc = nowSec)
                    .onSuccess { signedEv ->
                        val signedId = signedEv.optString("id").lowercase()
                        if (isHex64(signedId)) {
                            _state.update { s ->
                                s.copy(
                                    posts = s.posts.map { p ->
                                        if (p.id != postId) p
                                        else {
                                            val updated = p.replies.map { r ->
                                                if (r.id == localId) r.copy(id = signedId) else r
                                            }.distinctBy { it.id.lowercase() }
                                                .sortedWith(compareBy({ it.createdAt }, { it.id.lowercase() }))
                                                .take(MAX_REPLIES_PER_THREAD)
                                            p.copy(replies = updated)
                                        }
                                    }
                                )
                            }
                        }
                        publishOrQueueSignedEvent(signedEv)
                    }
                    .onFailure { err ->
                        _state.update { it.copy(errorBanner = "Reply could not be published: ${err.message}") }
                    }
            }
        }
    }

    // --- Bluesky Post-Level Features (1:1 Parity with Web PWA) ---
    fun openProfile(pubkeyHex: String?) {
        val pk = pubkeyHex?.trim()?.lowercase()?.ifBlank { null } ?: myPubkeyHex.ifBlank { "self" }
        _state.update { it.copy(profileTargetPubkey = pk, profileTab = "posts", activeView = HorizonView.PROFILE) }
    }

    fun setProfileTab(tab: String) {
        if (tab in setOf("posts", "bookmarks", "lists")) {
            _state.update { it.copy(profileTab = tab) }
        }
    }

    fun startQuotePost(post: SocialPost) {
        if (!requireSignedIn("Sign in or create an account to quote posts.")) return
        _state.update { it.copy(composerQuotePost = post) }
    }

    fun clearComposerQuote() {
        _state.update { it.copy(composerQuotePost = null) }
    }

    fun setComposerGate(gate: PostInteractionGate) {
        _state.update { it.copy(composerGate = gate) }
    }

    fun revealMutedPost(postId: String) {
        _state.update { it.copy(revealedMutedPostIds = it.revealedMutedPostIds + postId.lowercase()) }
    }

    fun getCurrentPubkeyHex(): String = myPubkeyHex

    fun toggleBookmark(postId: String) {
        if (!requireSignedIn("Sign in to bookmark posts.")) return
        val pid = postId.lowercase()
        if (!isHex64(pid)) return
        val wasSaved = pid in _state.value.bookmarkedPostIds
        if (!wasSaved && _state.value.bookmarkedPostIds.size >= MAX_BOOKMARKS) {
            _state.update { it.copy(statusToast = "Bookmark limit reached (500)") }
            return
        }
        val updated = if (wasSaved) _state.value.bookmarkedPostIds - pid else _state.value.bookmarkedPostIds + pid
        writeJsonStringList("bookmarked_post_ids", updated)
        _state.update {
            it.copy(
                bookmarkedPostIds = updated,
                statusToast = if (wasSaved) "Bookmark removed" else "Saved to Bookmarks"
            )
        }
        if (myPubkeyHex.isNotBlank()) {
            val ts = maxOf(wallClockMs() / 1000L, bookmarksUpdatedAt + 1L)
            bookmarksUpdatedAt = ts
            vault.putString("bookmarks_updated_at", ts.toString())
            ioScope.launch(ioDispatcher) {
                val arr = JSONArray().apply { updated.take(MAX_BOOKMARKS).forEach { put(it) } }
                val payload = JSONObject().put("ids", arr).toString()
                engineRepo.nip44EncryptSelf(myPubkeyHex, payload).onSuccess { ct ->
                    signEventWithGuardianOrVault(10003, emptyList(), ct, nowUtc = ts)
                        .onSuccess { publishOrQueueSignedEvent(it) }
                }
            }
        }
    }

    fun togglePinPost(postId: String) {
        if (!requireSignedIn("Sign in to pin posts.")) return
        val pid = postId.lowercase()
        val pk = myPubkeyHex.ifBlank { "self" }
        val nextPin = if (_state.value.pinnedPostByPubkey[pk] == pid) null else pid
        val ts = maxOf(wallClockMs() / 1000L, pinUpdatedAt + 1L)
        pinUpdatedAt = ts
        vault.putString("pin_updated_at", ts.toString())
        _state.update { s ->
            val next = s.pinnedPostByPubkey.toMutableMap()
            if (nextPin != null) next[pk] = nextPin else next.remove(pk)
            writePinnedPostsMap(next)
            s.copy(
                pinnedPostByPubkey = next,
                statusToast = if (nextPin != null) "Pinned to your profile" else "Unpinned from your profile"
            )
        }
        if (isHex64(pid)) {
            ioScope.launch(ioDispatcher) {
                val tags = if (nextPin != null) listOf(listOf("e", nextPin)) else emptyList()
                signEventWithGuardianOrVault(10001, tags, "", nowUtc = ts)
                    .onSuccess { publishOrQueueSignedEvent(it) }
            }
        }
    }

    private fun publishEncryptedMutes(threads: Set<String>, words: List<String>) {
        writeJsonStringList("muted_thread_ids", threads)
        writeJsonStringList("muted_words_json", words)
        if (myPubkeyHex.isBlank()) return
        val ts = maxOf(wallClockMs() / 1000L, mutesUpdatedAt + 1L)
        mutesUpdatedAt = ts
        vault.putString("mutes_updated_at", ts.toString())
        ioScope.launch(ioDispatcher) {
            val tArr = JSONArray().apply { threads.take(MAX_MUTED_THREADS).forEach { put(it) } }
            val wArr = JSONArray().apply { words.take(MAX_MUTED_WORDS).forEach { put(it) } }
            val payload = JSONObject().put("threads", tArr).put("words", wArr).toString()
            engineRepo.nip44EncryptSelf(myPubkeyHex, payload).onSuccess { ct ->
                signEventWithGuardianOrVault(10000, emptyList(), ct, nowUtc = ts)
                    .onSuccess { publishOrQueueSignedEvent(it) }
            }
        }
    }

    fun toggleMuteThread(postId: String) {
        if (!requireSignedIn("Sign in to mute threads.")) return
        val pid = postId.lowercase()
        val cur = _state.value.mutedThreadIds
        val next = if (pid in cur) cur - pid else (cur + pid).toList().takeLast(MAX_MUTED_THREADS).toSet()
        _state.update {
            it.copy(
                mutedThreadIds = next,
                statusToast = if (pid in cur) "Thread unmuted" else "Thread muted"
            )
        }
        publishEncryptedMutes(next, _state.value.mutedWords)
    }

    fun addMutedWord(rawWord: String) {
        if (!requireSignedIn("Sign in to mute words.")) return
        val word = normalizeMuteWord(rawWord)
        if (word.isEmpty()) return
        val cur = _state.value.mutedWords
        if (word in cur || cur.size >= MAX_MUTED_WORDS) return
        val next = cur + word
        _state.update { it.copy(mutedWords = next, statusToast = "Muted \"$word\"") }
        publishEncryptedMutes(_state.value.mutedThreadIds, next)
    }

    fun removeMutedWord(word: String) {
        val next = _state.value.mutedWords.filterNot { it == word }
        _state.update { it.copy(mutedWords = next) }
        publishEncryptedMutes(_state.value.mutedThreadIds, next)
    }

    fun saveUserList(
        name: String,
        members: List<String> = emptyList(),
        existingDTag: String? = null,
        extraHandles: Map<String, String> = emptyMap()
    ) {
        if (!requireSignedIn("Sign in to create lists.")) return
        val cleanName = name.trim().take(48)
        if (cleanName.isEmpty()) return
        val dTag = existingDTag ?: slugifyListId(cleanName)
        val existing = _state.value.userLists[dTag]
        if (_state.value.userLists.size >= MAX_USER_LISTS && existing == null) return
        val cleanMembers = members.filter { isHex64(it) }.map { it.lowercase() }.distinct().take(MAX_MEMBERS_PER_LIST)
        val mergedHandles = (existing?.memberHandles.orEmpty() + extraHandles)
            .filterKeys { it in cleanMembers }
            .mapNotNull { (k, v) -> sanitizeListMemberHandle(v)?.let { k.lowercase() to it } }
            .toMap()
        val ts = wallClockMs() / 1000L
        val listObj = UserPeopleList(dTag, cleanName, cleanMembers, ts, mergedHandles)
        _state.update { it.copy(userLists = it.userLists + (dTag to listObj), statusToast = "List \"$cleanName\" saved") }
        publishEncryptedUserList(listObj, deleted = false)
    }

    fun addListMemberByInput(dTag: String, rawInput: String) {
        if (!requireSignedIn("Sign in to update lists.")) return
        val list = _state.value.userLists[dTag] ?: return
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) return
        if (isHex64(trimmed)) {
            val pk = trimmed.lowercase()
            if (pk !in list.members && list.members.size < MAX_MEMBERS_PER_LIST) {
                saveUserList(list.name, list.members + pk, dTag)
            }
            return
        }
        val clean = trimmed.trimStart('@').lowercase()
        val localName = if (clean.contains('@')) {
            val parts = clean.split('@')
            if (parts.size != 2 || parts[1] != "sionhub.com") {
                _state.update { it.copy(statusToast = "Enter @handle or 64-hex ID") }
                return
            }
            parts[0]
        } else clean
        val validHandleRe = Regex("^[a-z0-9._-]{1,64}$")
        if (!validHandleRe.matches(localName)) {
            _state.update { it.copy(statusToast = "Enter a valid @handle or 64-hex ID") }
            return
        }
        ioScope.launch(ioDispatcher) {
            val resp = networkClient?.fetchBoundedJson("https://sionhub.com/.well-known/nostr.json?name=$localName")
            val pk = resp?.getOrNull()?.let { body ->
                runCatching {
                    JSONObject(body).optJSONObject("names")?.optString(localName)?.trim()?.lowercase()
                }.getOrNull()
            }
            if (pk == null || !isHex64(pk)) {
                _state.update { it.copy(statusToast = "Handle @$localName not found — try 64-hex ID") }
                return@launch
            }
            val latest = _state.value.userLists[dTag] ?: return@launch
            if (pk !in latest.members && latest.members.size < MAX_MEMBERS_PER_LIST) {
                saveUserList(latest.name, latest.members + pk, dTag, mapOf(pk to "@$localName"))
            } else if (latest.memberHandles[pk].isNullOrBlank()) {
                saveUserList(latest.name, latest.members, dTag, mapOf(pk to "@$localName"))
            }
        }
    }

    fun deleteUserList(dTag: String) {
        val existing = _state.value.userLists[dTag] ?: return
        _state.update { it.copy(userLists = it.userLists - dTag, statusToast = "List deleted") }
        publishEncryptedUserList(existing.copy(updatedAt = wallClockMs() / 1000L), deleted = true)
    }

    private fun publishEncryptedUserList(list: UserPeopleList, deleted: Boolean) {
        if (myPubkeyHex.isBlank()) return
        ioScope.launch(ioDispatcher) {
            val mArr = JSONArray().apply { list.members.forEach { put(it) } }
            val hObj = JSONObject().apply {
                list.memberHandles.forEach { (k, v) ->
                    sanitizeListMemberHandle(v)?.let { if (isHex64(k)) put(k.lowercase(), it) }
                }
            }
            val payload = JSONObject()
                .put("name", list.name)
                .put("members", mArr)
                .put("member_handles", hObj)
                .put("deleted", deleted)
                .toString()
            engineRepo.nip44EncryptSelf(myPubkeyHex, payload).onSuccess { ct ->
                signEventWithGuardianOrVault(30000, listOf(listOf("d", list.dTag)), ct, nowUtc = list.updatedAt)
                    .onSuccess { publishOrQueueSignedEvent(it) }
            }
        }
    }

    fun savePostInteractionGate(postId: String, draft: PostInteractionGate) {
        val pid = postId.lowercase()
        if (!isHex64(pid)) return
        val selectedLists = draft.allowedListDTags.filter { it.isNotBlank() }.take(MAX_ALLOWED_LIST_D_TAGS)
        val salt = if (draft.replyMode == "restricted") {
            val buf = ByteArray(16)
            secureRandom.nextBytes(buf)
            buf.joinToString("") { "%02x".format(it) }
        } else ""
        val hashes = linkedSetOf<String>()
        if (draft.replyMode == "restricted") {
            if (draft.allowFollowing) {
                _state.value.followingPubkeys.filter { isHex64(it) }.forEach {
                    hashes.add(sha256PostActorHash(pid, it, salt))
                }
            }
            selectedLists.forEach { dt ->
                _state.value.userLists[dt]?.members?.filter { isHex64(it) }?.forEach {
                    hashes.add(sha256PostActorHash(pid, it, salt))
                }
            }
        }
        val truncatedWarning = hashes.size > MAX_ALLOWED_PUBKEY_HASHES
        val prevTs = _state.value.postGates[pid]?.updatedAt ?: 0L
        val ts = maxOf(wallClockMs() / 1000L, prevTs + 1L)
        synchronized(authorGateListsLock) {
            if (selectedLists.isNotEmpty()) authorGateLists[pid] = selectedLists else authorGateLists.remove(pid)
            persistAuthorGateListsLocked()
        }
        val gate = draft.copy(
            postId = pid,
            authorPubkey = myPubkeyHex.lowercase(),
            updatedAt = ts,
            allowLists = selectedLists.isNotEmpty(),
            gateSalt = salt,
            allowedListDTags = selectedLists,
            allowedPubkeyHashes = hashes.sorted().take(MAX_ALLOWED_PUBKEY_HASHES)
        )
        val toastMsg = if (truncatedWarning) {
            "Only the first 500 allowed people were included in this post gate."
        } else {
            "Interaction settings saved"
        }
        _state.update { it.copy(postGates = it.postGates + (pid to gate), statusToast = toastMsg) }
        ioScope.launch(ioDispatcher) {
            signEventWithGuardianOrVault(33891, listOf(listOf("d", pid)), gate.toJsonString(), nowUtc = ts)
                .onSuccess { publishOrQueueSignedEvent(it) }
        }
    }

    fun publishScopedFollowAttestation(authorPubkey: String) {
        if (!requireSignedIn("Sign in to confirm follow.")) return
        val target = authorPubkey.trim().lowercase()
        if (!isHex64(target) || target == myPubkeyHex.lowercase()) return
        _state.update {
            val next = it.myScopedFollowAttestations + target
            writeJsonStringList("scoped_follow_attestations", next)
            it.copy(
                myScopedFollowAttestations = next,
                statusToast = "Follow confirmed — you can reply now"
            )
        }
        ioScope.launch(ioDispatcher) {
            signEventWithGuardianOrVault(33892, listOf(listOf("d", target)), "")
                .onSuccess { publishOrQueueSignedEvent(it) }
        }
    }

    fun deleteOwnPost(postId: String) {
        val pid = postId.lowercase()
        if (!isHex64(pid)) return
        synchronized(authorGateListsLock) {
            if (authorGateLists.remove(pid) != null) persistAuthorGateListsLocked()
        }
        _state.update { s ->
            val nextBookmarks = s.bookmarkedPostIds - pid
            if (nextBookmarks.size != s.bookmarkedPostIds.size) writeJsonStringList("bookmarked_post_ids", nextBookmarks)
            val ownPk = myPubkeyHex.ifBlank { "self" }
            val nextPins = if (s.pinnedPostByPubkey[ownPk] == pid) {
                val pm = s.pinnedPostByPubkey - ownPk
                writePinnedPostsMap(pm)
                pm
            } else s.pinnedPostByPubkey
            s.copy(
                posts = s.posts.filterNot { it.id.equals(pid, ignoreCase = true) },
                bookmarkedPostIds = nextBookmarks,
                pinnedPostByPubkey = nextPins,
                postGates = s.postGates - pid,
                focusedPostStatus = if (s.focusedPostId?.equals(pid, ignoreCase = true) == true) "This post was deleted by its author." else s.focusedPostStatus,
                statusToast = "Post deleted"
            )
        }
        ioScope.launch(ioDispatcher) {
            signEventWithGuardianOrVault(5, listOf(listOf("e", pid)), "deleted by author")
                .onSuccess { publishOrQueueSignedEvent(it) }
        }
    }

    fun translatePost(post: SocialPost) {
        val pid = post.id
        val cur = _state.value.translatedPosts[pid]
        if (cur != null) {
            _state.update { s ->
                s.copy(translatedPosts = s.translatedPosts + (pid to cur.copy(showOriginal = !cur.showOriginal)))
            }
            return
        }
        val text = post.text.trim().take(1000)
        if (text.isEmpty()) return
        val target = _state.value.language.substringBefore("-").lowercase().ifBlank { "en" }
        val client = networkClient
        if (client == null) {
            _state.update { it.copy(statusToast = "Translation unavailable offline") }
            return
        }
        _state.update { it.copy(translatingPostIds = it.translatingPostIds + pid) }
        ioScope.launch(ioDispatcher) {
            val reqBody = JSONObject()
                .put("text", text)
                .put("source", "auto")
                .put("target", target)
                .toString()
            val res = client.postBoundedJson(deriveTranslateEndpoint(), reqBody)
            res.onSuccess { raw ->
                runCatching {
                    val obj = JSONObject(raw)
                    val out = obj.optString("translatedText")
                    val src = obj.optString("detectedSource", "auto")
                    if (obj.optBoolean("ok", false) && out.isNotBlank()) {
                        _state.update { s ->
                            s.copy(
                                translatingPostIds = s.translatingPostIds - pid,
                                translatedPosts = s.translatedPosts + (pid to PostTranslationState(out, src, target, false))
                            )
                        }
                    } else {
                        _state.update { s ->
                            s.copy(translatingPostIds = s.translatingPostIds - pid, statusToast = "Translation unavailable right now")
                        }
                    }
                }.onFailure {
                    _state.update { s ->
                        s.copy(translatingPostIds = s.translatingPostIds - pid, statusToast = "Translation unavailable right now")
                    }
                }
            }.onFailure {
                _state.update { s ->
                    s.copy(translatingPostIds = s.translatingPostIds - pid, statusToast = "Translation unavailable right now")
                }
            }
        }
    }

    fun sendPostViaChat(post: SocialPost, roomId: String? = null, recipientPubkey: String? = null) {
        if (!requireSignedIn("Sign in to send posts via chat.")) return
        val msgText = "${post.text.take(120)}\nhttps://sionhub.com/?post=${post.id.lowercase()}"
        if (!roomId.isNullOrBlank()) {
            sendGroupMessage(roomId, msgText)
            _state.update { it.copy(statusToast = "Post sent to group chat") }
        } else if (!recipientPubkey.isNullOrBlank()) {
            sendDirectMessage(recipientPubkey, msgText)
            _state.update { it.copy(statusToast = "Post sent via private chat") }
        }
    }

    fun toggleFollow(pubkey: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to follow neighbors.")) return
        val updated = _state.value.followingPubkeys.toMutableSet().apply {
            if (pubkey in this) remove(pubkey) else add(pubkey)
        }
        _state.update { it.copy(followingPubkeys = updated) }
        // Publish encrypted NIP-51 private follow list (kind: 30000, ZERO plaintext 'p' tags)
        val hexList = updated.filter { Regex("^[0-9a-fA-F]{64}$").matches(it) }.map { it.lowercase() }
        val ts = maxOf(wallClockMs() / 1000L, privateFollowsUpdatedAt + 1L)
        privateFollowsUpdatedAt = ts
        vault.putString("private_follows_updated_at", ts.toString())
        ioScope.launch(ioDispatcher) {
            engineRepo.encryptPrivateFollows(hexList).onSuccess { ct ->
                signEventWithGuardianOrVault(
                    kind = 30000,
                    tags = listOf(listOf("d", "sion-private-follows")),
                    content = ct,
                    nowUtc = ts
                ).onSuccess { signedEv ->
                    publishOrQueueSignedEvent(signedEv)
                }
            }
        }
    }

    fun selectLocation(stateCode: String, cityCode: String, wardId: String, customLocality: String = "") {
        if (!isUnlocked()) return
        val st = spec.states.firstOrNull { it.code == stateCode } ?: return
        val city = st.cities.firstOrNull { it.code == cityCode } ?: st.cities.firstOrNull() ?: return
        val ward = city.wards.firstOrNull { it.id == wardId }
        val finalWardId = if (customLocality.isNotBlank()) {
            "IN-${st.code}-${city.code}-${customLocality.trim().uppercase().replace(Regex("[^A-Z0-9]+"), "-").take(14)}"
        } else {
            ward?.id ?: city.wards.firstOrNull()?.id ?: "IN-${st.code}-${city.code}-W001"
        }
        val finalGh = if (customLocality.isNotBlank()) {
            UiSpecLoader.deriveWardGeohash7(city.defaultGeohash7.take(5), customLocality)
        } else {
            ward?.geohash7 ?: city.defaultGeohash7
        }
        _state.update {
            it.copy(
                selectedStateCode = st.code,
                selectedCityCode = city.code,
                selectedWardId = finalWardId,
                selectedGeohash7 = finalGh
            )
        }
    }

    fun setReporterRole(role: String) {
        if (!isUnlocked()) return
        if (role != "resident" && role != "visitor") return
        _state.update { it.copy(reporterRole = role) }
    }

    fun submitCivicReport(
        ruleId: String,
        title: String,
        summary: String,
        attachment: PhotoAttachment? = null
    ) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to submit a civic report.")) return
        val cleanTitle = title.trim().take(100)
        val cleanSummary = summary.trim().take(500)
        if (cleanTitle.isEmpty()) {
            _state.update { it.copy(errorBanner = "Please enter a short headline for the issue.") }
            return
        }
        val cat = spec.categories.firstOrNull { it.ruleId == ruleId } ?: spec.categories.first()
        val s = _state.value
        ioScope.launch(ioDispatcher) {
            val verifiedNote: String? = if (attachment != null) {
                val res = engineRepo.submitPhotoReport(
                    cat.ruleId,
                    cleanTitle,
                    cleanSummary,
                    s.selectedGeohash7,
                    attachment.jpegBytes,
                    attachment.rgbWidth,
                    attachment.rgbHeight,
                    attachment.rgbPreviewBytes
                )
                if (res.isFailure) {
                    _state.update {
                        it.copy(errorBanner = "Photo check failed: ${res.exceptionOrNull()?.message ?: "rejected"}")
                    }
                    return@launch
                }
                val outcome = runCatching { JSONObject(res.getOrThrow()) }.getOrNull()
                when (outcome?.optString("action")) {
                    "PROMPT_ONE_TAP_COSIGN" -> {
                        val matchedId = if (outcome.isNull("matched_existing_issue_id")) {
                            "existing"
                        } else {
                            outcome.optString("matched_existing_issue_id", "existing").ifBlank { "existing" }
                        }
                        _state.update {
                            it.copy(
                                errorBanner = null,
                                statusToast = "Duplicate photo detected ($matchedId) — tap Me Too (+1) on the existing report"
                            )
                        }
                        return@launch
                    }
                    "CREATED_CANONICAL_ISSUE" -> Unit
                    else -> {
                        _state.update {
                            it.copy(errorBanner = "Photo check returned an unexpected response — report not filed.")
                        }
                        return@launch
                    }
                }
                "Photo cleaned (location removed) and ready"
            } else {
                null
            }
            val item = CivicIssueItem(
                id = "iss-${UUID.randomUUID().toString().take(8)}",
                ruleId = cat.ruleId,
                categoryLabel = t(cat.labelKey, cat.id),
                title = cleanTitle,
                summary = cleanSummary,
                wardId = s.selectedWardId,
                geohash7 = s.selectedGeohash7,
                reporterRole = s.reporterRole,
                slaDays = cat.slaDays,
                attachmentNote = verifiedNote
            )
            synchronized(stateMutationLock) {
                val cur = _state.value
                if (cur.vaultMode != VaultMode.UNLOCKED) return@launch
                val nextReports = cur.reportsFiledCount + 1
                vault.putString("contrib_reports", nextReports.toString())
                val nextChunks = if (attachment != null) cur.cdnChunksVerified + 1 else cur.cdnChunksVerified
                val nextBytes = if (attachment != null) cur.cdnBytesVerified + attachment.jpegBytes.size.toLong() else cur.cdnBytesVerified
                if (attachment != null) {
                    vault.putString("contrib_cdn_chunks", nextChunks.toString())
                    vault.putString("contrib_cdn_bytes", nextBytes.toString())
                }
                _state.value = cur.copy(
                    issues = listOf(item) + cur.issues,
                    communityCredits = cur.communityCredits + 15,
                    reportsFiledCount = nextReports,
                    cdnChunksVerified = nextChunks,
                    cdnBytesVerified = nextBytes,
                    errorBanner = null,
                    statusToast = "Report filed (${cat.slaDays}-day SLA) (+15 pts)"
                )
            }
            val issueTags = listOf(
                listOf("ward", s.selectedWardId),
                listOf("g", s.selectedGeohash7),
                listOf("rule", cat.ruleId),
                listOf("title", cleanTitle),
                listOf("sla", cat.slaDays.toString())
            )
            signEventWithGuardianOrVault(33880, issueTags, cleanSummary)
                .onSuccess { publishOrQueueSignedEvent(it) }
        }
    }

    fun cosignIssue(issueId: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to co-sign a civic report.")) return
        synchronized(stateMutationLock) {
            val s = _state.value
            if (s.vaultMode != VaultMode.UNLOCKED) return
            val nextCosigns = s.cosignsGivenCount + 1
            vault.putString("contrib_cosigns", nextCosigns.toString())
            _state.value = s.copy(
                issues = s.issues.map { if (it.id == issueId) it.copy(cosigns = it.cosigns + 1) else it },
                communityCredits = s.communityCredits + 5,
                cosignsGivenCount = nextCosigns,
                statusToast = "Me Too (+1) added"
            )
        }
        ioScope.launch(ioDispatcher) {
            signEventWithGuardianOrVault(7, listOf(listOf("e", issueId), listOf("civic-reaction", "support")), "+")
                .onSuccess { publishOrQueueSignedEvent(it) }
        }
    }

    fun votePoll(pollId: String, optionIndex: Int) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to vote in polls.")) return
        _state.update { s ->
            s.copy(
                polls = s.polls.map { p ->
                    if (p.id != pollId || p.votedIndex != null || optionIndex !in p.options.indices) p
                    else p.copy(
                        votedIndex = optionIndex,
                        options = p.options.mapIndexed { idx, (label, cnt) ->
                            if (idx == optionIndex) label to (cnt + 1) else label to cnt
                        }
                    )
                },
                statusToast = "Vote recorded"
            )
        }
        if (Regex("^[0-9a-fA-F]{64}$").matches(pollId)) {
            ioScope.launch(ioDispatcher) {
                signEventWithGuardianOrVault(
                    1018,
                    listOf(listOf("e", pollId), listOf("response", optionIndex.toString())),
                    ""
                ).onSuccess { publishOrQueueSignedEvent(it) }
            }
        }
    }

    fun createPoll(question: String, opt1: String, opt2: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to create a poll.")) return
        val q = question.trim().take(120)
        val o1 = opt1.trim().take(50)
        val o2 = opt2.trim().take(50)
        if (q.isEmpty() || o1.isEmpty() || o2.isEmpty()) return
        val p = PollItem("poll-${UUID.randomUUID().toString().take(6)}", q, listOf(o1 to 0, o2 to 0))
        _state.update { it.copy(polls = listOf(p) + it.polls, statusToast = "Neighborhood poll published") }
        ioScope.launch(ioDispatcher) {
            signEventWithGuardianOrVault(
                1068,
                listOf(listOf("option", "0", o1), listOf("option", "1", o2), listOf("ward", _state.value.selectedWardId)),
                q
            ).onSuccess { publishOrQueueSignedEvent(it) }
        }
    }

    fun supportLocalAd(noticeId: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to support local sponsors.")) return
        val s = _state.value
        if (s.ageTier != AgeTier.ADULT_18_PLUS) {
            _state.update { it.copy(errorBanner = "Verify age (18+) under Phone Node to earn sponsored Bazaar credits.") }
            return
        }
        if (noticeId in s.claimedNoticeIds) {
            _state.update { it.copy(errorBanner = "You have already claimed credits for this notice.") }
            return
        }
        val notice = s.bazaar.firstOrNull { it.id == noticeId } ?: return
        if (notice.rewardPts <= 0) return
        val nextClaimed = s.claimedNoticeIds + noticeId
        vault.putStringSet("claimed_ad_ids", nextClaimed)
        _state.update {
            it.copy(
                claimedNoticeIds = nextClaimed,
                communityCredits = it.communityCredits + notice.rewardPts,
                errorBanner = null,
                statusToast = "Supported ${notice.shopName} (+${notice.rewardPts} pts)"
            )
        }
    }

    fun verifyBirthYear(yearRaw: String) {
        if (!isUnlocked()) return
        val year = yearRaw.trim().toIntOrNull()
        if (year == null || year < 1900 || year > currentYear) {
            _state.update {
                it.copy(
                    ageTier = AgeTier.MINOR_UNDER18,
                    ageStatusMessage = "Enter a valid birth year (1900–$currentYear). Minor-safe defaults kept.",
                    errorBanner = "Invalid birth year."
                )
            }
            return
        }
        val age = currentYear - year
        val tier = if (age >= 18) AgeTier.ADULT_18_PLUS else AgeTier.MINOR_UNDER18
        vault.putString("age_tier", if (tier == AgeTier.ADULT_18_PLUS) "adult18_plus" else "minor_under18")
        if (tier == AgeTier.MINOR_UNDER18) {
            vault.remove("custom_relays")
            networkClient?.disconnect()
        }
        _state.update {
            it.copy(
                ageTier = tier,
                customRelays = if (tier == AgeTier.MINOR_UNDER18) emptyList() else it.customRelays,
                errorBanner = null,
                ageStatusMessage = if (tier == AgeTier.ADULT_18_PLUS) "Verified 18+ adult mode." else "Under-18 minor-safe mode active (no targeted ads, custom relays locked)."
            )
        }
    }

    fun createChatRoom(name: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to create a private group.")) return
        val clean = name.trim().take(40)
        if (clean.isEmpty()) return
        val roomId = "room-${UUID.randomUUID().toString().take(8)}"
        ioScope.launch(ioDispatcher) {
            engineRepo.createWhistleblowerRoom(roomId).onFailure { err ->
                _state.update { it.copy(errorBanner = "Could not create encrypted group: ${err.message}") }
                return@launch
            }
            val room = ChatRoom(roomId, clean, listOf(_state.value.handle), emptyList())
            _state.update { it.copy(chatRooms = listOf(room) + it.chatRooms, errorBanner = null, statusToast = "Private encrypted group created") }
        }
    }

    fun inviteMemberToRoom(roomId: String, code: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to invite members.")) return
        val clean = code.trim().take(64)
        if (clean.isEmpty()) return
        _state.update { s ->
            s.copy(
                chatRooms = s.chatRooms.map { r ->
                    if (r.id != roomId || clean in r.members) r else r.copy(members = r.members + clean)
                },
                statusToast = "Member invited"
            )
        }
    }

    fun sendGroupMessage(roomId: String, text: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to send private messages.")) return
        val clean = text.trim().take(500)
        if (clean.isEmpty()) return
        ioScope.launch(ioDispatcher) {
            val frameJson = engineRepo.encryptMarmotMessage(roomId, clean).getOrElse { err ->
                _state.update { it.copy(errorBanner = "Encryption failed — message not sent: ${err.message}") }
                return@launch
            }
            val signed = signEventWithGuardianOrVault(
                kind = 445,
                tags = listOf(listOf("room", roomId)),
                content = frameJson
            ).getOrElse { err ->
                _state.update { it.copy(errorBanner = "Could not sign group message: ${err.message}") }
                return@launch
            }
            publishOrQueueSignedEvent(signed)
            val msg = ChatMessage(UUID.randomUUID().toString().take(8), _state.value.handle, clean, true)
            _state.update { s ->
                s.copy(
                    chatRooms = s.chatRooms.map { r ->
                        if (r.id != roomId) r else r.copy(messages = r.messages + msg)
                    },
                    errorBanner = null
                )
            }
        }
    }

    fun sendDirectMessage(recipientHex: String, text: String) {
        if (!isUnlocked()) return
        if (!requireSignedIn("Sign in or create an account to send direct messages.")) return
        val pk = recipientHex.trim().lowercase()
        // Trust boundary: never auto-resolve untrusted display names from feed posts (prevents DM spoofing).
        if (!Regex("^[0-9a-f]{64}$").matches(pk)) {
            _state.update { it.copy(errorBanner = "Enter the recipient's verified 64-character hex public ID.") }
            return
        }
        val clean = text.trim().take(500)
        if (clean.isEmpty()) return
        ioScope.launch(ioDispatcher) {
            // Prefer forward-secret 2-member Marmot MLS room with auto epoch rotation every 10 msgs
            val existingRoom = synchronized(marmotDmRooms) { marmotDmRooms[pk] }
            val peerKp = synchronized(peerKeyPackages) { peerKeyPackages[pk] }
            if (existingRoom == null && peerKp != null) {
                engineRepo.createMarmotDmRoom(pk, peerKp).onSuccess { created ->
                    val roomId = created.optString("room_id")
                    val hTag = created.optString("blinded_h_tag")
                    if (roomId.isNotBlank()) {
                        synchronized(marmotDmRooms) {
                            if (marmotDmRooms.size >= 100) {
                                marmotDmRooms.entries.firstOrNull()?.key?.let { marmotDmRooms.remove(it) }
                            }
                            marmotDmRooms[pk] = MarmotDmSession(roomId, 0, hTag)
                        }
                        created.optJSONObject("welcome_frame")?.let { w ->
                            val welcomePayload = JSONObject()
                                .put("type", "sion_marmot_dm_welcome")
                                .put("room_id", roomId)
                                .put("welcome_frame", w)
                                .toString()
                            engineRepo.nip17WrapDm(pk, welcomePayload).onSuccess { giftWrap ->
                                networkClient?.sendEventFrame(JSONArray().put("EVENT").put(giftWrap).toString())
                            }
                        }
                        if (hTag.isNotBlank()) {
                            created.optJSONObject("commit_frame")?.let { c ->
                                engineRepo.signPrivacyEvent(
                                    kind = 445,
                                    tags = listOf(listOf("h", hTag)),
                                    content = c.toString()
                                ).onSuccess { signedC ->
                                    networkClient?.sendEventFrame(JSONArray().put("EVENT").put(signedC).toString())
                                }
                            }
                        }
                    }
                }
            }
            val activeDm = synchronized(marmotDmRooms) { marmotDmRooms[pk] }
            if (activeDm != null) {
                val frame = engineRepo.encryptMarmotMessage(activeDm.roomId, clean).getOrNull()
                if (frame != null) {
                    val signedMsg = engineRepo.signPrivacyEvent(
                        kind = 445,
                        tags = listOf(listOf("h", activeDm.hTag)),
                        content = frame
                    ).getOrNull()
                    if (signedMsg != null) {
                        networkClient?.sendEventFrame(JSONArray().put("EVENT").put(signedMsg).toString())
                    }
                    val nextCnt = activeDm.sentCount + 1
                    var currentHTag = activeDm.hTag
                    if (nextCnt % 10 == 0) {
                        engineRepo.rotateMarmotEpoch(activeDm.roomId).onSuccess { rot ->
                            val rotHTag = rot.optString("blinded_h_tag").ifBlank { currentHTag }
                            currentHTag = rotHTag
                            rot.optJSONObject("commit_frame")?.let { cf ->
                                engineRepo.signPrivacyEvent(
                                    kind = 445,
                                    tags = listOf(listOf("h", rotHTag)),
                                    content = cf.toString()
                                ).onSuccess { signedRot ->
                                    networkClient?.sendEventFrame(JSONArray().put("EVENT").put(signedRot).toString())
                                }
                            }
                        }
                    }
                    synchronized(marmotDmRooms) { marmotDmRooms[pk] = MarmotDmSession(activeDm.roomId, nextCnt, currentHTag) }
                    val msg = ChatMessage(UUID.randomUUID().toString().take(8), "You → ${pk.take(8)}… (Forward-Secret E2EE)", clean, true)
                    _state.update { it.copy(directMessages = it.directMessages + msg, errorBanner = null, statusToast = "Forward-secret message sent") }
                    return@launch
                }
            }
            val wrapped = engineRepo.nip17WrapDm(pk, clean).getOrElse { err ->
                _state.update { it.copy(errorBanner = "Could not encrypt message: ${err.message}") }
                return@launch
            }
            networkClient?.sendEventFrame(JSONArray().put("EVENT").put(wrapped).toString())
            val msg = ChatMessage(UUID.randomUUID().toString().take(8), "You → ${pk.take(8)}…", clean, true)
            _state.update { it.copy(directMessages = it.directMessages + msg, errorBanner = null, statusToast = "Encrypted message sent") }
        }
    }

    fun runDiagnostics() {
        if (!isUnlocked()) return
        _state.update { it.copy(busy = true) }
        ioScope.launch(ioDispatcher) {
            val res = engineRepo.runSelfTest14()
            val passed = res.count { it.second }
            _state.update {
                it.copy(
                    busy = false,
                    selfTestResults = res,
                    statusToast = "Device safety check: $passed/${res.size} passed"
                )
            }
        }
    }

    fun updateGovernorSliders(battery: Int, storage: Int, temp: Int, offlineSim: Boolean) {
        if (!isUnlocked()) return
        // Enforce hard hardware-safety ceilings (battery floor >= 20%, thermal ceiling <= 39.0 C).
        val safeBattery = battery.coerceIn(20, 100)
        val safeTemp = temp.coerceIn(200, 390)
        _state.update { it.copy(batterySlider = safeBattery, storageSlider = storage.coerceIn(0, 500), tempSlider = safeTemp, offlineSim = offlineSim) }
    }

    fun selectNodePreset(preset: NodePreset) {
        if (!isUnlocked()) return
        _state.update { s ->
            val nextGb = preset.dailyGb
            val nextHrs = preset.activeHours
            val nextStorage = preset.storageGb
            val safeTemp = preset.tempTenthsC.coerceIn(200, 390)
            val safeBat = preset.minBatteryPct.coerceIn(20, 100)
            val est = computeEarningsEstimate(s.dataPlan, nextGb, nextHrs, 200, s.monthlyRechargeInr)
            s.copy(
                nodePreset = preset,
                dailyDataCapGb = nextGb,
                activeHoursPerDay = nextHrs,
                storageShareGb = nextStorage,
                tempSlider = safeTemp,
                batterySlider = safeBat,
                earningsEstimate = est,
                statusToast = "${preset.label} preset applied"
            )
        }
    }

    fun setDataPlan(plan: DataPlanType) {
        if (!isUnlocked()) return
        _state.update { s ->
            val est = computeEarningsEstimate(plan, s.dailyDataCapGb, s.activeHoursPerDay, 200, s.monthlyRechargeInr)
            s.copy(dataPlan = plan, earningsEstimate = est)
        }
    }

    fun updateNodeEarningsInputs(dailyGb: Int, activeHours: Int, storageGb: Int, rechargeInr: Int = 349) {
        if (!isUnlocked()) return
        val g = dailyGb.coerceIn(1, 50)
        val h = activeHours.coerceIn(1, 24)
        val st = storageGb.coerceIn(1, 128)
        val rc = rechargeInr.coerceIn(0, 10_000)
        _state.update { s ->
            val est = computeEarningsEstimate(s.dataPlan, g, h, 200, rc)
            s.copy(
                nodePreset = NodePreset.CUSTOM,
                dailyDataCapGb = g,
                activeHoursPerDay = h,
                storageShareGb = st,
                monthlyRechargeInr = rc,
                earningsEstimate = est
            )
        }
    }

    fun applyGovernor() {
        if (!isUnlocked()) return
        val s = _state.value
        val mode = if (s.offlineSim) "offline_radio" else "wifi"
        ioScope.launch(ioDispatcher) {
            val res = engineRepo.tickHardwareGovernor(s.batterySlider, s.batterySlider >= 80, s.tempSlider, 48, s.storageSlider, mode)
            res.onSuccess { json ->
                _state.update { it.copy(governorSummary = json, errorBanner = null, statusToast = "Node governor applied") }
            }.onFailure { err ->
                _state.update { it.copy(governorSummary = err.message ?: "Blocked", errorBanner = err.message) }
            }
        }
    }

    fun setSiraRole(roleId: String, enabled: Boolean) {
        if (!isUnlocked()) return
        if (roleId == "scraper_fetch" && enabled && !_state.value.scraperIpConsent) {
            _state.update { it.copy(errorBanner = "Accept the IP-visibility privacy notice before turning on public website fetching.") }
            return
        }
        val next = _state.value.siraRoles.toMutableMap()
        next[roleId] = enabled
        ioScope.launch(ioDispatcher) {
            engineRepo.setSiraConsent(
                storage = next["storage_backup"] ?: true,
                computeNpu = next["compute_sort"] ?: false,
                publicScraper = next["scraper_fetch"] ?: false,
                scraperIpConsent = _state.value.scraperIpConsent,
                fieldCapture = next["field_photos"] ?: true
            ).onSuccess {
                synchronized(stateMutationLock) {
                    val s = _state.value
                    if (s.vaultMode != VaultMode.UNLOCKED) return@onSuccess
                    vault.putBoolean("sira_role_$roleId", enabled)
                    _state.value = s.copy(siraRoles = next, errorBanner = null)
                }
            }.onFailure { err ->
                _state.update { s -> s.copy(errorBanner = "Could not update helper setting: ${err.message}") }
            }
        }
    }

    fun setScraperIpConsent(consented: Boolean) {
        if (!isUnlocked()) return
        val nextRoles = if (!consented) _state.value.siraRoles + ("scraper_fetch" to false) else _state.value.siraRoles
        ioScope.launch(ioDispatcher) {
            engineRepo.setSiraConsent(
                storage = nextRoles["storage_backup"] ?: true,
                computeNpu = nextRoles["compute_sort"] ?: false,
                publicScraper = nextRoles["scraper_fetch"] ?: false,
                scraperIpConsent = consented,
                fieldCapture = nextRoles["field_photos"] ?: true
            ).onSuccess {
                synchronized(stateMutationLock) {
                    val s = _state.value
                    if (s.vaultMode != VaultMode.UNLOCKED) return@onSuccess
                    vault.putBoolean("scraper_ip_consent", consented)
                    if (!consented) vault.putBoolean("sira_role_scraper_fetch", false)
                    _state.value = s.copy(scraperIpConsent = consented, siraRoles = nextRoles, errorBanner = null)
                }
            }.onFailure { err ->
                _state.update { s -> s.copy(errorBanner = "Could not update privacy consent: ${err.message}") }
            }
        }
    }

    fun addBackupRelay(rawUrl: String) {
        if (!isUnlocked()) return
        if (_state.value.ageTier != AgeTier.ADULT_18_PLUS) {
            _state.update { it.copy(errorBanner = "Under-18 accounts stay locked to this community server.") }
            return
        }
        RelayUrlValidator.validatePublicWssUrl(rawUrl).onSuccess { normalized ->
            val current = _state.value.customRelays
            if (normalized in current) {
                _state.update { it.copy(statusToast = "Relay already added") }
                return
            }
            if (current.size >= 8) {
                _state.update { it.copy(errorBanner = "Maximum 8 backup relays allowed.") }
                return
            }
            val next = current + normalized
            vault.putStringSet("custom_relays", next.toSet())
            if (!_state.value.relayLive) {
                networkClient?.connectRelay(normalized)
            }
            _state.update { it.copy(customRelays = next, errorBanner = null, statusToast = "Backup relay added") }
        }.onFailure { err ->
            _state.update { it.copy(errorBanner = err.message) }
        }
    }

    fun removeBackupRelay(url: String) {
        if (!isUnlocked()) return
        val next = _state.value.customRelays.filterNot { it == url }
        vault.putStringSet("custom_relays", next.toSet())
        _state.update { it.copy(customRelays = next) }
    }

    fun searchGazette(query: String) {
        if (!isUnlocked()) return
        val q = query.trim().take(80)
        if (q.isEmpty()) return
        ioScope.launch(ioDispatcher) {
            val res = engineRepo.searchGazette(q)
            res.onSuccess { hits ->
                synchronized(stateMutationLock) {
                    val cur = _state.value
                    if (cur.vaultMode != VaultMode.UNLOCKED) return@onSuccess
                    val nextGaz = cur.gazetteSearchesCount + 1
                    vault.putString("contrib_gazette", nextGaz.toString())
                    _state.value = cur.copy(
                        gazetteResults = if (hits.isEmpty()) listOf("No offline gazette match for '$q' (load Vault 2 snapshot to expand).") else hits,
                        gazetteSearchesCount = nextGaz,
                        errorBanner = null
                    )
                }
            }.onFailure { err ->
                _state.update {
                    it.copy(
                        gazetteResults = listOf("Gazette engine error: ${err.message ?: "unavailable"}"),
                        errorBanner = err.message
                    )
                }
            }
        }
    }

    fun recordLocalContributionCheck() {
        if (!isUnlocked()) return
        _state.update { it.copy(busy = true) }
        ioScope.launch(ioDispatcher) {
            val t0 = clockMs()
            val res = engineRepo.runSelfTest14()
            val elapsedMs = (clockMs() - t0).coerceAtLeast(0L)
            val passed = res.count { it.second }
            synchronized(stateMutationLock) {
                val cur = _state.value
                if (cur.vaultMode != VaultMode.UNLOCKED) return@launch
                if (res.size >= 14 && passed == res.size) {
                    val nextTasks = cur.computeTasksDone + 1
                    val summary = "$passed/${res.size} safety checks passed (${elapsedMs} ms)"
                    vault.putString("contrib_compute_tasks", nextTasks.toString())
                    vault.putString("contrib_compute_last", summary)
                    _state.value = cur.copy(
                        busy = false,
                        selfTestResults = res,
                        computeTasksDone = nextTasks,
                        lastComputeSummary = summary,
                        errorBanner = null,
                        statusToast = "Contribution check saved ($passed/${res.size} passed)"
                    )
                } else {
                    _state.value = cur.copy(
                        busy = false,
                        selfTestResults = res,
                        errorBanner = "Contribution check incomplete ($passed/${res.size} passed; 14 required) — not credited."
                    )
                }
            }
        }
    }

    fun openWaterMiniApp() {
        if (!isUnlocked()) return
        val resp = sandbox.dispatch(
            """{"op":"get_ward_context"}""",
            _state.value.selectedWardId,
            _state.value.issues.map { it.title }
        )
        _state.update {
            it.copy(
                miniAppActive = resp.optBoolean("ok", false),
                miniAppStatus = if (resp.optBoolean("ok")) "Ward Water Tracker running in sandbox (${_state.value.selectedWardId})." else resp.optString("error")
            )
        }
    }

    fun closeMiniApp() {
        if (!isUnlocked()) return
        _state.update { it.copy(miniAppActive = false, miniAppStatus = "Mini-App closed.") }
    }

    fun saveProfile(name: String, handle: String) {
        if (!isUnlocked()) return
        val cleanName = name.trim().take(40).ifEmpty { "Citizen" }
        val rawHandle = handle.trim().take(32).ifEmpty { "@neighbor" }
        val cleanHandle = if (rawHandle.startsWith("@")) rawHandle else "@$rawHandle"
        vault.putString("display_name", cleanName)
        vault.putString("handle", cleanHandle)
        val nowSec = wallClockMs() / 1000L
        if (myPubkeyHex.length == 64) {
            upsertAuthorProfile(myPubkeyHex, cleanName, cleanHandle, nowSec)
        }
        _state.update { s ->
            val updatedPosts = if (myPubkeyHex.length == 64) {
                s.posts.map { p ->
                    if (p.authorPubkey.equals(myPubkeyHex, ignoreCase = true)) {
                        p.copy(author = cleanName, authorHandle = cleanHandle)
                    } else p
                }
            } else s.posts
            s.copy(
                displayName = cleanName,
                handle = cleanHandle,
                posts = updatedPosts,
                accountFeedback = "✓ Profile saved!",
                accountFeedbackIsError = false,
                statusToast = "Profile saved"
            )
        }
        publishOwnProfileMetadata()
    }

    fun savePins(primaryPin: String, duressPin: String, onDone: () -> Unit = {}) {
        if (!isUnlocked()) return
        val cleanPrimary = primaryPin.trim()
        if (cleanPrimary.length < 4) {
            _state.update {
                it.copy(
                    errorBanner = "Account PIN must be at least 4 characters.",
                    accountFeedback = "Account PIN must be at least 4 characters.",
                    accountFeedbackIsError = true
                )
            }
            return
        }
        val cleanDuress = duressPin.trim()
        if (cleanDuress.isNotEmpty() && cleanDuress.length < 4) {
            _state.update {
                it.copy(
                    errorBanner = "Extra Privacy PIN must be at least 4 characters (or leave blank).",
                    accountFeedback = "Extra Privacy PIN must be at least 4 characters (or leave blank).",
                    accountFeedbackIsError = true
                )
            }
            return
        }
        if (cleanDuress.isNotEmpty() && cleanPrimary == cleanDuress) {
            _state.update {
                it.copy(
                    errorBanner = "Extra Privacy PIN must differ from Account PIN.",
                    accountFeedback = "Extra Privacy PIN must differ from Account PIN.",
                    accountFeedbackIsError = true
                )
            }
            return
        }
        ioScope.launch(ioDispatcher) {
            val existingSecretHex = vault.getUnsealedSecret(PENDING_SECRET_HEX_KEY)
            val provObj = engineRepo.provisionVaultFromSecret(
                primaryPin = cleanPrimary,
                duressPin = cleanDuress.ifEmpty { null },
                existingSecretHex = existingSecretHex
            ).getOrElse { err ->
                _state.update {
                    it.copy(
                        errorBanner = "Vault setup failed: ${err.message}",
                        accountFeedback = "Vault setup failed: ${err.message}",
                        accountFeedbackIsError = true
                    )
                }
                return@launch
            }
            val snap = engineRepo.exportVaultSnapshot().getOrElse { err ->
                _state.update { it.copy(errorBanner = "Vault snapshot failed: ${err.message}") }
                return@launch
            }
            if (!vault.putSealedSecret(VAULT_SNAPSHOT_KEY, snap)) {
                _state.update { it.copy(errorBanner = "Hardware Keystore failed to seal vault snapshot.") }
                return@launch
            }
            val cloudShare = provObj.optString("cloud_share", "")
            val npubHex = provObj.optString("npub_xonly_hex", "")
            val authTokenSha = provObj.optString("auth_token_sha256", "")
            val enrollSigHex = provObj.optString("enroll_sig_hex", "")
            val words12 = provObj.optString("recovery_words_12", "")
            var enrolledOk = false
            val client = networkClient
            if (client != null && cloudShare.isNotBlank() && npubHex.length == 64 && authTokenSha.isNotBlank() && enrollSigHex.isNotBlank()) {
                val enrollBody = JSONObject()
                    .put("npub_hex", npubHex)
                    .put("cloud_share", JSONObject(cloudShare))
                    .put("auth_token_sha256", authTokenSha)
                    .put("enroll_sig_hex", enrollSigHex)
                    .toString()
                val enrollRes = client.postBoundedJson("$GUARDIAN_BASE_URL/enroll", enrollBody)
                if (enrollRes.isSuccess) {
                    enrolledOk = true
                    vault.remove(GUARDIAN_SHARE_KEY) // Share #2 never lingers on device once Guardian holds it!
                } else {
                    _state.update {
                        it.copy(
                            errorBanner = "Cloud backup enrollment failed — lock not marked synced: ${enrollRes.exceptionOrNull()?.message}",
                            accountFeedback = "Cloud backup enrollment failed — retry once online.",
                            accountFeedbackIsError = true
                        )
                    }
                    return@launch
                }
            }
            if (!enrolledOk && cloudShare.isNotBlank()) {
                vault.putSealedSecret(GUARDIAN_SHARE_KEY, cloudShare)
            }
            vault.putBoolean("guardian_synced", enrolledOk)
            if (npubHex.length == 64) {
                vault.putSealedSecret(GUARDIAN_NPUB_KEY, npubHex)
                myPubkeyHex = npubHex.lowercase()
            }
            // Attempt to claim chosen handle on Guardian if secret key was just provisioned
            val chosenHandle = _state.value.handle.trim().trimStart('@').lowercase()
            if (!existingSecretHex.isNullOrBlank() && client != null && Regex("^[a-z0-9][a-z0-9_-]{1,22}[a-z0-9]$").matches(chosenHandle)) {
                val ts = wallClockMs() / 1000L
                engineRepo.signHandleClaim(existingSecretHex, chosenHandle, ts).onSuccess { signedClaim ->
                    val emailProof = vault.getUnsealedSecret("signup_email_proof_token")
                    if (!emailProof.isNullOrBlank()) signedClaim.put("signup_proof_token", emailProof)
                    client.postBoundedJson("$GUARDIAN_BASE_URL/handles/claim", signedClaim.toString())
                        .onSuccess { vault.remove("signup_email_proof_token") }
                }
            }
            vault.remove("biometric_sealed_pin")
            vault.putBoolean(BIOMETRIC_ENABLED_KEY, false)
            vault.putBoolean(HAS_DURESS_PIN_KEY, cleanDuress.isNotEmpty())
            vault.remove(PENDING_SECRET_HEX_KEY)
            vault.putBooleanSync(VAULT_LOCKED_KEY, false)
            synchronized(unlockLock) {
                authGeneration += 1
                pendingAutoUnlockPin = ""
                unlockedSessionPin = cleanPrimary
            }
            persistActiveSession(cleanPrimary, preserveSealedAt = false)
            val msg = if (cleanDuress.isNotEmpty()) {
                "✓ Account Lock + Extra Privacy PIN saved!"
            } else {
                "✓ Account PIN saved safely on this device!"
            }
            _state.update {
                it.copy(
                    hasPinsConfigured = true,
                    hasDuressPinConfigured = cleanDuress.isNotEmpty(),
                    biometricEnabled = false,
                    guardianSynced = enrolledOk,
                    backupWordsPreview = words12.ifBlank { it.backupWordsPreview },
                    accountFeedback = msg,
                    accountFeedbackIsError = false,
                    errorBanner = null,
                    statusToast = msg
                )
            }
            onDone()
        }
    }

    fun saveSinglePin(primaryPin: String, onDone: () -> Unit = {}) {
        savePins(primaryPin, "", onDone = onDone)
    }

    fun lockScreen() {
        synchronized(unlockLock) {
            authGeneration += 1
            pendingAutoUnlockPin = ""
            unlockedSessionPin = ""
            vaultImportJob?.cancel()
        }
        clearPersistedSession()
        if (!_state.value.hasPinsConfigured) {
            _state.update { it.copy(errorBanner = "Set your Account PIN before locking.") }
            return
        }
        vault.putBooleanSync(VAULT_LOCKED_KEY, true)
        val snap = vault.getUnsealedSecret(VAULT_SNAPSHOT_KEY)
        synchronized(unlockLock) {
            vaultImportJob = if (!snap.isNullOrBlank()) {
                ioScope.launch(ioDispatcher) {
                    engineRepo.importVaultSnapshot(snap).onFailure {
                        _state.update {
                            it.copy(errorBanner = "Vault re-lock failed — close the app to clear memory.")
                        }
                    }
                }
            } else {
                _state.update {
                    it.copy(errorBanner = "Stored vault snapshot unavailable — close the app to clear memory.")
                }
                null
            }
        }
        _state.update { it.copy(vaultMode = VaultMode.LOCKED, showAccountDialog = false) }
    }

    fun unlockWithPin(pin: String) {
        if (_state.value.vaultMode == VaultMode.DECOY_READ_ONLY) return
        val cleanPin = pin.trim()
        val pendingImport: Job?
        var manualGen = 0
        val preCheckError: String? = synchronized(unlockLock) {
            val nowWall = wallClockMs()
            val nowMono = clockMs()
            // Fail closed on backward wall-clock skew WITHOUT decreasing either watermark.
            if (lastFailWallMs != Long.MIN_VALUE && nowWall < lastFailWallMs) {
                lockoutUntilWallMs = if (lockoutUntilWallMs == Long.MIN_VALUE) {
                    lastFailWallMs + LOCKOUT_DURATION_MS
                } else {
                    maxOf(lockoutUntilWallMs, lastFailWallMs + LOCKOUT_DURATION_MS)
                }
                lockoutUntilMonoMs = if (lockoutUntilMonoMs == Long.MIN_VALUE) {
                    nowMono + LOCKOUT_DURATION_MS
                } else {
                    maxOf(lockoutUntilMonoMs, nowMono + LOCKOUT_DURATION_MS)
                }
                persistLockoutStateLocked()
                pendingImport = null
                return@synchronized "Clock rollback detected. Locked for 30s."
            }
            if (lockoutUntilMonoMs != Long.MIN_VALUE && nowMono < lockoutUntilMonoMs) {
                val secs = ((lockoutUntilMonoMs - nowMono) / 1000L).coerceAtLeast(1L)
                pendingImport = null
                return@synchronized "Too many attempts. Try again in ${secs}s."
            }
            if (lockoutUntilWallMs != Long.MIN_VALUE && nowWall < lockoutUntilWallMs) {
                val secs = ((lockoutUntilWallMs - nowWall) / 1000L).coerceAtLeast(1L)
                pendingImport = null
                return@synchronized "Too many attempts. Try again in ${secs}s."
            }
            if (unlockInFlight) {
                pendingImport = null
                return@synchronized "Checking PIN, please wait..."
            }
            if (cleanPin.isEmpty() || !_state.value.hasPinsConfigured) {
                pendingImport = null
                return@synchronized "Vault not provisioned — cannot unlock."
            }
            unlockInFlight = true
            authGeneration += 1
            manualGen = authGeneration
            pendingAutoUnlockPin = ""
            pendingImport = vaultImportJob
            null
        }
        if (preCheckError != null) {
            _state.update { it.copy(errorBanner = preCheckError) }
            return
        }
        ioScope.launch(ioDispatcher) {
            try {
                // Ensure cold-start or lockScreen() sealed vault snapshot finished importing before Argon2id check.
                pendingImport?.join()
                if (synchronized(unlockLock) { authGeneration != manualGen }) return@launch
                var res = engineRepo.unlockWithPinFull(cleanPin, null)
                if (res.isFailure && res.exceptionOrNull()?.message?.contains("not provisioned", ignoreCase = true) == true) {
                    val sealedSnap = vault.getUnsealedSecret(VAULT_SNAPSHOT_KEY)
                    if (!sealedSnap.isNullOrBlank() && engineRepo.importVaultSnapshot(sealedSnap).isSuccess) {
                        res = engineRepo.unlockWithPinFull(cleanPin, null)
                    }
                }
                res.onSuccess { (mode, revokeTok) ->
                    if (synchronized(unlockLock) { authGeneration != manualGen }) return@onSuccess
                    synchronized(unlockLock) {
                        clearLockoutStateLocked()
                    }
                    when (mode) {
                        "DECOY_READ_ONLY" -> {
                            val npubForRevoke = vault.getUnsealedSecret(GUARDIAN_NPUB_KEY) ?: myPubkeyHex
                            if (!revokeTok.isNullOrBlank() && npubForRevoke.length == 64) {
                                val revokeBody = JSONObject()
                                    .put("npub_hex", npubForRevoke)
                                    .put("auth_token", revokeTok)
                                    .toString()
                                ioScope.launch(ioDispatcher) {
                                    networkClient?.postBoundedJson("$GUARDIAN_BASE_URL/revoke", revokeBody)
                                }
                            }
                            triggerAtomicDuressWipe()
                        }
                        "PRIMARY_CITIZEN" -> {
                            synchronized(unlockLock) {
                                if (authGeneration != manualGen) return@onSuccess
                                unlockedSessionPin = cleanPin
                            }
                            persistActiveSession(cleanPin, preserveSealedAt = false)
                            vault.putBooleanSync(VAULT_LOCKED_KEY, false)
                            _state.update { it.copy(vaultMode = VaultMode.UNLOCKED, errorBanner = null) }
                            syncAssignedHandleFromGuardian()
                        }
                        else -> _state.update { it.copy(errorBanner = "Unexpected vault state — failing closed.") }
                    }
                }.onFailure {
                    val msg = synchronized(unlockLock) {
                        val nowWall = wallClockMs()
                        val nowMono = clockMs()
                        lastFailWallMs = if (lastFailWallMs == Long.MIN_VALUE) nowWall else maxOf(lastFailWallMs, nowWall)
                        failedUnlockAttempts += 1
                        val errText = if (failedUnlockAttempts >= MAX_UNLOCK_ATTEMPTS) {
                            lockoutUntilWallMs = maxOf(
                                if (lockoutUntilWallMs == Long.MIN_VALUE) 0L else lockoutUntilWallMs,
                                lastFailWallMs + LOCKOUT_DURATION_MS
                            )
                            lockoutUntilMonoMs = nowMono + LOCKOUT_DURATION_MS
                            failedUnlockAttempts = 0
                            "Too many attempts. Locked for 30s."
                        } else {
                            "Incorrect PIN"
                        }
                        persistLockoutStateLocked()
                        errText
                    }
                    _state.update { it.copy(errorBanner = msg) }
                }
            } finally {
                synchronized(unlockLock) {
                    unlockInFlight = false
                }
            }
        }
    }

    fun triggerAtomicDuressWipe() {
        networkClient?.disconnect()
        synchronized(unlockLock) {
            vaultImportJob?.cancel()
            vaultImportJob = null
            authGeneration += 1
            pendingAutoUnlockPin = ""
            unlockedSessionPin = ""
            ownMarmotKpPublished = false
        }
        clearPersistedSession()
        synchronized(marmotDmRooms) { marmotDmRooms.clear() }
        synchronized(handledWelcomeIds) { handledWelcomeIds.clear() }
        synchronized(peerKeyPackages) { peerKeyPackages.clear() }
        synchronized(authorProfileLock) { authorProfiles.clear() }
        clearOutbox()
        synchronized(myReactionEventIds) { myReactionEventIds.clear() }
        synchronized(myRepostEventIds) { myRepostEventIds.clear() }
        synchronized(seenReactionRepostEventIds) { seenReactionRepostEventIds.clear() }
        synchronized(pendingRepliesLock) { pendingRepliesByRoot.clear() }
        synchronized(pendingPostGatesLock) { pendingPostGates.clear() }
        synchronized(authorGateListsLock) { authorGateLists.clear() }
        clearBlossomImageCache()
        onClearUiCachesHook()
        privateFollowsUpdatedAt = 0L
        bookmarksUpdatedAt = 0L
        mutesUpdatedAt = 0L
        pinUpdatedAt = 0L
        myPubkeyHex = ""
        onDuressWipe()
        onDuressWipeHook()
        synchronized(stateMutationLock) {
            val wipedOk = vault.wipeAllSync()
            _state.value = HorizonUiState(
                vaultMode = VaultMode.DECOY_READ_ONLY,
                activeView = HorizonView.FEED,
                enabledModules = emptySet(),
                posts = emptyList(),
                issues = emptyList(),
                polls = emptyList(),
                bazaar = emptyList(),
                claimedNoticeIds = emptySet(),
                chatRooms = emptyList(),
                directMessages = emptyList(),
                customRelays = emptyList(),
                siraRoles = emptyMap(),
                scraperIpConsent = false,
                ageTier = AgeTier.MINOR_UNDER18,
                hasPinsConfigured = false,
                myPublicFollows = emptySet(),
                profileTargetPubkey = null,
                profileTab = "posts",
                focusedPostId = null,
                focusedPostStatus = null,
                displayName = "Member",
                handle = "@member",
                errorBanner = if (wipedOk) null else "Partial wipe warning — remove app data in Android settings."
            )
        }
    }
}
