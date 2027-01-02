package org.nostrcivic.mobile

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.data.CivicEngineBackend
import org.nostrcivic.mobile.data.CivicEngineRepository
import org.nostrcivic.mobile.state.CivicReactionType
import org.nostrcivic.mobile.state.DataPlanType
import org.nostrcivic.mobile.state.NodePreset
import org.nostrcivic.mobile.security.InMemoryVaultPreferencesStore
import org.nostrcivic.mobile.spec.CategorySpec
import org.nostrcivic.mobile.spec.CitySpec
import org.nostrcivic.mobile.spec.LanguageSpec
import org.nostrcivic.mobile.spec.ModuleSpec
import org.nostrcivic.mobile.spec.StateSpec
import org.nostrcivic.mobile.spec.UiSpecBundle
import org.nostrcivic.mobile.spec.WardSpec
import org.nostrcivic.mobile.state.AgeTier
import org.nostrcivic.mobile.state.PhotoAttachment
import org.nostrcivic.mobile.state.SionHorizonController
import org.nostrcivic.mobile.state.VaultMode

private fun default14EnginesJson(): String =
    (1..14).joinToString(prefix = "[", postfix = "]") {
        """{"display_name":"Test Engine $it","passed":true}"""
    }

private class StubVaultBackend(
    var failSign: Boolean = false,
    var failImport: Boolean = false,
    var requireImportedOrProvisioned: Boolean = false,
    var importedPrimaryPin: String? = null,
    var rawPhotoJsonOverride: String? = null,
    var photoAction: String = "CREATED_CANONICAL_ISSUE",
    var matchedIssueId: String? = null,
    var selfTestEnginesJson: String? = null,
    var onRunDiagnostics: (() -> Unit)? = null,
    var recordedRpcCommands: MutableList<String> = mutableListOf()
) : CivicEngineBackend {
    private var primary = ""
    private var duress = ""
    private var vaultLoaded = false
    var importCount = 0
    override fun provisionCitizenVault(primaryPin: String, duressPin: String): String {
        primary = primaryPin; duress = duressPin; vaultLoaded = true; return "{}"
    }
    override fun unlockWithPin(pin: String, storageDirPath: String?): String {
        if (requireImportedOrProvisioned && !vaultLoaded) {
            error("citizen vault not provisioned yet")
        }
        return when (pin) {
            duress -> """{"mode":"DECOY_READ_ONLY"}"""
            primary -> """{"mode":"PRIMARY_CITIZEN"}"""
            else -> error("Incorrect PIN")
        }
    }
    override fun dispatchJsonRpc(commandJson: String): String {
        recordedRpcCommands.add(commandJson)
        return when {
            commandJson.contains("provision_vault_from_secret") -> {
                val obj = org.json.JSONObject(commandJson)
                primary = obj.optString("primary_pin", "")
                duress = obj.optString("duress_pin", "")
                vaultLoaded = true
                """{"npub_xonly_hex":"${"a".repeat(64)}","cloud_share":"share","auth_token_sha256":"${"b".repeat(64)}","enroll_sig_hex":"${"c".repeat(128)}","recovery_words_12":"abandon ability able about above absent absorb abstract absurd abuse access accident"}"""
            }
            commandJson.contains("export_vault_snapshot") -> """{"snapshot_json":"{\"ok\":true}"}"""
            commandJson.contains("import_vault_snapshot") -> {
                importCount += 1
                if (failImport) error("import boom")
                vaultLoaded = true
                importedPrimaryPin?.let { primary = it }
                """{"ok":true}"""
            }
            commandJson.contains("run_self_diagnostics") -> {
                onRunDiagnostics?.invoke()
                """{"engines":${selfTestEnginesJson ?: default14EnginesJson()}}"""
            }
            commandJson.contains("sign_social_note") -> {
                if (failSign) error("decoy mode")
                """{"signed_event":{"id":"ev1","pubkey":"pk1","kind":1,"created_at":1,"tags":[],"content":"hi","sig":"sig1"}}"""
            }
            commandJson.contains("encrypt_private_follows") -> """{"ciphertext":"opaque-nip44-ct","count":1}"""
            commandJson.contains("decrypt_private_follows") -> """{"pubkeys":["${"d".repeat(64)}"]}"""
            commandJson.contains("sign_privacy_event") -> {
                val obj = org.json.JSONObject(commandJson)
                val kind = obj.getInt("kind")
                val tags = obj.optJSONArray("tags") ?: org.json.JSONArray()
                val content = obj.optString("content", "")
                org.json.JSONObject().put(
                    "signed_event",
                    org.json.JSONObject()
                        .put("id", "e".repeat(64))
                        .put("pubkey", "a".repeat(64))
                        .put("kind", kind)
                        .put("created_at", 1L)
                        .put("tags", tags)
                        .put("content", content)
                        .put("sig", "f".repeat(128))
                ).toString()
            }
            else -> """{"ok":true}"""
        }
    }
    override fun submitPhotoReport(
        statutoryRuleId: String, title: String, summary: String, geohash7: String,
        rawImageBytes: ByteArray, rgbWidth: Int, rgbHeight: Int, rgbPreviewBytes: ByteArray
    ): String {
        rawPhotoJsonOverride?.let { return it }
        val matchedJson = matchedIssueId?.let { "\"$it\"" } ?: "null"
        return """{"action":"$photoAction","matched_existing_issue_id":$matchedJson}"""
    }
    override fun submitVernacularVoiceReport(
        bcp47Lang: String, geohash7: String, durationMs: Int, audioMimeType: String, audioBytes: ByteArray
    ) = "{}"
    override fun tickHardwareGovernor(
        batteryPct: Int, isCharging: Boolean, thermalCelsiusTenths: Int,
        swarmRamUsedMb: Int, storageUsedMb: Int, radioLinkMode: String
    ) = """{"paused_by_governor":false}"""
}

class SionHorizonViewModelTest {
    private fun minimalSpec() = UiSpecBundle(
        languages = listOf(LanguageSpec("en-IN", "English", "English", "ltr")),
        translations = mapOf("en-IN" to mapOf("navFeed" to "Feed")),
        states = listOf(StateSpec("KA", "Karnataka", listOf(CitySpec("BLR", "Bengaluru", "tdr1v9q", listOf(WardSpec("W148", "W148", "tdr1v9q")))))),
        modules = listOf(
            ModuleSpec("social_feed", "feed", "navFeed", "sub", true, true, true, false, "accent", "S"),
            ModuleSpec("bazaar", "bazaar", "bazaar", "sub", true, false, true, false, "amber", "B"),
            ModuleSpec("background_relay", "node", "bg", "sub", false, false, false, true, "amber", "R")
        ),
        categories = listOf(CategorySpec("sewage", "INFRA_SEWAGE_001", 3, "catSewage")),
        governorSliders = emptyList(),
        siraRoleToggles = emptyList()
    )

    private fun testScope() = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

    @Test
    fun enforcesCoreModuleMinorDefaultsAndOneTimeAdReward() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = false),
            currentYear = 2026,
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        ctrl.setModuleEnabled("social_feed", false)
        assertTrue("social_feed" in ctrl.state.value.enabledModules)
        ctrl.setModuleEnabled("bazaar", false)
        assertFalse("bazaar" in ctrl.state.value.enabledModules)
        ctrl.setModuleEnabled("background_relay", true)
        assertFalse("background_relay" in ctrl.state.value.enabledModules)

        assertEquals(AgeTier.MINOR_UNDER18, ctrl.state.value.ageTier)
        ctrl.supportLocalAd("bz-1")
        assertEquals(120, ctrl.state.value.communityCredits)
        ctrl.addBackupRelay("wss://relay.damus.io")
        assertTrue(ctrl.state.value.customRelays.isEmpty())

        ctrl.verifyBirthYear("1995")
        ctrl.supportLocalAd("bz-1")
        assertEquals(160, ctrl.state.value.communityCredits)
        // Repeat claim blocked
        ctrl.supportLocalAd("bz-1")
        assertEquals(160, ctrl.state.value.communityCredits)
    }

    @Test
    fun signFailureDoesNotFabricatePostOrAwardPoints() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(failSign = true), enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        val beforeCount = ctrl.state.value.posts.size
        val beforePts = ctrl.state.value.communityCredits
        ctrl.publishPost("should not post")
        assertEquals(beforeCount, ctrl.state.value.posts.size)
        assertEquals(beforePts, ctrl.state.value.communityCredits)
        assertTrue(ctrl.state.value.errorBanner?.contains("Could not sign") == true)
    }

    @Test
    fun failClosedLockoutAndAtomicDuressWipeWithCallback() {
        var now = 1_000L
        var wipeCallbackFired = false
        val vault = InMemoryVaultPreferencesStore()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = true),
            currentYear = 2026,
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope(),
            clockMs = { now },
            wallClockMs = { now },
            onDuressWipe = { wipeCallbackFired = true }
        )
        ctrl.verifyBirthYear("1995")
        ctrl.addBackupRelay("wss://relay.damus.io")
        ctrl.savePins("1234", "9999")
        ctrl.lockScreen()
        assertEquals(VaultMode.LOCKED, ctrl.state.value.vaultMode)
        assertTrue(vault.getBoolean("vault_locked", false))

        // 5 wrong PINs trigger 30s lockout
        repeat(5) { ctrl.unlockWithPin("0000") }
        assertEquals(VaultMode.LOCKED, ctrl.state.value.vaultMode)
        assertTrue(ctrl.state.value.errorBanner?.contains("Locked for 30s") == true)
        now += 31_000L

        // Duress PIN wipes everything atomically and blocks further mutations
        ctrl.unlockWithPin("9999")
        val s = ctrl.state.value
        assertEquals(VaultMode.DECOY_READ_ONLY, s.vaultMode)
        assertTrue(wipeCallbackFired)
        assertTrue(s.posts.isEmpty())
        assertTrue(s.issues.isEmpty())
        assertTrue(s.customRelays.isEmpty())
        assertTrue(s.enabledModules.isEmpty())
        assertEquals(AgeTier.MINOR_UNDER18, s.ageTier)
        assertEquals(null, vault.getUnsealedSecret("rust_vault_snapshot"))
        ctrl.publishPost("blocked in decoy")
        assertTrue(ctrl.state.value.posts.isEmpty())
    }

    @Test
    fun coldStartWithSnapshotAlwaysBootsLockedAndLockReimportsVault() {
        val vault = InMemoryVaultPreferencesStore()
        val backend1 = StubVaultBackend()
        val ctrl1 = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend1, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        ctrl1.savePins("4829", "9173")
        assertEquals(0, backend1.importCount)
        ctrl1.lockScreen()
        assertEquals(1, backend1.importCount)

        // Even if vault_locked persisted as false, cold restart with snapshot MUST boot LOCKED.
        vault.putBooleanSync("vault_locked", false)
        val backend2 = StubVaultBackend()
        backend2.provisionCitizenVault("4829", "9173")
        val ctrl2 = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend2, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        assertEquals(VaultMode.LOCKED, ctrl2.state.value.vaultMode)
        val beforePosts = ctrl2.state.value.posts.size
        ctrl2.publishPost("should be blocked while locked")
        assertEquals(beforePosts, ctrl2.state.value.posts.size)
        ctrl2.unlockWithPin("4829")
        assertEquals(VaultMode.UNLOCKED, ctrl2.state.value.vaultMode)
        ctrl2.publishPost("unlocked post")
        assertEquals(beforePosts + 1, ctrl2.state.value.posts.size)
    }

    @Test
    fun duplicatePhotoPromptBlocksDuplicateIssueCreation() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        val backend = StubVaultBackend(
            photoAction = "PROMPT_ONE_TAP_COSIGN",
            matchedIssueId = "issue-dup-99"
        )
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        val beforeIssues = ctrl.state.value.issues.size
        val beforePts = ctrl.state.value.communityCredits
        val att = PhotoAttachment(
            note = "dup.jpg",
            jpegBytes = byteArrayOf(1, 2, 3),
            rgbWidth = 1,
            rgbHeight = 1,
            rgbPreviewBytes = byteArrayOf(0, 0, 0)
        )
        ctrl.submitCivicReport("INFRA_SEWAGE_001", "Broken Drain", "Same drain", att)
        assertEquals(beforeIssues, ctrl.state.value.issues.size)
        assertEquals(beforePts, ctrl.state.value.communityCredits)
        assertTrue(ctrl.state.value.statusToast?.contains("issue-dup-99") == true)

        // JSON null matched ID uses "existing" fallback cleanly
        backend.matchedIssueId = null
        ctrl.submitCivicReport("INFRA_SEWAGE_001", "Broken Drain", "Null ID", att)
        assertEquals(beforeIssues, ctrl.state.value.issues.size)
        assertTrue(ctrl.state.value.statusToast?.contains("existing") == true)

        // Malformed JSON and unknown action fail closed (no issue created, no +15 pts)
        backend.rawPhotoJsonOverride = "{malformed"
        ctrl.submitCivicReport("INFRA_SEWAGE_001", "Bad JSON", "Fail closed", att)
        assertEquals(beforeIssues, ctrl.state.value.issues.size)
        assertEquals(beforePts, ctrl.state.value.communityCredits)
        assertTrue(ctrl.state.value.errorBanner?.contains("unexpected response") == true)

        backend.rawPhotoJsonOverride = """{"action":"UNKNOWN_OP"}"""
        ctrl.submitCivicReport("INFRA_SEWAGE_001", "Unknown Op", "Fail closed", att)
        assertEquals(beforeIssues, ctrl.state.value.issues.size)
        assertEquals(beforePts, ctrl.state.value.communityCredits)
    }

    @Test
    fun lockScreenFailureSurfacesErrorAndLockedFlagFailsClosedWhenUnsealNull() {
        val vault = InMemoryVaultPreferencesStore()
        val backend = StubVaultBackend(failImport = true)
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        ctrl.savePins("4829", "9173")
        ctrl.lockScreen()
        assertEquals(VaultMode.LOCKED, ctrl.state.value.vaultMode)
        assertTrue(ctrl.state.value.errorBanner?.contains("re-lock failed") == true)

        // If vault_locked persisted true but Keystore snapshot unseals null, boot LOCKED fail-closed
        val orphanedVault = InMemoryVaultPreferencesStore()
        orphanedVault.putBooleanSync("vault_locked", true)
        val ctrl2 = SionHorizonController(
            spec = minimalSpec(),
            vault = orphanedVault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        assertEquals(VaultMode.LOCKED, ctrl2.state.value.vaultMode)
    }

    @Test
    fun contributionCountersPersistAcrossReloadAndWipeOnDuress() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        val backend = StubVaultBackend()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        ctrl.submitCivicReport("INFRA_SEWAGE_001", "Pothole", "Near school", null)
        assertEquals(0, ctrl.state.value.cdnChunksVerified)
        assertEquals(0L, ctrl.state.value.cdnBytesVerified)

        val realPhoto = PhotoAttachment(
            note = "pothole.jpg",
            jpegBytes = ByteArray(2048) { 0x2A },
            rgbWidth = 1,
            rgbHeight = 1,
            rgbPreviewBytes = byteArrayOf(0, 0, 0)
        )
        ctrl.submitCivicReport("INFRA_SEWAGE_001", "Drain", "Overflow", realPhoto)
        ctrl.cosignIssue(ctrl.state.value.issues.first().id)
        ctrl.searchGazette("DPDP")
        ctrl.recordLocalContributionCheck()

        assertEquals(2, ctrl.state.value.reportsFiledCount)
        assertEquals(1, ctrl.state.value.cosignsGivenCount)
        assertEquals(1, ctrl.state.value.gazetteSearchesCount)
        assertEquals(1, ctrl.state.value.cdnChunksVerified)
        assertEquals(2048L, ctrl.state.value.cdnBytesVerified)
        assertEquals(1, ctrl.state.value.computeTasksDone)

        // Fresh controller against same vault preserves contribution counters
        val reloaded = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        assertEquals(2, reloaded.state.value.reportsFiledCount)
        assertEquals(1, reloaded.state.value.cosignsGivenCount)
        assertEquals(1, reloaded.state.value.gazetteSearchesCount)
        assertEquals(1, reloaded.state.value.cdnChunksVerified)
        assertEquals(2048L, reloaded.state.value.cdnBytesVerified)
        assertEquals(1, reloaded.state.value.computeTasksDone)

        // Atomic duress wipe clears all contribution counters from RAM and vault
        reloaded.triggerAtomicDuressWipe()
        assertEquals(0, reloaded.state.value.reportsFiledCount)
        assertEquals(0, reloaded.state.value.cosignsGivenCount)
        assertEquals(0, reloaded.state.value.gazetteSearchesCount)
        assertEquals(0, reloaded.state.value.cdnChunksVerified)
        assertEquals(0L, reloaded.state.value.cdnBytesVerified)
        assertEquals(0, reloaded.state.value.computeTasksDone)
        assertEquals(null, vault.getString("contrib_reports"))
        assertEquals(null, vault.getString("contrib_cdn_chunks"))
        assertEquals(null, vault.getString("contrib_cdn_bytes"))
        assertEquals(null, vault.getString("contrib_compute_tasks"))
    }

    @Test
    fun contributionCheckRejectsPartialOrLockedOrDuressRace() {
        val vault = InMemoryVaultPreferencesStore()
        val backend = StubVaultBackend()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )

        // Fewer than 14 engines refused
        backend.selfTestEnginesJson = """[{"display_name":"Only One","passed":true}]"""
        ctrl.recordLocalContributionCheck()
        assertEquals(0, ctrl.state.value.computeTasksDone)
        assertEquals(0, ctrl.state.value.cdnChunksVerified)
        assertTrue(ctrl.state.value.errorBanner?.contains("14 required") == true)

        // 13/14 passed refused
        backend.selfTestEnginesJson = (1..14).joinToString(prefix = "[", postfix = "]") {
            """{"display_name":"Engine $it","passed":${it != 14}}"""
        }
        ctrl.recordLocalContributionCheck()
        assertEquals(0, ctrl.state.value.computeTasksDone)
        assertTrue(ctrl.state.value.errorBanner?.contains("13/14") == true)

        // Locked refuses
        backend.selfTestEnginesJson = null
        ctrl.savePins("4829", "9173")
        ctrl.lockScreen()
        ctrl.recordLocalContributionCheck()
        assertEquals(0, ctrl.state.value.computeTasksDone)
        ctrl.unlockWithPin("4829")

        // Intervening duress wipe during run_self_diagnostics blocks write-back
        backend.onRunDiagnostics = { ctrl.triggerAtomicDuressWipe() }
        ctrl.recordLocalContributionCheck()
        assertEquals(VaultMode.DECOY_READ_ONLY, ctrl.state.value.vaultMode)
        assertEquals(0, ctrl.state.value.computeTasksDone)
        assertEquals(null, vault.getString("contrib_compute_tasks"))

        // Decoy mode refuses
        backend.onRunDiagnostics = null
        ctrl.recordLocalContributionCheck()
        assertEquals(0, ctrl.state.value.computeTasksDone)
        assertEquals(null, vault.getString("contrib_compute_tasks"))
    }

    @Test
    fun pinLockoutPersistsAcrossRestartAndFailsClosedOnClockRollback() {
        var wallNow = 1_766_200_000_000L
        var monoNow = 1_000L
        val vault = InMemoryVaultPreferencesStore()
        val backend1 = StubVaultBackend()
        val ctrl1 = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend1, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope(),
            clockMs = { monoNow },
            wallClockMs = { wallNow }
        )
        ctrl1.savePins("4829", "9173")
        ctrl1.lockScreen()
        repeat(5) { ctrl1.unlockWithPin("0000") }
        assertTrue(ctrl1.state.value.errorBanner?.contains("Locked for 30s") == true)

        // Simulate app restart with fresh controller reading Keystore-sealed lockout state
        val backend2 = StubVaultBackend()
        backend2.provisionCitizenVault("4829", "9173")
        val ctrl2 = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend2, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope(),
            clockMs = { monoNow + 5_000L },
            wallClockMs = { wallNow + 5_000L }
        )
        ctrl2.unlockWithPin("4829")
        assertEquals(VaultMode.LOCKED, ctrl2.state.value.vaultMode)
        assertTrue(ctrl2.state.value.errorBanner?.contains("Too many attempts") == true)

        // Backward wall-clock rollback MUST fail closed AND never decrease watermarks
        val origWall = wallNow
        wallNow -= 60_000L
        ctrl2.unlockWithPin("4829")
        assertEquals(VaultMode.LOCKED, ctrl2.state.value.vaultMode)
        assertTrue(ctrl2.state.value.errorBanner?.contains("Clock rollback") == true)

        // Restoring wall clock to T+1s STILL rejects (watermark did NOT move backward!)
        wallNow = origWall + 1_000L
        monoNow += 6_000L
        ctrl2.unlockWithPin("4829")
        assertEquals(VaultMode.LOCKED, ctrl2.state.value.vaultMode)

        // Advancing both clocks past 30s allows valid primary unlock and clears persisted lockout state
        wallNow = origWall + 35_000L
        monoNow += 35_000L
        ctrl2.unlockWithPin("4829")
        assertEquals(VaultMode.UNLOCKED, ctrl2.state.value.vaultMode)
        assertEquals(null, vault.getUnsealedSecret("pin_lockout_state"))
    }

    @Test
    fun corruptedLockoutCiphertextAndMalformedPlaintextFailClosed() {
        val wallNow = 1_766_200_000_000L
        val monoNow = 10_000L
        val vault = InMemoryVaultPreferencesStore()
        val backend = StubVaultBackend()
        backend.provisionCitizenVault("4829", "9173")
        vault.putSealedSecret("rust_vault_snapshot", """{"ok":true}""")
        vault.markSealedCorrupt("pin_lockout_state")

        val ctrlCorrupt = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope(),
            clockMs = { monoNow },
            wallClockMs = { wallNow }
        )
        ctrlCorrupt.unlockWithPin("4829")
        assertEquals(VaultMode.LOCKED, ctrlCorrupt.state.value.vaultMode)
        assertTrue(ctrlCorrupt.state.value.errorBanner?.contains("Too many attempts") == true)

        // Malformed plaintext "abc|0|0" also fails closed into persisted 30s lockout
        vault.putSealedSecret("pin_lockout_state", "abc|0|0")
        val ctrlBad = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope(),
            clockMs = { monoNow },
            wallClockMs = { wallNow }
        )
        ctrlBad.unlockWithPin("4829")
        assertEquals(VaultMode.LOCKED, ctrlBad.state.value.vaultMode)
        assertTrue(vault.getUnsealedSecret("pin_lockout_state")?.startsWith("5|") == true)
    }

    @Test
    fun undoRepostAndFiveCivicReactionsToggleIdempotently() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        val backend = StubVaultBackend()
        backend.provisionCitizenVault("4829", "9173")
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        ctrl.unlockWithPin("4829")
        val postId = ctrl.state.value.posts.first().id
        val initialReposts = ctrl.state.value.posts.first().reposts

        // Repost ON -> Undo Repost OFF -> never underflows
        ctrl.toggleRepost(postId)
        val afterOn = ctrl.state.value.posts.first { it.id == postId }
        assertTrue(afterOn.repostedByMe)
        assertEquals(initialReposts + 1, afterOn.reposts)
        ctrl.toggleRepost(postId)
        val afterOff = ctrl.state.value.posts.first { it.id == postId }
        assertFalse(afterOff.repostedByMe)
        assertEquals(initialReposts, afterOff.reposts)

        // Exactly 6 approved reactions toggle ON and OFF cleanly
        assertEquals(6, CivicReactionType.entries.size)
        assertEquals(
            listOf("❤️", "💡", "🚨", "👀", "👎", "😠"),
            CivicReactionType.entries.map { it.emoji }
        )
        for (r in CivicReactionType.entries) {
            val before = ctrl.state.value.posts.first { it.id == postId }
            val startCount = before.reactionCounts[r] ?: if (r == CivicReactionType.SUPPORT) before.likes else 0
            ctrl.toggleReaction(postId, r)
            val on = ctrl.state.value.posts.first { it.id == postId }
            assertTrue(r in on.myReactions)
            assertEquals(startCount + 1, on.reactionCounts[r])
            ctrl.toggleReaction(postId, r)
            val off = ctrl.state.value.posts.first { it.id == postId }
            assertFalse(r in off.myReactions)
            assertEquals(startCount, off.reactionCounts[r])
        }
    }

    @Test
    fun androidVoiceCodecSelectsOpus16kOnApi29PlusAndAacFallbackBelow() {
        val opus = MainActivity.selectVoiceCodec(sdkInt = 29, preferOpus = true)
        assertEquals(".ogg", opus.extension)
        assertEquals(android.media.MediaRecorder.OutputFormat.OGG, opus.outputFormat)
        assertEquals(android.media.MediaRecorder.AudioEncoder.OPUS, opus.audioEncoder)
        assertEquals(16_000, opus.bitRateBps)
        assertEquals(1, opus.channels)

        val fallbackOld = MainActivity.selectVoiceCodec(sdkInt = 28, preferOpus = true)
        assertEquals(".m4a", fallbackOld.extension)
        assertEquals(android.media.MediaRecorder.OutputFormat.MPEG_4, fallbackOld.outputFormat)
        assertEquals(android.media.MediaRecorder.AudioEncoder.AAC, fallbackOld.audioEncoder)
        assertEquals(16_000, fallbackOld.bitRateBps)

        val fallbackErr = MainActivity.selectVoiceCodec(sdkInt = 35, preferOpus = false)
        assertEquals(".m4a", fallbackErr.extension)
        assertEquals(android.media.MediaRecorder.AudioEncoder.AAC, fallbackErr.audioEncoder)
    }

    @Test
    fun wave22NodeLimitsEnforceHardCeilingsCapped4gAndAutoRickshaw5g() {
        val vault = InMemoryVaultPreferencesStore()
        val backend = StubVaultBackend()
        backend.provisionCitizenVault("4829", "9173")
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        ctrl.unlockWithPin("4829")

        // Hard safety ceilings clamp unsafe slider attempts
        ctrl.updateGovernorSliders(battery = 5, storage = 100, temp = 450, offlineSim = false)
        assertEquals(20, ctrl.state.value.batterySlider)
        assertEquals(390, ctrl.state.value.tempSlider)

        // Capped 4G blocks cellular CDN completely
        ctrl.setDataPlan(DataPlanType.CAPPED_4G)
        assertFalse(ctrl.state.value.earningsEstimate.cellularCdnAllowed)
        assertEquals(0, ctrl.state.value.earningsEstimate.monthlyHighInr)
        assertEquals(0, ctrl.state.value.earningsEstimate.rechargeCoveragePct)

        // Unlimited 5G + High-Earning / 10 GB/day / 10 hrs covers >=150% of ₹349 recharge
        ctrl.setDataPlan(DataPlanType.UNLIMITED_5G)
        ctrl.selectNodePreset(NodePreset.HIGH_EARNING)
        ctrl.updateNodeEarningsInputs(dailyGb = 10, activeHours = 10, storageGb = 20, rechargeInr = 349)
        assertTrue(ctrl.state.value.earningsEstimate.cellularCdnAllowed)
        assertTrue(ctrl.state.value.earningsEstimate.rechargeCoveragePct >= 150)
    }

    @Test
    fun guestMutatorsAndRestrictedViewsFailClosedAndTogglesWork() {
        val vault = InMemoryVaultPreferencesStore()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        assertFalse(ctrl.isSignedIn())

        val initialPosts = ctrl.state.value.posts.size
        ctrl.setView(org.nostrcivic.mobile.state.HorizonView.PRIVATE_CHAT)
        assertEquals(org.nostrcivic.mobile.state.HorizonView.FEED, ctrl.state.value.activeView)
        assertTrue(ctrl.state.value.showOnboardingSheet)

        ctrl.dismissOnboardingSheet()
        ctrl.setView(org.nostrcivic.mobile.state.HorizonView.APPS)
        assertEquals(org.nostrcivic.mobile.state.HorizonView.FEED, ctrl.state.value.activeView)
        assertTrue(ctrl.state.value.showOnboardingSheet)

        ctrl.publishPost("guest post blocked")
        assertEquals(initialPosts, ctrl.state.value.posts.size)
        ctrl.toggleReaction(ctrl.state.value.posts.first().id, CivicReactionType.DISAGREE)
        assertTrue(ctrl.state.value.posts.first().myReactions.isEmpty())
        ctrl.createChatRoom("Guest Room")
        assertTrue(ctrl.state.value.chatRooms.isEmpty())
        ctrl.sendDirectMessage("a".repeat(64), "hi")
        assertTrue(ctrl.state.value.directMessages.isEmpty())

        assertFalse(ctrl.state.value.betaOptIn)
        ctrl.toggleBetaOptIn()
        assertFalse("Guests cannot toggle Beta features", ctrl.state.value.betaOptIn)
        assertTrue(ctrl.state.value.showOnboardingSheet)
        assertFalse(ctrl.state.value.airMode)
        ctrl.toggleAirMode()
        assertTrue(ctrl.state.value.airMode)

        // Internal config / vendor strings must never leak to end users
        ctrl.notifyPrivateGooglePending()
        val googleMsg = ctrl.state.value.statusToast.orEmpty()
        assertFalse(googleMsg.contains("OAuth", ignoreCase = true))
        assertFalse(googleMsg.contains("client ID", ignoreCase = true))
        assertFalse(ctrl.state.value.payoutStatusLabel.contains("PayU", ignoreCase = true))

        // Signed-in users CAN toggle Beta features
        vault.putBoolean("onboarding_complete", true)
        val signedIn = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = true),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        assertFalse(signedIn.state.value.betaOptIn)
        signedIn.toggleBetaOptIn()
        assertTrue(signedIn.state.value.betaOptIn)
    }

    @Test
    fun v41PrivacyFollowsTorProxyAndRelayEventRouting() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        vault.putSealedSecret("guardian_npub_hex", "a".repeat(64))
        val backend = StubVaultBackend()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = false),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        val bobPk = "b".repeat(64)

        // Follow and unfollow back to empty: BOTH must encrypt & sign kind:30000 with zero plaintext 'p' tags
        ctrl.toggleFollow(bobPk)
        assertTrue(bobPk in ctrl.state.value.followingPubkeys)
        ctrl.toggleFollow(bobPk)
        assertFalse(bobPk in ctrl.state.value.followingPubkeys)

        val encryptCmds = backend.recordedRpcCommands.filter { it.contains("encrypt_private_follows") }
        assertEquals(2, encryptCmds.size)
        val signPrivacyCmds = backend.recordedRpcCommands.filter { it.contains("sign_privacy_event") }
        assertEquals(2, signPrivacyCmds.size)
        for (cmdStr in signPrivacyCmds) {
            val obj = org.json.JSONObject(cmdStr)
            assertEquals(30000, obj.getInt("kind"))
            val tags = obj.getJSONArray("tags")
            assertEquals(1, tags.length())
            val dTag = tags.getJSONArray(0)
            assertEquals("d", dTag.getString(0))
            assertEquals("sion-private-follows", dTag.getString(1))
            assertFalse("Must never emit plaintext 'p' tag", cmdStr.contains("\"p\""))
        }

        // kind: 443 (matching pubkey), kind: 444 (dm-* dropped), and kind: 30000 (authoritative replace + newer ts)
        val initialPostCount = ctrl.state.value.posts.size
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "1".repeat(64),
                pubkey = bobPk,
                createdAt = 1_767_200_000L,
                kind = 443,
                content = """{"identity_xonly_pubkey_hex":"$bobPk"}""",
                wardTag = null
            )
        )
        assertEquals(initialPostCount, ctrl.state.value.posts.size)
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "4".repeat(64),
                pubkey = bobPk,
                createdAt = 1_767_200_000L,
                kind = 444,
                content = "{}",
                wardTag = null,
                roomTag = "dm-aaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb"
            )
        )
        assertEquals(initialPostCount, ctrl.state.value.posts.size)
        // Stale kind:30000 (createdAt=1) must be ignored
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "5".repeat(64),
                pubkey = "a".repeat(64),
                createdAt = 1L,
                kind = 30000,
                content = "opaque-nip44-ct",
                wardTag = null,
                dTag = "sion-private-follows"
            )
        )
        assertFalse("d".repeat(64) in ctrl.state.value.followingPubkeys)
        // Wrong author kind:30000 must be ignored
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "6".repeat(64),
                pubkey = bobPk,
                createdAt = 9_999_999_999L,
                kind = 30000,
                content = "opaque-nip44-ct",
                wardTag = null,
                dTag = "sion-private-follows"
            )
        )
        assertFalse("d".repeat(64) in ctrl.state.value.followingPubkeys)
        // Newer self-authored kind:30000 replaces followingPubkeys cleanly
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "2".repeat(64),
                pubkey = "a".repeat(64),
                createdAt = 9_999_999_999L,
                kind = 30000,
                content = "opaque-nip44-ct",
                wardTag = null,
                dTag = "sion-private-follows"
            )
        )
        assertEquals(initialPostCount, ctrl.state.value.posts.size)
        assertEquals(setOf("d".repeat(64)), ctrl.state.value.followingPubkeys)

        // SionNetworkClient Tor-safe placeholder DNS + unresolved SOCKS5h endpoint + tag extraction
        val torClient = org.nostrcivic.mobile.net.SionNetworkClient(
            eventVerifier = { true },
            useLocalTorSocksProxy = true
        )
        val fakeAddrs = torClient.torPlaceholderDns.lookup("nonexistent.invalid.onion")
        assertEquals(1, fakeAddrs.size)
        assertEquals("nonexistent.invalid.onion", fakeAddrs[0].hostName)
        val unresolved = torClient.toUnresolvedSocksEndpoint(
            java.net.InetSocketAddress(fakeAddrs[0], 443)
        ) as java.net.InetSocketAddress
        assertTrue(unresolved.isUnresolved)
        assertEquals("nonexistent.invalid.onion", unresolved.hostString)
        assertEquals(443, unresolved.port)

        val rawFrame = org.json.JSONArray()
            .put("EVENT")
            .put("sub")
            .put(
                org.json.JSONObject()
                    .put("id", "3".repeat(64))
                    .put("pubkey", bobPk)
                    .put("created_at", 1_767_200_002L)
                    .put("kind", 444)
                    .put("tags", org.json.JSONArray()
                        .put(org.json.JSONArray().put("d").put("sion-private-follows"))
                        .put(org.json.JSONArray().put("p").put("a".repeat(64)))
                        .put(org.json.JSONArray().put("room").put("dm-1234567890abcdef")))
                    .put("content", "{}")
            ).toString()
        val parsed = torClient.parseVerifiedRelayMessage(rawFrame)
        assertEquals("sion-private-follows", parsed?.dTag)
        assertEquals("a".repeat(64), parsed?.pTag)
        assertEquals("dm-1234567890abcdef", parsed?.roomTag)
        assertTrue(parsed?.rawJson?.contains("\"kind\":444") == true)
    }

    @Test
    fun kotlinImetaQuarantineAndDeepLinkParity() {
        val sImg = "1".repeat(64)
        val sAud = "2".repeat(64)
        val sVid = "3".repeat(64)
        val sPdf = "4".repeat(64)
        val tags = org.json.JSONArray()
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/$sImg").put("m image/webp").put("x $sImg").put("dim 1200x628").put("size 27372").put("alt Scorecard"))
            .put(org.json.JSONArray().put("imeta").put("url https://sionhub.com/api/cdn/blossom/$sAud").put("m audio/ogg").put("x $sAud").put("size 14200").put("filename voice.ogg"))
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/$sVid").put("m video/mp4").put("x $sVid").put("dim 1280x720").put("size 524288").put("hls /api/cdn/hls/clip-01/master.m3u8"))
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/$sPdf").put("m application/pdf").put("x $sPdf").put("size 1048576").put("filename ../../evil/gazette.pdf"))
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/$sImg").put("m image/webp").put("x $sImg")) // duplicate URL ignored
        val parsed = org.nostrcivic.mobile.security.MediaImetaParser.parseImetaTags(tags)
        assertEquals(4, parsed.size)
        assertEquals(
            listOf(
                org.nostrcivic.mobile.security.MediaKind.IMAGE,
                org.nostrcivic.mobile.security.MediaKind.AUDIO,
                org.nostrcivic.mobile.security.MediaKind.VIDEO,
                org.nostrcivic.mobile.security.MediaKind.PDF
            ),
            parsed.map { it.kind }
        )
        assertEquals(1200, parsed[0].width)
        assertEquals(628, parsed[0].height)
        assertEquals("/api/cdn/hls/clip-01/master.m3u8", parsed[2].hlsUrl)
        assertEquals("evilgazette.pdf", parsed[3].filename)
        assertEquals("1.0 MB", org.nostrcivic.mobile.security.MediaImetaParser.formatAttachmentBytes(parsed[3].sizeBytes))

        // Hostile rejections: SVG, HTML, external origin, SHA mismatch, traversal, non-video HLS, query smuggling
        val hostile = org.json.JSONArray()
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/$sImg").put("m image/svg+xml").put("x $sImg"))
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/$sImg").put("m text/html").put("x $sImg"))
            .put(org.json.JSONArray().put("imeta").put("url https://evil.example/api/cdn/blossom/$sImg").put("m image/webp").put("x $sImg"))
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/$sImg").put("m image/webp").put("x $sAud"))
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/../secret").put("m image/webp"))
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/hls/bad-pdf/master.m3u8").put("m application/pdf"))
            .put(org.json.JSONArray().put("imeta").put("url /api/cdn/blossom/$sImg?foo=1").put("m image/webp"))
        assertTrue(org.nostrcivic.mobile.security.MediaImetaParser.parseImetaTags(hostile).isEmpty())
        assertEquals(null, org.nostrcivic.mobile.security.MediaImetaParser.isSafeSameOriginBlossomUrl("/blossom/$sImg"))

        // Legacy x fallback only when zero imeta present
        val legacy = org.nostrcivic.mobile.security.MediaImetaParser.parseImetaTags(
            org.json.JSONArray()
                .put(org.json.JSONArray().put("x").put(sImg))
                .put(org.json.JSONArray().put("x").put("invalid"))
        )
        assertEquals(1, legacy.size)
        assertTrue(legacy[0].fromLegacyX)

        // quarantined-media tag parsing never synthesizes imeta
        val qItems = org.nostrcivic.mobile.security.MediaImetaParser.parseQuarantinedMediaTags(
            org.json.JSONArray().put(org.json.JSONArray().put("quarantined-media").put(sPdf).put("application/pdf").put("../doc.pdf"))
        )
        assertEquals(1, qItems.size)
        assertEquals("doc.pdf", qItems[0].filename)
        assertTrue(org.nostrcivic.mobile.security.MediaImetaParser.parseImetaTags(
            org.json.JSONArray().put(org.json.JSONArray().put("quarantined-media").put(sPdf).put("application/pdf").put("doc.pdf"))
        ).isEmpty())

        // Deep-link parsing (?post=, #post-, /p/, invalid) & controller focus flow
        val id = "44ddd6d597574aeace044780f2e2a62504f16fc7a57f29211a52077afbd883d4"
        assertEquals(id, org.nostrcivic.mobile.security.MediaImetaParser.parsePostDeepLink("https://sionhub.com/?post=$id&src=bsky").postId)
        assertEquals(id, org.nostrcivic.mobile.security.MediaImetaParser.parsePostDeepLink("https://sionhub.com/#post-$id").postId)
        assertEquals(id, org.nostrcivic.mobile.security.MediaImetaParser.parsePostDeepLink("https://sionhub.com/p/$id").postId)
        assertFalse(org.nostrcivic.mobile.security.MediaImetaParser.parsePostDeepLink("https://sionhub.com/?post=not-valid").valid)

        val vault = InMemoryVaultPreferencesStore()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = false),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        ctrl.openDeepLinkUri("https://sionhub.com/?post=$id")
        assertEquals(id, ctrl.state.value.focusedPostId)
        assertEquals("Loading shared post…", ctrl.state.value.focusedPostStatus)
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = id,
                pubkey = "b".repeat(64),
                createdAt = 1_767_200_000L,
                kind = 1,
                content = "Shared civic report",
                wardTag = "W148",
                mediaAttachments = parsed,
                quarantinedMedia = qItems
            )
        )
        assertEquals(null, ctrl.state.value.focusedPostStatus)
        assertEquals(1, ctrl.getVisiblePosts(exploreMode = false).size)
        assertEquals(4, ctrl.getVisiblePosts(exploreMode = false).first().mediaAttachments.size)
        ctrl.clearFocusedPost()
        assertEquals(null, ctrl.state.value.focusedPostId)
    }

    @Test
    fun googleOidcCallbackParserAndSingleUseStateGuard() {
        val parser = org.nostrcivic.mobile.security.MediaImetaParser
        // Reject wrong host, scheme, port, userInfo, query, and path
        assertEquals(null, parser.parseGoogleOidcCallbackUri("http://sionhub.com/auth/google/callback#id_token=a.b.c&state=s1"))
        assertEquals(null, parser.parseGoogleOidcCallbackUri("https://evil.example/auth/google/callback#id_token=a.b.c&state=s1"))
        assertEquals(null, parser.parseGoogleOidcCallbackUri("https://sionhub.com:8444/auth/google/callback#id_token=a.b.c&state=s1"))
        assertEquals(null, parser.parseGoogleOidcCallbackUri("https://user@sionhub.com/auth/google/callback#id_token=a.b.c&state=s1"))
        assertEquals(null, parser.parseGoogleOidcCallbackUri("https://sionhub.com/auth/google/callback?x=1#id_token=a.b.c&state=s1"))
        assertEquals(null, parser.parseGoogleOidcCallbackUri("https://sionhub.com/other/callback#id_token=a.b.c&state=s1"))
        assertEquals(null, parser.parseGoogleOidcCallbackUri("https://sionhub.com/auth/google/callback"))

        val ok = parser.parseGoogleOidcCallbackUri("https://sionhub.com/auth/google/callback#id_token=hdr.pay.sig&state=abc123")
        assertTrue(ok != null)
        assertEquals("hdr.pay.sig", ok!!.first)
        assertEquals("abc123", ok.second)
        assertEquals(null, ok.third)

        val err = parser.parseGoogleOidcCallbackUri("https://sionhub.com/auth/google/callback#error=access_denied&state=abc123")
        assertTrue(err != null)
        assertEquals(null, err!!.first)
        assertEquals("abc123", err.second)
        assertEquals("access_denied", err.third)

        val vault = InMemoryVaultPreferencesStore()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = false),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        // State mismatch rejected AND consumes pending challenge (single-use)
        ctrl.seedPendingGoogleChallengeForTest("n".repeat(32), "s".repeat(32))
        assertTrue(ctrl.handleGoogleOidcCallbackUri("https://sionhub.com/auth/google/callback#id_token=a.b.c&state=wrongstate"))
        assertTrue(ctrl.state.value.emailOtpStatus.contains("expired or did not match"))
        assertFalse(ctrl.state.value.emailVerified)

        // Replaying the real state after mismatch fails because challenge was cleared
        assertTrue(ctrl.handleGoogleOidcCallbackUri("https://sionhub.com/auth/google/callback#id_token=a.b.c&state=${"s".repeat(32)}"))
        assertTrue(ctrl.state.value.emailOtpStatus.contains("expired or did not match"))

        // Valid state with error=access_denied marks cancelled and consumes challenge
        ctrl.seedPendingGoogleChallengeForTest("n".repeat(32), "t".repeat(32))
        ctrl.openDeepLinkUri("https://sionhub.com/auth/google/callback#error=access_denied&state=${"t".repeat(32)}")
        assertTrue(ctrl.state.value.emailOtpStatus.contains("cancelled"))
        assertFalse(ctrl.state.value.emailVerified)
    }

    @Test
    fun safeLocalSignOutNeverEntersDecoyAndPreservesGuestBrowsing() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        vault.putBoolean("beta_opt_in", true)
        vault.putString("private_follows_updated_at", "1234")
        vault.putString("external_bunker_pubkey", "c".repeat(64))
        vault.putSealedSecret("guardian_npub_hex", "d".repeat(64))
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(StubVaultBackend(), enableMicroRelay = false),
            ioDispatcher = Dispatchers.Unconfined,
            ioScope = testScope()
        )
        assertTrue(ctrl.isSignedIn())
        assertTrue(ctrl.hasConfirmedBackup())
        assertTrue(ctrl.state.value.betaOptIn)

        ctrl.signOutLocal(openSignIn = false)
        assertFalse(ctrl.isSignedIn())
        assertEquals(VaultMode.UNLOCKED, ctrl.state.value.vaultMode)
        assertFalse(ctrl.state.value.showOnboardingSheet)
        assertFalse(ctrl.state.value.externalBunkerConnected)
        assertFalse(ctrl.state.value.betaOptIn)
        assertFalse(vault.getBoolean("beta_opt_in", false))
        assertEquals(null, vault.getString("private_follows_updated_at"))
        assertEquals(null, vault.getString("external_bunker_pubkey"))
        assertEquals(null, vault.getUnsealedSecret("guardian_npub_hex"))

        // Switch account opens onboarding dialog immediately
        vault.putBoolean("onboarding_complete", true)
        ctrl.signOutLocal(openSignIn = true)
        assertTrue(ctrl.state.value.showOnboardingSheet)
        assertEquals(VaultMode.UNLOCKED, ctrl.state.value.vaultMode)
    }

    @Test
    fun pinVaultEnvelopeRoundtripAndAadBindingParity() {
        val helpers = org.nostrcivic.mobile.security.OnboardingV2Helpers
        val npub = "a".repeat(64)
        val payload = """{"snapshot_json":"{}","secret_key_hex":"${"b".repeat(64)}"}"""
        val wrapped = helpers.encryptPinVaultEnvelope(payload, "482910", "sionhub.com", npub)
        assertFalse(wrapped.contains("482910"))
        assertFalse(wrapped.contains("b".repeat(32)))
        assertEquals(payload, helpers.decryptPinVaultEnvelope(wrapped, "482910", "sionhub.com", npub))
        val wrongPin = try {
            helpers.decryptPinVaultEnvelope(wrapped, "999999", "sionhub.com", npub)
            false
        } catch (_: Exception) {
            true
        }
        assertTrue(wrongPin)
        val wrongRp = try {
            helpers.decryptPinVaultEnvelope(wrapped, "482910", "evil.example", npub)
            false
        } catch (_: Exception) {
            true
        }
        assertTrue(wrongRp)
        val wrongNpub = try {
            helpers.decryptPinVaultEnvelope(wrapped, "482910", "sionhub.com", "c".repeat(64))
            false
        } catch (_: Exception) {
            true
        }
        assertTrue(wrongNpub)
        assertEquals("SION-PASSKEY-REG-START-V1|$npub|1700", helpers.passkeyRegStartPopMessage(npub.uppercase(), 1700L))
        assertEquals("SION-PASSKEY-REG-FINISH-V1|$npub|cid|${"d".repeat(64)}|1700", helpers.passkeyRegFinishPopMessage(npub.uppercase(), "cid", "D".repeat(64), 1700L))
    }

    @Test
    fun qrPairingImportsSnapshotIntoEngineAndUnlocksImmediatelyWithPin() {
        val vault = InMemoryVaultPreferencesStore()
        val backend = StubVaultBackend(requireImportedOrProvisioned = true, importedPrimaryPin = "001100")
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = false),
            ioScope = testScope(),
            ioDispatcher = Dispatchers.Unconfined
        )
        ctrl.openOnboardingSheet("Sign in")
        assertTrue(ctrl.state.value.showOnboardingSheet)
        val payload = org.json.JSONObject()
            .put("name", "Sira Network")
            .put("handle", "@siranetwork")
            .put("pubkeyHex", "a".repeat(64))
            .put("snapshot", """{"version":1,"vault":"ok"}""")
        val res = ctrl.applyPairedPayloadJson(payload)
        assertTrue(res.isSuccess)
        assertEquals(1, backend.importCount)
        assertEquals(VaultMode.LOCKED, ctrl.state.value.vaultMode)
        assertFalse(ctrl.state.value.showOnboardingSheet)
        assertTrue(ctrl.state.value.hasPinsConfigured)

        ctrl.unlockWithPin("001100")
        assertEquals(VaultMode.UNLOCKED, ctrl.state.value.vaultMode)
        assertEquals(null, ctrl.state.value.errorBanner)
    }

    @Test
    fun qrPairingFailsClosedOnCorruptSnapshotWithoutLockingOutUser() {
        val vault = InMemoryVaultPreferencesStore()
        val backend = StubVaultBackend(failImport = true, requireImportedOrProvisioned = true)
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = false),
            ioScope = testScope(),
            ioDispatcher = Dispatchers.Unconfined
        )
        val payload = org.json.JSONObject()
            .put("name", "Mallory")
            .put("handle", "@mallory")
            .put("pubkeyHex", "b".repeat(64))
            .put("snapshot", """{"corrupt":true}""")
        val res = ctrl.applyPairedPayloadJson(payload)
        assertTrue(res.isFailure)
        assertEquals(VaultMode.UNLOCKED, ctrl.state.value.vaultMode)
        assertEquals(null, vault.getUnsealedSecret("rust_vault_snapshot"))
    }

    @Test
    fun qrPairingClearsStaleLockoutAndBiometricFromPriorAccount() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("biometric_enabled", true)
        vault.putSealedSecret("biometric_sealed_pin", "stale-wrapped")
        vault.putBoolean("has_duress_pin", true)
        // Seed prior failed lockout watermark (5 failed attempts, locked far into future)
        val nowWall = 2_000_000_000_000L
        vault.putSealedSecret("pin_lockout_state", "5|${nowWall + 60_000L}|$nowWall")
        val backend = StubVaultBackend(requireImportedOrProvisioned = true, importedPrimaryPin = "001100")
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = false),
            ioScope = testScope(),
            ioDispatcher = Dispatchers.Unconfined,
            wallClockMs = { nowWall + 1_000L }
        )
        val payload = org.json.JSONObject()
            .put("name", "Sira Network")
            .put("handle", "@siranetwork")
            .put("pubkeyHex", "a".repeat(64))
            .put("snapshot", """{"version":1,"vault":"fresh"}""")
        assertTrue(ctrl.applyPairedPayloadJson(payload).isSuccess)
        assertFalse(ctrl.state.value.biometricEnabled)
        assertFalse(ctrl.state.value.hasDuressPinConfigured)
        assertEquals(null, vault.getUnsealedSecret("biometric_sealed_pin"))
        assertEquals(null, vault.getUnsealedSecret("pin_lockout_state"))

        ctrl.unlockWithPin("001100")
        assertEquals(VaultMode.UNLOCKED, ctrl.state.value.vaultMode)
        assertEquals(null, ctrl.state.value.errorBanner)
    }

    @Test
    fun pinUnlockTrimsWhitespaceMatchingWebPwa() {
        val vault = InMemoryVaultPreferencesStore()
        val backend = StubVaultBackend(requireImportedOrProvisioned = true, importedPrimaryPin = "001100")
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = false),
            ioScope = testScope(),
            ioDispatcher = Dispatchers.Unconfined
        )
        val payload = org.json.JSONObject()
            .put("name", "Sira Network")
            .put("handle", "@siranetwork")
            .put("pubkeyHex", "a".repeat(64))
            .put("snapshot", """{"version":1,"vault":"ws"}""")
        assertTrue(ctrl.applyPairedPayloadJson(payload).isSuccess)
        ctrl.unlockWithPin(" 001100 ")
        assertEquals(VaultMode.UNLOCKED, ctrl.state.value.vaultMode)
        assertEquals(null, ctrl.state.value.errorBanner)
    }

    @Test
    fun incomingKind0UpdatesExistingPostsAndIgnoresOlderMetadata() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        val backend = StubVaultBackend()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = false),
            ioScope = testScope(),
            ioDispatcher = Dispatchers.Unconfined
        )
        val pk = "c".repeat(64)
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "d".repeat(64),
                pubkey = pk,
                createdAt = 100L,
                kind = 1,
                content = "Hello ward",
                wardTag = "IN-KA-BLR-W148"
            )
        )
        val initial = ctrl.state.value.posts.first { it.authorPubkey == pk }
        assertEquals("Member ${pk.take(6)}", initial.author)
        assertEquals("@${pk.take(8)}", initial.authorHandle)

        // Newer kind:0 updates existing post & cache
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "e".repeat(64),
                pubkey = pk,
                createdAt = 200L,
                kind = 0,
                content = """{"name":"Sira Network","display_name":"Sira Network","handle":"@siranetwork"}""",
                wardTag = null
            )
        )
        val updated = ctrl.state.value.posts.first { it.authorPubkey == pk }
        assertEquals("Sira Network", updated.author)
        assertEquals("@siranetwork", updated.authorHandle)

        // Older kind:0 is ignored
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "f".repeat(64),
                pubkey = pk,
                createdAt = 150L,
                kind = 0,
                content = """{"name":"Old Name","display_name":"Old Name","handle":"@oldname"}""",
                wardTag = null
            )
        )
        val afterStale = ctrl.state.value.posts.first { it.authorPubkey == pk }
        assertEquals("Sira Network", afterStale.author)
        assertEquals("@siranetwork", afterStale.authorHandle)
    }

    @Test
    fun syncedGuardianHandleUpdatesStatePostsAndPublishesKind0() {
        val vault = InMemoryVaultPreferencesStore()
        val pk = "a".repeat(64)
        vault.putBoolean("onboarding_complete", true)
        vault.putSealedSecret("guardian_npub_hex", pk)
        vault.putString("display_name", "Citizen")
        vault.putString("handle", "@oldhandle")
        val backend = StubVaultBackend()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = false),
            ioScope = testScope(),
            ioDispatcher = Dispatchers.Unconfined
        )
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "1".repeat(64),
                pubkey = pk,
                createdAt = 100L,
                kind = 1,
                content = "Self post",
                wardTag = "IN-KA-BLR-W148"
            )
        )
        assertTrue(ctrl.applySyncedGuardianHandle("siranetwork", publishKind0 = true))
        assertEquals("@siranetwork", ctrl.state.value.handle)
        assertEquals("siranetwork", ctrl.state.value.displayName)
        val selfPost = ctrl.state.value.posts.first { it.authorPubkey == pk }
        assertEquals("siranetwork", selfPost.author)
        assertEquals("@siranetwork", selfPost.authorHandle)
        assertTrue(backend.recordedRpcCommands.any { cmd ->
            cmd.contains("\"sign_privacy_event\"") && cmd.contains("\"kind\":0") && cmd.contains("@siranetwork")
        })
    }

    @Test
    fun signOutAndDuressWipeClearCachedAuthorProfiles() {
        val vault = InMemoryVaultPreferencesStore()
        vault.putBoolean("onboarding_complete", true)
        val backend = StubVaultBackend()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = false),
            ioScope = testScope(),
            ioDispatcher = Dispatchers.Unconfined
        )
        val pk = "b".repeat(64)
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "2".repeat(64),
                pubkey = pk,
                createdAt = 100L,
                kind = 0,
                content = """{"name":"Alice","handle":"@alice"}""",
                wardTag = null
            )
        )
        assertEquals("Alice" to "@alice", ctrl.getCachedAuthorProfileForTest(pk))
        ctrl.signOutLocal()
        assertEquals(null, ctrl.getCachedAuthorProfileForTest(pk))

        vault.putBoolean("onboarding_complete", true)
        ctrl.onIncomingRelayEvent(
            org.nostrcivic.mobile.net.RelayPostEvent(
                id = "3".repeat(64),
                pubkey = pk,
                createdAt = 200L,
                kind = 0,
                content = """{"name":"Bob","handle":"@bob"}""",
                wardTag = null
            )
        )
        assertEquals("Bob" to "@bob", ctrl.getCachedAuthorProfileForTest(pk))
        ctrl.triggerAtomicDuressWipe()
        assertEquals(null, ctrl.getCachedAuthorProfileForTest(pk))
    }
}
