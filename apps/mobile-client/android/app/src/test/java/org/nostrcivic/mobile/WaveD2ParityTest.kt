package org.nostrcivic.mobile

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.data.CivicEngineBackend
import org.nostrcivic.mobile.data.CivicEngineRepository
import org.nostrcivic.mobile.net.RelayPostEvent
import org.nostrcivic.mobile.net.SionNetworkClient
import org.nostrcivic.mobile.security.QrPairingCodec
import org.nostrcivic.mobile.security.UnsealResult
import org.nostrcivic.mobile.security.VaultPreferencesStore
import org.nostrcivic.mobile.spec.CategorySpec
import org.nostrcivic.mobile.spec.CitySpec
import org.nostrcivic.mobile.spec.LanguageSpec
import org.nostrcivic.mobile.spec.ModuleSpec
import org.nostrcivic.mobile.spec.StateSpec
import org.nostrcivic.mobile.spec.UiSpecBundle
import org.nostrcivic.mobile.spec.WardSpec
import org.nostrcivic.mobile.state.CivicReactionType
import org.nostrcivic.mobile.state.SionHorizonController
import org.nostrcivic.mobile.state.VaultMode

private class D2FakeVault(var failNextSeal: Boolean = false) : VaultPreferencesStore {
    private val strings = mutableMapOf<String, String>()
    private val bools = mutableMapOf<String, Boolean>()
    private val sets = mutableMapOf<String, Set<String>>()
    private val secrets = mutableMapOf<String, String>()

    override fun getString(key: String, defaultValue: String?): String? = strings[key] ?: defaultValue
    override fun putString(key: String, value: String) { strings[key] = value }
    override fun getBoolean(key: String, defaultValue: Boolean): Boolean = bools[key] ?: defaultValue
    override fun putBoolean(key: String, value: Boolean) { bools[key] = value }
    override fun putBooleanSync(key: String, value: Boolean): Boolean { bools[key] = value; return true }
    override fun getStringSet(key: String): Set<String>? = sets[key]
    override fun putStringSet(key: String, value: Set<String>) { sets[key] = value }
    override fun putSealedSecret(key: String, plaintext: String): Boolean {
        if (failNextSeal) return false
        secrets[key] = plaintext
        return true
    }
    override fun getUnsealedSecret(key: String): String? = secrets[key]
    override fun getUnsealedSecretResult(key: String): UnsealResult =
        secrets[key]?.let { UnsealResult.Ok(it) } ?: UnsealResult.Missing
    override fun remove(key: String) {
        strings.remove(key); bools.remove(key); sets.remove(key); secrets.remove(key)
    }
    override fun wipeAllSync(): Boolean {
        strings.clear(); bools.clear(); sets.clear(); secrets.clear(); return true
    }
}

private class D2FakeBackend : CivicEngineBackend {
    var importedSnap: String? = null
    override fun provisionCitizenVault(primaryPin: String, duressPin: String): String =
        JSONObject().put("npub_xonly_hex", "a".repeat(64)).toString()
    override fun unlockWithPin(pin: String, storageDirPath: String?): String =
        JSONObject().put("mode", "PRIMARY_CITIZEN").put("primary_wiped", false).toString()
    override fun dispatchJsonRpc(commandJson: String): String {
        val cmd = JSONObject(commandJson)
        return when (cmd.optString("op")) {
            "import_vault_snapshot" -> {
                importedSnap = cmd.optString("snapshot_json")
                JSONObject().put("ok", true).toString()
            }
            "export_vault_snapshot" -> JSONObject().put("snapshot_json", "{\"v\":1}").toString()
            else -> JSONObject().put("ok", true).toString()
        }
    }
    override fun submitPhotoReport(
        statutoryRuleId: String, title: String, summary: String, geohash7: String,
        rawImageBytes: ByteArray, rgbWidth: Int, rgbHeight: Int, rgbPreviewBytes: ByteArray
    ): String = JSONObject().put("action", "CREATED_CANONICAL_ISSUE").toString()
    override fun submitVernacularVoiceReport(
        bcp47Lang: String, geohash7: String, durationMs: Int, audioMimeType: String, audioBytes: ByteArray
    ): String = JSONObject().put("ok", true).toString()
    override fun tickHardwareGovernor(
        batteryPct: Int, isCharging: Boolean, thermalCelsiusTenths: Int,
        swarmRamUsedMb: Int, storageUsedMb: Int, radioLinkMode: String
    ): String = JSONObject().put("paused_by_governor", false).toString()
}

private fun d2MinimalSpec(): UiSpecBundle = UiSpecBundle(
    languages = listOf(LanguageSpec("en-IN", "English", "English", "ltr")),
    translations = emptyMap(),
    states = listOf(StateSpec("KA", "Karnataka", listOf(CitySpec("BLR", "Bengaluru", "tdr1v9q", listOf(WardSpec("IN-KA-BLR-W148", "Ward 148", "tdr1v9q")))))),
    modules = emptyList(),
    categories = emptyList(),
    governorSliders = emptyList(),
    siraRoleToggles = emptyList()
)

class WaveD2ParityTest {
    private fun newController(vault: D2FakeVault = D2FakeVault(), backend: D2FakeBackend = D2FakeBackend()): SionHorizonController {
        val d = Dispatchers.Unconfined
        return SionHorizonController(
            spec = d2MinimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = d,
            ioScope = CoroutineScope(d)
        )
    }

    @Test
    fun defaultReleaseRelayIsSionhubWss() {
        assertEquals("wss://sionhub.com/relay", SionNetworkClient.DEFAULT_PUBLIC_RELAY)
    }

    @Test
    fun qrPairingV2AadRejectsTamperedOrMissingAad() {
        val keyHex = QrPairingCodec.generateRandomHex(32)
        val keyBytes = QrPairingCodec.hexToBytes(keyHex)
        val claimToken = QrPairingCodec.generateRandomHex(16)
        val claimSha = QrPairingCodec.sha256Hex(claimToken)
        val payload = JSONObject().put("handle", "@asha").put("snapshot", "{\"v\":1}").toString()

        val ct = QrPairingCodec.encryptPairingPayload(payload, keyBytes, aad = "SION-QR-PAIR-V2|$claimSha")
        val ok = QrPairingCodec.decryptPairingPayload(ct, keyBytes, aad = "SION-QR-PAIR-V2|$claimSha", allowLegacyNoAad = false)
        assertEquals(payload, ok)

        var rejectedWrongAad = false
        try {
            QrPairingCodec.decryptPairingPayload(ct, keyBytes, aad = "SION-QR-PAIR-V2|${"0".repeat(64)}", allowLegacyNoAad = false)
        } catch (_: javax.crypto.AEADBadTagException) {
            rejectedWrongAad = true
        }
        assertTrue("Wrong V2 AAD must fail closed", rejectedWrongAad)

        var rejectedNoAad = false
        try {
            QrPairingCodec.decryptPairingPayload(ct, keyBytes, aad = null, allowLegacyNoAad = false)
        } catch (_: javax.crypto.AEADBadTagException) {
            rejectedNoAad = true
        }
        assertTrue("Missing AAD must fail closed", rejectedNoAad)
    }

    @Test
    fun applyPairedPayloadFailsClosedWhenKeystoreSealFails() {
        val vault = D2FakeVault(failNextSeal = true)
        val backend = D2FakeBackend()
        val ctrl = newController(vault, backend)
        val origName = ctrl.state.value.displayName
        val payload = JSONObject()
            .put("name", "Mallory")
            .put("handle", "@mallory")
            .put("pubkeyHex", "b".repeat(64))
            .put("snapshot", "{\"v\":1}")
            .put("guardianEnrolled", true)
        val res = ctrl.applyPairedPayloadJson(payload)
        assertTrue("Seal failure must fail closed", res.isFailure)
        assertEquals(null, backend.importedSnap)
        assertEquals(origName, ctrl.state.value.displayName)
        assertFalse(ctrl.state.value.hasPinsConfigured)
    }

    @Test
    fun applyPairedPayloadClearsPriorAccountStateAndRestoresGuardianFlag() {
        val vault = D2FakeVault()
        val ctrl = newController(vault)
        ctrl.saveOnboardingNameAndHandle("Alice", "alice")
        vault.putSealedSecret("guardian_cloud_share", "stale-share")
        vault.putSealedSecret("pending_outbox_v1", "[\"stale\"]")

        val payload = JSONObject()
            .put("name", "Bob")
            .put("handle", "@bob")
            .put("pubkeyHex", "c".repeat(64))
            .put("snapshot", "{\"v\":1}")
            .put("guardianEnrolled", true)
        val res = ctrl.applyPairedPayloadJson(payload)
        assertTrue(res.isSuccess)
        assertEquals(VaultMode.LOCKED, ctrl.state.value.vaultMode)
        assertEquals("Bob", ctrl.state.value.displayName)
        assertEquals("@bob", ctrl.state.value.handle)
        assertTrue(ctrl.state.value.guardianSynced)
        assertEquals(null, vault.getUnsealedSecret("guardian_cloud_share"))
        assertEquals(null, vault.getUnsealedSecret("pending_outbox_v1"))
        assertEquals(0, ctrl.state.value.pendingOutboxCount)
    }

    @Test
    fun duressWipeInvokesHookAndClearsAllState() {
        val ctrl = newController()
        var hookFired = false
        ctrl.onDuressWipeHook = { hookFired = true }
        ctrl.triggerAtomicDuressWipe()
        assertTrue(hookFired)
        assertEquals(VaultMode.DECOY_READ_ONLY, ctrl.state.value.vaultMode)
        assertTrue(ctrl.state.value.posts.isEmpty())
        assertTrue(ctrl.state.value.chatRooms.isEmpty())
        assertTrue(ctrl.state.value.directMessages.isEmpty())
        assertEquals(0, ctrl.state.value.pendingOutboxCount)
    }

    @Test
    fun connectBunkerDoesNotSilentlySaveNonSigningPubkey() {
        val ctrl = newController()
        val pk = "d".repeat(64)
        ctrl.connectBunker("bunker://$pk?relay=wss://relay.damus.io")
        assertFalse(ctrl.state.value.externalBunkerConnected)
        assertNotNull(ctrl.state.value.errorBanner)
    }

    @Test
    fun networkParserAndIncomingRouterHandlePollsCivicReactionsRepostsAndReplies() {
        val net = SionNetworkClient(eventVerifier = { true })
        val postId = "1".repeat(64)
        val authorPk = "2".repeat(64)

        val pollFrame = JSONArray().put("EVENT").put("sion-feed").put(
            JSONObject()
                .put("id", "3".repeat(64))
                .put("pubkey", authorPk)
                .put("created_at", 1767240000L)
                .put("kind", 1068)
                .put("tags", JSONArray()
                    .put(JSONArray().put("option").put("0").put("Fix drains"))
                    .put(JSONArray().put("option").put("1").put("Fix roads")))
                .put("content", "Which fix first?")
        ).toString()
        val pollEv = net.parseVerifiedRelayMessage(pollFrame)
        assertNotNull(pollEv)
        assertEquals(2, pollEv!!.optionTags.size)

        val civicFrame = JSONArray().put("EVENT").put("sion-feed").put(
            JSONObject()
                .put("id", "4".repeat(64))
                .put("pubkey", authorPk)
                .put("created_at", 1767240001L)
                .put("kind", 33880)
                .put("tags", JSONArray()
                    .put(JSONArray().put("ward").put("IN-KA-BLR-W148"))
                    .put(JSONArray().put("rule").put("INFRA_ROAD_001"))
                    .put(JSONArray().put("title").put("Broken manhole"))
                    .put(JSONArray().put("sla").put("2")))
                .put("content", "Needs immediate barrier")
        ).toString()
        val civicEv = net.parseVerifiedRelayMessage(civicFrame)
        assertNotNull(civicEv)
        assertEquals("Broken manhole", civicEv!!.titleTag)
        assertEquals(2, civicEv.slaTag)

        val ctrl = newController()
        val beforePosts = ctrl.state.value.posts.size
        ctrl.onIncomingRelayEvent(
            RelayPostEvent(id = postId, pubkey = authorPk, createdAt = 1767240000L, kind = 1, content = "Root post", wardTag = "IN-KA-BLR-W148")
        )
        ctrl.onIncomingRelayEvent(pollEv)
        ctrl.onIncomingRelayEvent(civicEv)
        assertEquals(beforePosts + 1, ctrl.state.value.posts.size)
        assertTrue("Poll must route into state.polls", ctrl.state.value.polls.any { it.id == "3".repeat(64) })
        assertTrue("Civic report must route into state.issues", ctrl.state.value.issues.any { it.id == "4".repeat(64) })

        ctrl.onIncomingRelayEvent(
            RelayPostEvent(id = "5".repeat(64), pubkey = authorPk, createdAt = 1767240002L, kind = 7, content = "+", wardTag = null, eTag = postId, civicReactionTag = "urgent")
        )
        ctrl.onIncomingRelayEvent(
            RelayPostEvent(id = "6".repeat(64), pubkey = authorPk, createdAt = 1767240003L, kind = 6, content = "", wardTag = null, eTag = postId)
        )
        ctrl.onIncomingRelayEvent(
            RelayPostEvent(id = "7".repeat(64), pubkey = authorPk, createdAt = 1767240004L, kind = 1, content = "Confirmed here!", wardTag = null, eTag = postId)
        )
        val root = ctrl.state.value.posts.first { it.id == postId }
        assertEquals(1, root.reactionCounts[CivicReactionType.URGENT])
        assertEquals(1, root.reposts)
        assertEquals(1, root.replies.size)
        assertEquals("Confirmed here!", root.replies.first().text)

        // Reconnect replay of identical kind 6/7 event IDs must NOT inflate counts!
        ctrl.onIncomingRelayEvent(
            RelayPostEvent(id = "5".repeat(64), pubkey = authorPk, createdAt = 1767240002L, kind = 7, content = "+", wardTag = null, eTag = postId, civicReactionTag = "urgent")
        )
        ctrl.onIncomingRelayEvent(
            RelayPostEvent(id = "6".repeat(64), pubkey = authorPk, createdAt = 1767240003L, kind = 6, content = "", wardTag = null, eTag = postId)
        )
        val rootAfterReplay = ctrl.state.value.posts.first { it.id == postId }
        assertEquals(1, rootAfterReplay.reactionCounts[CivicReactionType.URGENT])
        assertEquals(1, rootAfterReplay.reposts)
    }

    @Test
    fun clearUiCachesHookFiresOnDuressSignOutAndQrOverwrite() {
        val ctrl = newController()
        var clears = 0
        ctrl.onClearUiCachesHook = { clears += 1 }
        ctrl.applyPairedPayloadJson(
            JSONObject().put("name", "Bob").put("handle", "@bob").put("snapshot", "{\"v\":1}")
        )
        assertEquals(1, clears)
        ctrl.signOutLocal()
        assertEquals(2, clears)
        ctrl.triggerAtomicDuressWipe()
        assertEquals(3, clears)
    }
}
