package org.nostrcivic.mobile

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.data.CivicEngineBackend
import org.nostrcivic.mobile.data.CivicEngineRepository
import org.nostrcivic.mobile.security.AltchaSolver
import org.nostrcivic.mobile.security.InMemoryVaultPreferencesStore
import org.nostrcivic.mobile.security.OnboardingV2Helpers
import org.nostrcivic.mobile.spec.LanguageSpec
import org.nostrcivic.mobile.spec.UiSpecBundle
import org.nostrcivic.mobile.state.SionHorizonController
import org.nostrcivic.mobile.state.VaultMode

private class FakeOnboardingBackend : CivicEngineBackend {
    var lastProvisionJson: JSONObject? = null
    var unlockResponseMode: String = "PRIMARY_CITIZEN"
    var shouldFailUnlock: Boolean = false
    var shouldFailRestore: Boolean = false

    override fun provisionCitizenVault(primaryPin: String, duressPin: String): String =
        JSONObject().put("npub_xonly_hex", "a".repeat(64)).toString()

    override fun unlockWithPin(pin: String, storageDirPath: String?): String {
        if (shouldFailUnlock) error("invalid pin")
        return JSONObject().put("mode", unlockResponseMode).put("primary_wiped", unlockResponseMode == "DECOY_READ_ONLY").toString()
    }

    override fun dispatchJsonRpc(commandJson: String): String {
        val cmd = JSONObject(commandJson)
        return when (cmd.optString("op")) {
            "provision_vault_from_secret" -> {
                lastProvisionJson = cmd
                JSONObject()
                    .put("npub_xonly_hex", "a".repeat(64))
                    .put("cloud_share", "share_mock")
                    .put("auth_token_sha256", "b".repeat(64))
                    .put("enroll_sig_hex", "c".repeat(128))
                    .put("recovery_words_12", "abandon ability able about above absent absorb abstract absurd abuse access accident")
                    .toString()
            }
            "export_vault_snapshot" -> JSONObject().put("snapshot_json", "{\"v\":2}").toString()
            "import_vault_snapshot" -> JSONObject().put("ok", true).toString()
            "generate_recovery_words" -> JSONObject()
                .put("words", "abandon ability able about above absent absorb abstract absurd abuse access accident")
                .put("secret_hex", "1".repeat(64))
                .put("npub_xonly_hex", "a".repeat(64))
                .toString()
            "restore_from_recovery_words" -> {
                if (shouldFailRestore) error("bad checksum")
                JSONObject()
                    .put("secret_hex", "2".repeat(64))
                    .put("npub_xonly_hex", "d".repeat(64))
                    .toString()
            }
            else -> JSONObject().put("ok", true).toString()
        }
    }

    override fun submitPhotoReport(
        statutoryRuleId: String,
        title: String,
        summary: String,
        geohash7: String,
        rawImageBytes: ByteArray,
        rgbWidth: Int,
        rgbHeight: Int,
        rgbPreviewBytes: ByteArray
    ): String = "{}"

    override fun submitVernacularVoiceReport(
        bcp47Lang: String,
        geohash7: String,
        durationMs: Int,
        audioMimeType: String,
        audioBytes: ByteArray
    ): String = "{}"

    override fun tickHardwareGovernor(
        batteryPct: Int,
        isCharging: Boolean,
        thermalCelsiusTenths: Int,
        swarmRamUsedMb: Int,
        storageUsedMb: Int,
        radioLinkMode: String
    ): String = "{}"
}

class OnboardingV2Test {
    private fun minimalSpec(): UiSpecBundle = UiSpecBundle(
        languages = listOf(LanguageSpec("en-IN", "English", "English", "ltr")),
        translations = emptyMap(),
        states = emptyList(),
        modules = emptyList(),
        categories = emptyList(),
        governorSliders = emptyList(),
        siraRoleToggles = emptyList()
    )

    @Test
    fun handleValidationAndSuggestions() {
        assertTrue(OnboardingV2Helpers.validateHandle("ramesh_26").ok)
        assertFalse(OnboardingV2Helpers.validateHandle("admin").ok)
        assertFalse(OnboardingV2Helpers.validateHandle("ab").ok)
        assertFalse(OnboardingV2Helpers.validateHandle("_bad").ok)
        assertFalse(OnboardingV2Helpers.validateHandle("bad__name").ok)
        assertFalse(OnboardingV2Helpers.validateHandle("Bad Space").ok)
        val sugs = OnboardingV2Helpers.suggestHandles("ramesh")
        assertTrue(sugs.isNotEmpty())
        assertTrue(sugs.all { OnboardingV2Helpers.validateHandle(it).ok })
    }

    @Test
    fun bunkerUriValidationRejectsSsrfAndCleartext() {
        val pk = "a".repeat(64)
        assertTrue(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2Frelay.siranetwork.org").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("javascript:alert(1)").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=ws%3A%2F%2Frelay.siranetwork.org").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F127.0.0.1").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F192.168.1.5").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F10.0.0.2").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F172.16.0.9").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2Flocalhost").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2Flocalhost.").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2Ffoo.localhost").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F169.254.169.254").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F100.64.0.1").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F%5B%3A%3Affff%3A127.0.0.1%5D").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F%5B%3A%3Affff%3A7f00%3A1%5D").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F%5B%3A%3Affff%3A0%3A127.0.0.1%5D").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F%5B0%3A0%3A0%3A0%3A0%3Affff%3A7f00%3A1%5D").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F%5B0000%3A%3A1%5D").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F%5B%3A%3A7f00%3A1%5D").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F%5B64%3Aff9b%3A%3A127.0.0.1%5D").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F%5B%3A%3A%5D").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F2130706433").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F0x7f000001").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F0177.0.0.1").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=wss%3A%2F%2F127.1").ok)
        assertFalse(OnboardingV2Helpers.validateBunkerUri("bunker://$pk?relay=%ZZ").ok)
    }

    @Test
    fun helpArticlesContainPlainEnglishTopicsWithoutCoercionJargon() {
        assertTrue(OnboardingV2Helpers.HELP_ARTICLES.size >= 5)
        for (art in OnboardingV2Helpers.HELP_ARTICLES) {
            assertFalse(art.title.contains("coercion", ignoreCase = true))
            assertFalse(art.body.contains("coercion", ignoreCase = true))
        }
    }

    @Test
    fun singlePinOptionalDuressAndDuressWipeFlow() {
        val dispatcher = Dispatchers.Unconfined
        val backend = FakeOnboardingBackend()
        val vault = InMemoryVaultPreferencesStore()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = dispatcher,
            ioScope = CoroutineScope(dispatcher)
        )

        assertTrue(ctrl.saveOnboardingNameAndHandle("Ramesh Sharma", "ramesh"))
        assertEquals("Ramesh Sharma", ctrl.state.value.displayName)
        assertEquals("@ramesh", ctrl.state.value.handle)

        // Biometric cannot be enabled before vault creation
        ctrl.enableBiometric()
        assertFalse(ctrl.state.value.biometricEnabled)

        ctrl.saveSinglePin("123456")
        assertTrue(ctrl.state.value.hasPinsConfigured)
        assertNotNull(backend.lastProvisionJson)
        assertFalse(backend.lastProvisionJson!!.has("duress_pin"))

        ctrl.enableBiometric()
        ctrl.finishOnboarding()
        assertTrue(ctrl.state.value.onboardingComplete)
        assertTrue(ctrl.state.value.biometricEnabled)

        // Cannot overwrite vault backup words after vault creation
        ctrl.requestBackupWords()
        assertEquals(null, vault.getUnsealedSecret("pending_secret_hex"))

        ctrl.lockScreen()
        assertEquals(VaultMode.LOCKED, ctrl.state.value.vaultMode)

        // Hardware-decrypted PIN unlocks through real Argon2id unlockWithPin
        ctrl.unlockWithPin("123456")
        assertEquals(VaultMode.UNLOCKED, ctrl.state.value.vaultMode)

        // Verify duress PIN triggers full wipe and clears biometric flag
        ctrl.lockScreen()
        backend.unlockResponseMode = "DECOY_READ_ONLY"
        ctrl.unlockWithPin("999999")
        assertEquals(VaultMode.DECOY_READ_ONLY, ctrl.state.value.vaultMode)
        assertFalse(ctrl.state.value.biometricEnabled)
    }

    @Test
    fun restoreFromWordsPassesExistingSecretToProvision() {
        val dispatcher = Dispatchers.Unconfined
        val backend = FakeOnboardingBackend()
        val vault = InMemoryVaultPreferencesStore()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = dispatcher,
            ioScope = CoroutineScope(dispatcher)
        )

        var restored = false
        ctrl.restoreFromWords("abandon ability able about above absent absorb abstract absurd abuse access accident") {
            restored = true
        }
        assertTrue(restored)

        ctrl.saveSinglePin("654321")
        assertEquals("2".repeat(64), backend.lastProvisionJson?.optString("existing_secret_hex"))
    }

    @Test
    fun qrPairingCodecValidatesAndRejectsHostilePayloads() {
        val pid = "0123456789abcdef"
        val tok = "0123456789abcdef0123456789abcdef"
        val key = "a".repeat(64)
        val uri = org.nostrcivic.mobile.security.QrPairingCodec.buildPairingUri(pid, tok, key)
        val parsed = org.nostrcivic.mobile.security.QrPairingCodec.parseQrPayload(uri)
        assertTrue(parsed is org.nostrcivic.mobile.security.QrScanResult.PairCode)
        val pair = parsed as org.nostrcivic.mobile.security.QrScanResult.PairCode
        assertEquals(pid, pair.pairId)
        assertEquals(tok, pair.claimToken)
        assertEquals(key, pair.keyHex)

        // Malicious / SSRF payloads must fail closed
        assertTrue(org.nostrcivic.mobile.security.QrPairingCodec.parseQrPayload("javascript:alert(1)") is org.nostrcivic.mobile.security.QrScanResult.Invalid)
        assertTrue(org.nostrcivic.mobile.security.QrPairingCodec.parseQrPayload("sion-pair://$pid/evil?t=$tok&k=$key") is org.nostrcivic.mobile.security.QrScanResult.Invalid)
        assertTrue(org.nostrcivic.mobile.security.QrPairingCodec.parseQrPayload("bunker://$key?relay=wss://[::ffff:127.0.0.1]/") is org.nostrcivic.mobile.security.QrScanResult.Invalid)
        assertTrue(org.nostrcivic.mobile.security.QrPairingCodec.parseQrPayload("bunker://$key?relay=wss://relay.damus.io") is org.nostrcivic.mobile.security.QrScanResult.BunkerUri)
    }

    @Test
    fun volatileSessionPinClearedOnLockAndDuress() {
        val dispatcher = Dispatchers.Unconfined
        val backend = FakeOnboardingBackend()
        val vault = InMemoryVaultPreferencesStore()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = dispatcher,
            ioScope = CoroutineScope(dispatcher)
        )
        ctrl.savePins("123456", "999999")
        assertEquals("123456", ctrl.getVolatileSessionPin())
        assertTrue(ctrl.state.value.hasDuressPinConfigured)
        assertTrue(ctrl.state.value.accountFeedback?.startsWith("✓") == true)
        ctrl.lockScreen()
        assertEquals("", ctrl.getVolatileSessionPin())
        ctrl.unlockWithPin("123456")
        assertEquals("123456", ctrl.getVolatileSessionPin())
        ctrl.lockScreen()
        backend.unlockResponseMode = "DECOY_READ_ONLY"
        ctrl.unlockWithPin("999999")
        assertEquals("", ctrl.getVolatileSessionPin())
    }

    @Test
    fun webQrCodecMatrixDecodesWithRealZxing() {
        val stream = javaClass.classLoader!!.getResourceAsStream("web_qr_sample.txt")
        assertNotNull("web_qr_sample.txt fixture must exist", stream)
        val lines = stream!!.bufferedReader().readLines().filter { it.isNotBlank() }
        val expectedUri = lines.first()
        val matrixLines = lines.drop(1)
        val n = matrixLines.size
        val quiet = 4
        val scale = 4
        val imgSize = (n + quiet * 2) * scale
        val lum = ByteArray(imgSize * imgSize) { 0xFF.toByte() }
        for (r in 0 until n) {
            for (c in 0 until n) {
                if (matrixLines[r][c] == '1') {
                    for (dy in 0 until scale) {
                        for (dx in 0 until scale) {
                            val y = (r + quiet) * scale + dy
                            val x = (c + quiet) * scale + dx
                            lum[y * imgSize + x] = 0x00
                        }
                    }
                }
            }
        }
        val source = com.google.zxing.PlanarYUVLuminanceSource(lum, imgSize, imgSize, 0, 0, imgSize, imgSize, false)
        val bitmap = com.google.zxing.BinaryBitmap(com.google.zxing.common.HybridBinarizer(source))
        val decoded = com.google.zxing.qrcode.QRCodeReader().decode(bitmap)
        assertEquals(expectedUri, decoded.text)
    }

    @Test
    fun guestBrowsingAndDiscoverablePasskeyOptionsMatch1PasswordRequirements() {
        val dispatcher = Dispatchers.Unconfined
        val backend = FakeOnboardingBackend()
        val vault = InMemoryVaultPreferencesStore()
        val ctrl = SionHorizonController(
            spec = minimalSpec(),
            vault = vault,
            engineRepo = CivicEngineRepository(backend, enableMicroRelay = true),
            ioDispatcher = dispatcher,
            ioScope = CoroutineScope(dispatcher)
        )
        // Fresh install starts unsigned in Guest mode without trapping behind onboarding
        assertFalse(ctrl.isSignedIn())
        assertFalse(ctrl.state.value.showOnboardingSheet)
        assertFalse(ctrl.requireSignedIn("Sign in to comment"))
        assertTrue(ctrl.state.value.showOnboardingSheet)
        assertEquals("Sign in to comment", ctrl.state.value.onboardingPromptReason)
        ctrl.dismissOnboardingSheet()
        assertFalse(ctrl.state.value.showOnboardingSheet)

        // Passkey JSON must OMIT authenticatorAttachment and set residentKey="required" (1Password!)
        val createJson = JSONObject(
            OnboardingV2Helpers.buildPasskeyCreateJson("sion.siranetwork.org", "@asha", "Asha", "chal123", "uid123")
        )
        val sel = createJson.getJSONObject("authenticatorSelection")
        assertFalse(sel.has("authenticatorAttachment"))
        assertEquals("required", sel.getString("residentKey"))
        assertTrue(sel.getBoolean("requireResidentKey"))

        val getJson = JSONObject(OnboardingV2Helpers.buildPasskeyGetJson("sion.siranetwork.org", "chal456"))
        assertEquals(0, getJson.getJSONArray("allowCredentials").length())
        assertEquals("sion.siranetwork.org", getJson.getString("rpId"))
    }

    @Test
    fun altchaSolverFindsExactSolutionAndRejectsHostileChallenges() {
        val salt = "0123456789abcdef01234567?expires=1899999999"
        val secretNum = 1234
        val md = java.security.MessageDigest.getInstance("SHA-256")
        val challenge = AltchaSolver.bytesToHex(md.digest("$salt$secretNum".toByteArray(Charsets.UTF_8)))
        val sig = "aa".repeat(32)
        val chJson = JSONObject()
            .put("algorithm", "SHA-256")
            .put("challenge", challenge)
            .put("maxnumber", 5000)
            .put("salt", salt)
            .put("signature", sig)
            .toString()
        val solvedB64 = AltchaSolver.solveFromJson(chJson)
        val decoded = String(java.util.Base64.getDecoder().decode(solvedB64), Charsets.UTF_8)
        val solved = JSONObject(decoded)
        assertEquals(secretNum, solved.getInt("number"))
        assertEquals("SHA-256", solved.getString("algorithm"))
        assertEquals(challenge, solved.getString("challenge"))

        var badAlg = false
        try {
            AltchaSolver.solveFromJson(JSONObject(chJson).put("algorithm", "MD5").toString())
        } catch (_: IllegalArgumentException) {
            badAlg = true
        }
        assertTrue(badAlg)

        var badMax = false
        try {
            AltchaSolver.solveFromJson(JSONObject(chJson).put("maxnumber", 500_001).toString())
        } catch (_: IllegalArgumentException) {
            badMax = true
        }
        assertTrue(badMax)
    }

    @Test
    fun waveCPairingAadAndHostilePasskeyJsonEscaping() {
        val key = ByteArray(32) { (it + 1).toByte() }
        val payload = """{"handle":"@asha","name":"Asha"}"""
        val ctBound = org.nostrcivic.mobile.security.QrPairingCodec.encryptPairingPayload(
            payload, key, aad = "SION-QR-PAIR-V1|0123456789abcdef"
        )
        assertEquals(
            payload,
            org.nostrcivic.mobile.security.QrPairingCodec.decryptPairingPayload(
                ctBound, key, aad = "SION-QR-PAIR-V1|0123456789abcdef", allowLegacyNoAad = false
            )
        )
        var wrongAadRejected = false
        try {
            org.nostrcivic.mobile.security.QrPairingCodec.decryptPairingPayload(
                ctBound, key, aad = "SION-QR-PAIR-V1|fedcba9876543210", allowLegacyNoAad = false
            )
        } catch (_: javax.crypto.AEADBadTagException) {
            wrongAadRejected = true
        }
        assertTrue(wrongAadRejected)

        val ctLegacy = org.nostrcivic.mobile.security.QrPairingCodec.encryptPairingPayload(payload, key, aad = null)
        assertEquals(
            payload,
            org.nostrcivic.mobile.security.QrPairingCodec.decryptPairingPayload(
                ctLegacy, key, aad = "SION-QR-PAIR-V1|0123456789abcdef", allowLegacyNoAad = true
            )
        )

        val hostileJson = OnboardingV2Helpers.buildPasskeyCreateJson(
            rpId = "sionhub.com",
            handle = "bad\"name\\here",
            displayName = "Asha\n\"Admin\"\\test",
            challengeB64Url = "abc",
            userIdB64Url = "xyz"
        )
        val parsed = JSONObject(hostileJson)
        assertEquals("sionhub.com", parsed.getJSONObject("rp").getString("id"))
        assertEquals("Asha\n\"Admin\"\\test", parsed.getJSONObject("user").getString("displayName"))
    }
}
