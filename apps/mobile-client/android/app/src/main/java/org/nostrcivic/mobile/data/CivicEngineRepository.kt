package org.nostrcivic.mobile.data

import org.json.JSONObject
import org.nostrcivic.core.bridge.CivicCoreBridge

/**
 * Abstraction over Rust UniFFI (`CivicCoreBridge`) so JVM unit tests run without JNI.
 */
interface CivicEngineBackend {
    fun provisionCitizenVault(primaryPin: String, duressPin: String): String
    fun unlockWithPin(pin: String, storageDirPath: String?): String
    fun dispatchJsonRpc(commandJson: String): String
    fun submitPhotoReport(
        statutoryRuleId: String,
        title: String,
        summary: String,
        geohash7: String,
        rawImageBytes: ByteArray,
        rgbWidth: Int,
        rgbHeight: Int,
        rgbPreviewBytes: ByteArray
    ): String

    fun submitVernacularVoiceReport(
        bcp47Lang: String,
        geohash7: String,
        durationMs: Int,
        audioMimeType: String,
        audioBytes: ByteArray
    ): String

    fun tickHardwareGovernor(
        batteryPct: Int,
        isCharging: Boolean,
        thermalCelsiusTenths: Int,
        swarmRamUsedMb: Int,
        storageUsedMb: Int,
        radioLinkMode: String
    ): String
}

class UniFfiCivicEngineBackend(
    wardId: String,
    geohash7: String,
    storageQuotaMb: Int = 250
) : CivicEngineBackend {
    private val bridge = CivicCoreBridge(wardId, geohash7, storageQuotaMb.toUInt())

    private fun nowSec(): Long = System.currentTimeMillis() / 1000L

    override fun provisionCitizenVault(primaryPin: String, duressPin: String): String =
        bridge.provisionCitizenVault(primaryPin, duressPin)

    override fun unlockWithPin(pin: String, storageDirPath: String?): String {
        val status = bridge.unlockWithPin(pin, storageDirPath)
        return JSONObject()
            .put("mode", status.mode)
            .put("primary_wiped", status.primaryWiped)
            .put("guardian_auth_token_for_revoke", status.guardianAuthTokenForRevoke ?: JSONObject.NULL)
            .toString()
    }

    override fun dispatchJsonRpc(commandJson: String): String =
        bridge.dispatchJsonRpc(commandJson)

    override fun submitPhotoReport(
        statutoryRuleId: String,
        title: String,
        summary: String,
        geohash7: String,
        rawImageBytes: ByteArray,
        rgbWidth: Int,
        rgbHeight: Int,
        rgbPreviewBytes: ByteArray
    ): String {
        val out = bridge.submitPhotoReport(
            statutoryRuleId,
            title,
            summary,
            geohash7,
            rawImageBytes,
            rgbWidth.toUInt(),
            rgbHeight.toUInt(),
            rgbPreviewBytes,
            nowSec()
        )
        return JSONObject()
            .put("action", out.action)
            .put("created_issue_id", out.createdIssueId ?: JSONObject.NULL)
            .put("matched_existing_issue_id", out.matchedExistingIssueId ?: JSONObject.NULL)
            .put("blossom_sha256_hex", out.blossomSha256Hex)
            .toString()
    }

    override fun submitVernacularVoiceReport(
        bcp47Lang: String,
        geohash7: String,
        durationMs: Int,
        audioMimeType: String,
        audioBytes: ByteArray
    ): String = bridge.submitVernacularVoiceReport(
        bcp47Lang,
        geohash7,
        durationMs.toUInt(),
        audioMimeType,
        audioBytes,
        nowSec()
    )

    override fun tickHardwareGovernor(
        batteryPct: Int,
        isCharging: Boolean,
        thermalCelsiusTenths: Int,
        swarmRamUsedMb: Int,
        storageUsedMb: Int,
        radioLinkMode: String
    ): String {
        val out = bridge.tickHardwareGovernor(
            batteryPct.coerceIn(0, 100).toUByte(),
            isCharging,
            thermalCelsiusTenths.coerceIn(0, 1000).toUShort(),
            swarmRamUsedMb.coerceAtLeast(0).toUInt(),
            storageUsedMb.coerceAtLeast(0).toUInt(),
            radioLinkMode,
            nowSec()
        )
        return JSONObject()
            .put("paused_by_governor", out.pausedByGovernor)
            .put("active_transport_stage", out.activeTransportStage.toInt())
            .put("selected_endpoint_uri", out.selectedEndpointUri)
            .put("queued_in865_lora_frames", out.queuedIn865LoraFrames.toInt())
            .toString()
    }
}

/**
 * Single gated entry point to the Rust engine enforcing flavour boundaries (`civicPlay`
 * strips background micro-relay foreground services and blocks governor/manifest RPC ops).
 */
class CivicEngineRepository(
    private val backend: CivicEngineBackend,
    val enableMicroRelay: Boolean
) {
    companion object {
        private val PLAY_BLOCKED_OPS = setOf("tick_hardware_governor", "update_resource_manifest")
    }

    fun dispatchJsonRpc(commandJson: String): Result<String> {
        val op = try {
            JSONObject(commandJson).optString("op", "")
        } catch (_: Exception) {
            return Result.failure(IllegalArgumentException("Invalid JSON-RPC payload."))
        }
        if (!enableMicroRelay && op in PLAY_BLOCKED_OPS) {
            return Result.failure(
                SecurityException("Operation '$op' is disabled in the Play-safe SiON Horizon flavour.")
            )
        }
        return runCatching { backend.dispatchJsonRpc(commandJson) }
    }

    fun tickHardwareGovernor(
        batteryPct: Int,
        isCharging: Boolean,
        thermalCelsiusTenths: Int,
        swarmRamUsedMb: Int,
        storageUsedMb: Int,
        radioLinkMode: String
    ): Result<String> {
        if (!enableMicroRelay) {
            return Result.failure(
                SecurityException("Background micro-relay governor is disabled in the Play-safe flavour.")
            )
        }
        return runCatching {
            backend.tickHardwareGovernor(
                batteryPct,
                isCharging,
                thermalCelsiusTenths,
                swarmRamUsedMb,
                storageUsedMb,
                radioLinkMode
            )
        }
    }

    fun provisionVault(primaryPin: String, duressPin: String): Result<String> =
        runCatching { backend.provisionCitizenVault(primaryPin, duressPin) }

    fun provisionVaultFromSecret(
        primaryPin: String,
        duressPin: String? = null,
        existingSecretHex: String? = null
    ): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "provision_vault_from_secret")
            .put("primary_pin", primaryPin)
        if (!existingSecretHex.isNullOrBlank()) {
            cmd.put("existing_secret_hex", existingSecretHex)
        }
        if (!duressPin.isNullOrBlank()) {
            cmd.put("duress_pin", duressPin)
        }
        JSONObject(backend.dispatchJsonRpc(cmd.toString()))
    }

    fun generateRecoveryWords(): Result<JSONObject> = runCatching {
        val cmd = JSONObject().put("op", "generate_recovery_words").toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun restoreFromRecoveryWords(words: String): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "restore_from_recovery_words")
            .put("words", words.trim())
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun signHandleClaim(secretHex: String, handle: String, tsUtc: Long): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "sign_handle_claim")
            .put("secret_hex", secretHex)
            .put("handle", handle)
            .put("ts_utc", tsUtc)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun buildZkLoginProof(
        issuer: String,
        audience: String,
        subjectSub: String,
        userPrivacySaltHex: String,
        kid: String,
        jwkModulusSha256Hex: String,
        ephemeralSessionPubkeyHex: String,
        maxEpochUtc: Long
    ): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "build_zk_login_proof")
            .put("issuer", issuer)
            .put("audience", audience)
            .put("subject_sub", subjectSub)
            .put("user_privacy_salt_hex", userPrivacySaltHex)
            .put("kid", kid)
            .put("jwk_modulus_sha256_hex", jwkModulusSha256Hex)
            .put("ephemeral_session_pubkey_hex", ephemeralSessionPubkeyHex)
            .put("max_epoch_utc", maxEpochUtc)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun unlockWithPin(pin: String, storageDirPath: String?): Result<String> =
        runCatching {
            val raw = JSONObject(backend.unlockWithPin(pin, storageDirPath))
            val mode = raw.optString("mode", "")
            if (mode != "PRIMARY_CITIZEN" && mode != "DECOY_READ_ONLY") {
                error("Unexpected unlock mode: $mode")
            }
            mode
        }

    fun unlockWithPinFull(pin: String, storageDirPath: String?): Result<Pair<String, String?>> =
        runCatching {
            val raw = JSONObject(backend.unlockWithPin(pin, storageDirPath))
            val mode = raw.optString("mode", "")
            if (mode != "PRIMARY_CITIZEN" && mode != "DECOY_READ_ONLY") {
                error("Unexpected unlock mode: $mode")
            }
            val revokeTok = if (raw.isNull("guardian_auth_token_for_revoke")) {
                null
            } else {
                raw.optString("guardian_auth_token_for_revoke", "").takeIf { it.isNotBlank() }
            }
            mode to revokeTok
        }

    fun exportVaultSnapshot(): Result<String> = runCatching {
        val raw = backend.dispatchJsonRpc(JSONObject().put("op", "export_vault_snapshot").toString())
        JSONObject(raw).getString("snapshot_json")
    }

    fun importVaultSnapshot(snapshotJson: String): Result<Unit> = runCatching {
        backend.dispatchJsonRpc(
            JSONObject()
                .put("op", "import_vault_snapshot")
                .put("snapshot_json", snapshotJson)
                .toString()
        )
    }

    fun verifyNip01Event(eventJson: String): Boolean = runCatching {
        val ev = JSONObject(eventJson)
        val cmd = JSONObject().put("op", "verify_nip01_event").put("event", ev).toString()
        JSONObject(backend.dispatchJsonRpc(cmd)).optBoolean("valid", false)
    }.getOrDefault(false)

    fun submitPhotoReport(
        ruleId: String,
        title: String,
        summary: String,
        geohash7: String,
        rawImageBytes: ByteArray,
        rgbWidth: Int,
        rgbHeight: Int,
        rgbPreviewBytes: ByteArray
    ): Result<String> = runCatching {
        if (rgbWidth <= 0 || rgbHeight <= 0 || rgbPreviewBytes.size != rgbWidth * rgbHeight * 3) {
            error("Invalid RGB preview buffer dimensions.")
        }
        backend.submitPhotoReport(
            ruleId,
            title,
            summary,
            geohash7,
            rawImageBytes,
            rgbWidth,
            rgbHeight,
            rgbPreviewBytes
        )
    }

    fun submitVoiceReport(
        bcp47Lang: String,
        geohash7: String,
        durationMs: Int,
        audioMimeType: String,
        audioBytes: ByteArray
    ): Result<String> = runCatching {
        backend.submitVernacularVoiceReport(bcp47Lang, geohash7, durationMs, audioMimeType, audioBytes)
    }

    fun signSocialNote(
        content: String,
        wardId: String,
        reporterRole: String,
        aiEdited: Boolean,
        nowUtc: Long = System.currentTimeMillis() / 1000L
    ): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "sign_social_note")
            .put("content", content)
            .put("ward_id", wardId)
            .put("reporter_role", reporterRole)
            .put("ai_edited", aiEdited)
            .put("now_utc", nowUtc)
            .toString()
        val resp = JSONObject(backend.dispatchJsonRpc(cmd))
        resp.getJSONObject("signed_event")
    }

    fun createWhistleblowerRoom(roomId: String, nowUtc: Long = System.currentTimeMillis() / 1000L): Result<String> =
        runCatching {
            val cmd = JSONObject()
                .put("op", "create_whistleblower_room")
                .put("room_id", roomId)
                .put("now_utc", nowUtc)
                .toString()
            backend.dispatchJsonRpc(cmd)
        }

    fun encryptMarmotMessage(roomId: String, plaintext: String): Result<String> = runCatching {
        val cmd = JSONObject()
            .put("op", "encrypt_marmot_message")
            .put("room_id", roomId)
            .put("plaintext_utf8", plaintext)
            .toString()
        // Producer crates/civic-marmot-mls/src/group_room.rs emits MarmotGroupFrame enum directly at top level.
        val frame = JSONObject(backend.dispatchJsonRpc(cmd))
        require(
            frame.optString("frame_kind") == "application_message" &&
                frame.optString("blinded_h_tag").isNotBlank() &&
                frame.has("app")
        ) {
            "Unexpected MarmotGroupFrame shape"
        }
        frame.toString()
    }

    fun createMarmotKeyPackage(nowUtc: Long = System.currentTimeMillis() / 1000L): Result<Pair<String, String>> = runCatching {
        val cmd = JSONObject()
            .put("op", "create_marmot_key_package")
            .put("now_utc", nowUtc)
            .toString()
        val res = JSONObject(backend.dispatchJsonRpc(cmd))
        res.getString("key_package_id") to res.getString("key_package_public_json")
    }

    fun joinMarmotRoomFromWelcome(welcomeFrame: JSONObject): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "join_marmot_room_from_welcome")
            .put("welcome_frame", welcomeFrame)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun decryptMarmotMessage(roomId: String, frame: JSONObject): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "decrypt_marmot_message")
            .put("room_id", roomId)
            .put("frame", frame)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun applyMarmotCommit(
        roomId: String,
        commitFrame: JSONObject,
        nowUtc: Long = System.currentTimeMillis() / 1000L
    ): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "apply_marmot_commit")
            .put("room_id", roomId)
            .put("commit_frame", commitFrame)
            .put("now_utc", nowUtc)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun signPrivacyEvent(
        kind: Int,
        tags: List<List<String>>,
        content: String,
        nowUtc: Long = System.currentTimeMillis() / 1000L
    ): Result<JSONObject> = runCatching {
        val tagsArr = org.json.JSONArray()
        tags.forEach { t ->
            val inner = org.json.JSONArray()
            t.forEach { inner.put(it) }
            tagsArr.put(inner)
        }
        val cmd = JSONObject()
            .put("op", "sign_privacy_event")
            .put("kind", kind)
            .put("tags", tagsArr)
            .put("content", content)
            .put("now_utc", nowUtc)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd)).getJSONObject("signed_event")
    }

    fun nip17UnwrapDmSelf(giftWrap: JSONObject): Result<Triple<String, String, Long>> = runCatching {
        val cmd = JSONObject()
            .put("op", "nip17_unwrap_dm_self")
            .put("gift_wrap", giftWrap)
            .toString()
        val res = JSONObject(backend.dispatchJsonRpc(cmd))
        Triple(
            res.getString("sender_pubkey_hex"),
            res.getString("content"),
            res.optLong("created_at", 0L)
        )
    }

    fun createMarmotDmRoom(
        peerPubkeyHex: String,
        peerKeyPackagePublicJson: String,
        nowUtc: Long = System.currentTimeMillis() / 1000L
    ): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "create_marmot_dm_room")
            .put("peer_pubkey_hex", peerPubkeyHex)
            .put("peer_key_package_public_json", peerKeyPackagePublicJson)
            .put("now_utc", nowUtc)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun rotateMarmotEpoch(roomId: String, nowUtc: Long = System.currentTimeMillis() / 1000L): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "rotate_marmot_epoch")
            .put("room_id", roomId)
            .put("now_utc", nowUtc)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun encryptPrivateFollows(pubkeys: List<String>): Result<String> = runCatching {
        val arr = org.json.JSONArray()
        pubkeys.forEach { arr.put(it) }
        val cmd = JSONObject()
            .put("op", "encrypt_private_follows")
            .put("pubkeys", arr)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd)).getString("ciphertext")
    }

    fun decryptPrivateFollows(ciphertext: String): Result<List<String>> = runCatching {
        val cmd = JSONObject()
            .put("op", "decrypt_private_follows")
            .put("ciphertext", ciphertext)
            .toString()
        val arr = JSONObject(backend.dispatchJsonRpc(cmd)).optJSONArray("pubkeys") ?: org.json.JSONArray()
        (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { pk -> pk.length == 64 } }
    }

    fun nip44EncryptSelf(myPubkeyHex: String, plaintext: String): Result<String> = runCatching {
        val cmd = JSONObject()
            .put("op", "nip44_encrypt_dm")
            .put("recipient_xonly_pk_hex", myPubkeyHex.trim().lowercase())
            .put("plaintext", plaintext)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd)).getString("ciphertext_b64")
    }

    fun nip44DecryptSelf(myPubkeyHex: String, payloadB64: String): Result<String> = runCatching {
        val cmd = JSONObject()
            .put("op", "nip44_decrypt_dm")
            .put("sender_xonly_pk_hex", myPubkeyHex.trim().lowercase())
            .put("payload_b64", payloadB64)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd)).getString("plaintext")
    }

    fun nip17WrapDm(
        recipientHex: String,
        plaintext: String,
        nowUtc: Long = System.currentTimeMillis() / 1000L
    ): Result<JSONObject> = runCatching {
        // Vault-backed signing inside Rust so private keys never cross the Kotlin boundary.
        val cmd = JSONObject()
            .put("op", "nip17_wrap_dm_self")
            .put("recipient_xonly_pk_hex", recipientHex)
            .put("plaintext", plaintext)
            .put("now_utc", nowUtc)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd)).getJSONObject("gift_wrap")
    }

    fun getGuardianAuthToken(): Result<JSONObject> = runCatching {
        JSONObject(backend.dispatchJsonRpc(JSONObject().put("op", "get_guardian_auth_token").toString()))
    }

    fun frostrRemoteSignBegin(
        createdAt: Long,
        kind: Int,
        tags: List<List<String>>,
        content: String,
        guardianCommitment: org.json.JSONObject
    ): Result<JSONObject> = runCatching {
        val tagsArr = org.json.JSONArray()
        tags.forEach { t ->
            val inner = org.json.JSONArray()
            t.forEach { inner.put(it) }
            tagsArr.put(inner)
        }
        val cmd = JSONObject()
            .put("op", "frostr_remote_sign_begin")
            .put("created_at", createdAt)
            .put("kind", kind)
            .put("tags", tagsArr)
            .put("content", content)
            .put("guardian_commitment", guardianCommitment)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd))
    }

    fun frostrRemoteSignFinish(
        localSessionId: String,
        guardianPartialSig: org.json.JSONObject
    ): Result<JSONObject> = runCatching {
        val cmd = JSONObject()
            .put("op", "frostr_remote_sign_finish")
            .put("local_session_id", localSessionId)
            .put("guardian_partial_sig", guardianPartialSig)
            .toString()
        JSONObject(backend.dispatchJsonRpc(cmd)).getJSONObject("signed_event")
    }

    fun searchGazette(query: String): Result<List<String>> = runCatching {
        val cmd = JSONObject()
            .put("op", "sira_call_edge_mcp")
            .put("tool_name", "search_gazette_lite")
            .put("params", JSONObject().put("query", query))
            .toString()
        val resp = JSONObject(backend.dispatchJsonRpc(cmd))
        val resObj = resp.optJSONObject("result") ?: JSONObject()
        // Producer crates/civic-cvm-npu/src/sira_mcp_pool.rs:270 returns "matches"
        val items = resObj.optJSONArray("matches")
        if (items == null || items.length() == 0) {
            emptyList()
        } else {
            buildList {
                for (i in 0 until items.length().coerceAtMost(20)) {
                    val el = items.opt(i)
                    if (el is JSONObject) {
                        val title = el.optString("title").ifBlank { el.optString("gazette_id") }
                        val summary = el.optString("summary")
                        add(if (summary.isNotBlank()) "$title — $summary" else title)
                    } else if (el != null) {
                        add(el.toString())
                    }
                }
            }
        }
    }

    fun setSiraConsent(
        storage: Boolean,
        computeNpu: Boolean,
        publicScraper: Boolean,
        scraperIpConsent: Boolean,
        fieldCapture: Boolean
    ): Result<String> = runCatching {
        val cfg = JSONObject()
            .put("storage", storage)
            .put("compute_npu", computeNpu)
            .put("public_scraper", publicScraper)
            .put("scraper_ip_consent_acknowledged", scraperIpConsent)
            .put("field_capture", fieldCapture)
        val cmd = JSONObject()
            .put("op", "set_sira_consent")
            .put("config", cfg)
            .toString()
        backend.dispatchJsonRpc(cmd)
    }

    fun runSelfTest14(nowUtc: Long = System.currentTimeMillis() / 1000L): List<Pair<String, Boolean>> {
        val cmd = JSONObject()
            .put("op", "run_self_diagnostics")
            .put("now_utc", nowUtc)
            .toString()
        return try {
            val resp = JSONObject(backend.dispatchJsonRpc(cmd))
            val engines = resp.optJSONArray("engines")
            if (engines == null || engines.length() == 0) {
                listOf("run_self_diagnostics" to false)
            } else {
                buildList {
                    for (i in 0 until engines.length()) {
                        val item = engines.getJSONObject(i)
                        val name = item.optString("display_name").ifBlank { item.optString("crate_name", "engine_$i") }
                        add(name to item.optBoolean("passed", false))
                    }
                }
            }
        } catch (_: Exception) {
            listOf("run_self_diagnostics" to false)
        }
    }
}
