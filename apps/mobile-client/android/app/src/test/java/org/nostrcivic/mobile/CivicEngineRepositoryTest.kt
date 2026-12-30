package org.nostrcivic.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.data.CivicEngineBackend
import org.nostrcivic.mobile.data.CivicEngineRepository

private class FakeBackend : CivicEngineBackend {
    override fun provisionCitizenVault(primaryPin: String, duressPin: String) = "{}"
    override fun unlockWithPin(pin: String, storageDirPath: String?) = """{"mode":"PRIMARY_CITIZEN"}"""
    override fun dispatchJsonRpc(commandJson: String) = """{"ok":true}"""
    override fun submitPhotoReport(
        statutoryRuleId: String, title: String, summary: String, geohash7: String,
        rawImageBytes: ByteArray, rgbWidth: Int, rgbHeight: Int, rgbPreviewBytes: ByteArray
    ) = """{"action":"CREATED_CANONICAL_ISSUE"}"""
    override fun submitVernacularVoiceReport(
        bcp47Lang: String, geohash7: String, durationMs: Int, audioMimeType: String, audioBytes: ByteArray
    ) = """{"ok":true}"""
    override fun tickHardwareGovernor(
        batteryPct: Int, isCharging: Boolean, thermalCelsiusTenths: Int,
        swarmRamUsedMb: Int, storageUsedMb: Int, radioLinkMode: String
    ) = """{"paused_by_governor":false}"""
}

class CivicEngineRepositoryTest {
    @Test
    fun playFlavourBlocksMicroRelayGovernorAndManifestOps() {
        val repo = CivicEngineRepository(FakeBackend(), enableMicroRelay = false)
        assertTrue(repo.dispatchJsonRpc("""{"op":"tick_hardware_governor"}""").isFailure)
        assertTrue(repo.dispatchJsonRpc("""{"op":"update_resource_manifest"}""").isFailure)
        assertTrue(repo.tickHardwareGovernor(80, true, 300, 32, 100, "wifi").isFailure)
        assertTrue(repo.dispatchJsonRpc("""{"op":"get_protocol_info"}""").isSuccess)
    }

    @Test
    fun parsesMatchesSchemaVerifyNip01AndRealDiagnostics() {
        val backend = object : CivicEngineBackend by FakeBackend() {
            override fun dispatchJsonRpc(commandJson: String): String {
                return when {
                    commandJson.contains("run_self_diagnostics") ->
                        """{"engines":[{"crate_name":"civic-types","display_name":"Core Types","passed":true}]}"""
                    commandJson.contains("sign_social_note") ->
                        """{"signed_event":{"id":"aa","pubkey":"bb","kind":1,"created_at":1,"tags":[],"content":"hi","sig":"cc"}}"""
                    commandJson.contains("sira_call_edge_mcp") ->
                        """{"result":{"count":1,"matches":[{"title":"DPDP Act","summary":"Minor protection"}]}}"""
                    commandJson.contains("verify_nip01_event") ->
                        if (commandJson.contains("tampered")) error("bad sig") else """{"valid":true}"""
                    commandJson.contains("create_whistleblower_room") ->
                        """{"blinded_h_tag":"hh"}"""
                    commandJson.contains("encrypt_marmot_message") ->
                        // Exact MarmotGroupFrame::ApplicationMessage JSON emitted by Rust group_room.rs
                        """{"frame_kind":"application_message","blinded_h_tag":"hh","app":{"epoch":1}}"""
                    commandJson.contains("nip17_wrap_dm_self") ->
                        """{"gift_wrap":{"id":"gw1","kind":1059}}"""
                    commandJson.contains("export_vault_snapshot") ->
                        """{"snapshot_json":"{\"v\":1}"}"""
                    commandJson.contains("import_vault_snapshot") ->
                        """{"ok":true}"""
                    else -> """{"ok":true}"""
                }
            }
        }
        val repo = CivicEngineRepository(backend, enableMicroRelay = true)
        val diag = repo.runSelfTest14(1000L)
        assertTrue(diag.size == 1 && diag[0].first == "Core Types" && diag[0].second)
        assertTrue(repo.signSocialNote("hi", "IN-KA-BLR-W148", "resident", false, 1000L).isSuccess)
        assertEquals("DPDP Act — Minor protection", repo.searchGazette("DPDP").getOrNull()?.firstOrNull())
        assertTrue(repo.verifyNip01Event("""{"id":"ok"}"""))
        assertFalse(repo.verifyNip01Event("""{"id":"tampered"}"""))
        assertTrue(repo.setSiraConsent(true, false, false, false, true).isSuccess)
        assertTrue(repo.createWhistleblowerRoom("room-1", 1000L).isSuccess)
        assertTrue(repo.encryptMarmotMessage("room-1", "secret").getOrNull()?.contains("application_message") == true)
        assertEquals("gw1", repo.nip17WrapDm("aa".repeat(32), "hi", 1000L).getOrNull()?.optString("id"))
        assertTrue(repo.exportVaultSnapshot().isSuccess)
        assertTrue(repo.importVaultSnapshot("{}").isSuccess)
        // Reject invalid RGB preview buffer size
        assertTrue(repo.submitPhotoReport("R1", "t", "s", "tdr1v9q", byteArrayOf(1), 36, 32, byteArrayOf(1)).isFailure)
    }
}
