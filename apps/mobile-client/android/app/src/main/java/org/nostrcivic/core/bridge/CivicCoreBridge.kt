package org.nostrcivic.core.bridge

import org.nostrcivic.core.CivicFfiHandle
import org.nostrcivic.core.MediaIntakeOutcomeDto
import org.nostrcivic.core.SwarmTickOutcomeDto
import org.nostrcivic.core.UnlockStatusDto

/**
 * Thin Kotlin adapter wrapping UniFFI-generated `org.nostrcivic.core.CivicFfiHandle`
 * for `CivicEngineRepository`, `CivicMicroRelayForegroundService`, and `InstantQrPollActivity`.
 */
class CivicCoreBridge(
    wardId: String,
    defaultGeohash7: String,
    storageQuotaMb: UInt
) {
    private val handle = CivicFfiHandle(wardId, defaultGeohash7, storageQuotaMb)

    private fun nowSec(): Long = System.currentTimeMillis() / 1000L

    fun castColdStartPollVote(pollIdHex: String, optionCode: String): String =
        handle.castInstantColdstartPollVote(pollIdHex, optionCode, nowSec())

    fun provisionCitizenVault(primaryPin: String, duressPin: String): String =
        handle.provisionCitizenVault(primaryPin, duressPin)

    fun unlockWithPin(pin: String, storageDirPath: String?): UnlockStatusDto =
        handle.unlockWithPin(pin, storageDirPath)

    fun submitPhotoReport(
        statutoryRuleId: String,
        title: String,
        summary: String,
        geohash7: String,
        rawImageBytes: ByteArray,
        rgbWidth: UInt,
        rgbHeight: UInt,
        rgbPreviewBytes: ByteArray,
        nowUtc: Long
    ): MediaIntakeOutcomeDto = handle.submitPhotoReport(
        statutoryRuleId,
        title,
        summary,
        geohash7,
        rawImageBytes,
        rgbWidth,
        rgbHeight,
        rgbPreviewBytes,
        nowUtc
    )

    fun submitVernacularVoiceReport(
        bcp47Lang: String,
        geohash7: String,
        durationMs: UInt,
        audioMimeType: String,
        audioBytes: ByteArray,
        nowUtc: Long
    ): String = handle.submitVernacularVoiceReport(
        bcp47Lang,
        geohash7,
        durationMs,
        audioMimeType,
        audioBytes,
        nowUtc
    )

    fun tickHardwareGovernor(
        batteryPct: UByte,
        isCharging: Boolean,
        thermalCelsiusTenths: UShort,
        swarmRamUsedMb: UInt,
        storageUsedMb: UInt,
        radioLinkMode: String,
        nowUtc: Long
    ): SwarmTickOutcomeDto = handle.tickHardwareGovernor(
        batteryPct,
        isCharging,
        thermalCelsiusTenths,
        swarmRamUsedMb,
        storageUsedMb,
        radioLinkMode,
        nowUtc
    )

    fun onForegroundTelemetryTick(
        batteryPct: UByte,
        isCharging: Boolean,
        thermalTenthsC: UShort,
        ramUsedMb: UInt,
        storageUsedMb: UInt,
        radioLinkMode: String
    ): SwarmTickOutcomeDto = tickHardwareGovernor(
        batteryPct,
        isCharging,
        thermalTenthsC,
        ramUsedMb,
        storageUsedMb,
        radioLinkMode,
        nowSec()
    )

    fun dispatchJsonRpc(commandJson: String): String =
        handle.dispatchJsonRpc(commandJson)

    fun startIrohP2p(flavour: String, mode: String, relayHttpsUrl: String?): String =
        handle.startIrohP2p(flavour, mode, relayHttpsUrl)

    fun stopIrohP2p() {
        handle.stopIrohP2p()
    }

    fun irohDualHashHex(data: ByteArray): String =
        handle.irohDualHashHex(data)
}
