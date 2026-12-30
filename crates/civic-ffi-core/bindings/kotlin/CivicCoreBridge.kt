package org.nostrcivic.core.bridge

import org.nostrcivic.core.CivicFfiHandle
import org.nostrcivic.core.MediaIntakeOutcomeDto
import org.nostrcivic.core.SwarmTickOutcomeDto
import org.nostrcivic.core.UnlockStatusDto

/**
 * Android / Android Go thread-safe service adapter wrapping UniFFI `CivicFfiHandle`
 * for Foreground Service telemetry ticks, <2s Instant App votes, and Duress PIN routing.
 */
class CivicCoreBridge(
    wardId: String,
    defaultGeohash7: String,
    storageQuotaMb: UInt = 512u
) {
    private val handle: CivicFfiHandle = CivicFfiHandle(wardId, defaultGeohash7, storageQuotaMb)

    fun castColdStartPollVote(pollIdHex: String, optionCode: String): String {
        val nowSec = System.currentTimeMillis() / 1000L
        return handle.castInstantColdstartPollVote(pollIdHex, optionCode, nowSec)
    }

    fun provisionCitizenVault(primaryPin: String, duressPin: String): String {
        return handle.provisionCitizenVault(primaryPin, duressPin)
    }

    fun unlockWithPin(pin: String, filesDirPath: String?): UnlockStatusDto {
        return handle.unlockWithPin(pin, filesDirPath)
    }

    fun submitStreetPhoto(
        ruleId: String,
        title: String,
        summary: String,
        geohash7: String,
        webpBytes: ByteArray,
        rgbWidth: UInt,
        rgbHeight: UInt,
        rgbPreview: ByteArray
    ): MediaIntakeOutcomeDto {
        val nowSec = System.currentTimeMillis() / 1000L
        return handle.submitPhotoReport(
            ruleId,
            title,
            summary,
            geohash7,
            webpBytes,
            rgbWidth,
            rgbHeight,
            rgbPreview,
            nowSec
        )
    }

    fun onForegroundTelemetryTick(
        batteryPct: UByte,
        isCharging: Boolean,
        thermalTenthsC: UShort,
        ramUsedMb: UInt,
        storageUsedMb: UInt,
        radioLinkMode: String
    ): SwarmTickOutcomeDto {
        val nowSec = System.currentTimeMillis() / 1000L
        return handle.tickHardwareGovernor(
            batteryPct,
            isCharging,
            thermalTenthsC,
            ramUsedMb,
            storageUsedMb,
            radioLinkMode,
            nowSec
        )
    }

    fun dispatchJsonRpc(commandJson: String): String = handle.dispatchJsonRpc(commandJson)
}
