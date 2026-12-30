package org.nostrcivic.mobile.net

/**
 * 3-Tier Offline Local Mesh Coordinator (`Rank #7 / #99`, zero Google Play Services dep).
 * Mirrors Rust `civic_router_transport::offline_mesh_ladder`.
 */
enum class OfflineMeshTier(val maxPayloadBytes: Int, val chunkPlaintextBytes: Int, val nominalBytesPerSec: Long) {
    WIFI_AWARE_NAN(2 * 1024 * 1024, 64 * 1024, 2_500_000L),
    WIFI_DIRECT_P2P_BLE(4 * 1024 * 1024, 64 * 1024, 1_875_000L),
    BLE_LORA_MICRO(200, 160, 500L)
}

data class MeshCapabilities(
    val wifiAwareSupported: Boolean,
    val wifiDirectSupported: Boolean,
    val bleSupported: Boolean,
    val loraAttached: Boolean,
    val androidApiLevel: Int,
    val hasNearbyWifiPermission: Boolean,
    val hasLegacyLocationPermission: Boolean
) {
    fun hasWifiDiscoveryPermission(): Boolean =
        if (androidApiLevel >= 33) hasNearbyWifiPermission else hasLegacyLocationPermission
}

sealed class MeshPlanResult {
    data class Ready(
        val tier: OfflineMeshTier,
        val fallbackLadder: List<OfflineMeshTier>,
        val expectedChunks: Int,
        val backoffSecs: Int,
        val reason: String
    ) : MeshPlanResult()
    data class Unavailable(val reason: String) : MeshPlanResult()
}

/** Handles Xiaomi/Vivo/Oppo aggressive Wi-Fi Direct group-owner kills with capped 60s backoff. */
class OemMeshWatchdog {
    @Volatile var consecutiveGoKills: Int = 0
        private set

    fun recordGoKill() {
        consecutiveGoKills = (consecutiveGoKills + 1).coerceAtMost(255)
    }

    fun recordHealthyTransfer() {
        consecutiveGoKills = 0
    }

    fun isWifiDirectTripped(): Boolean = consecutiveGoKills >= TRIP_THRESHOLD

    fun backoffSecs(): Int {
        if (consecutiveGoKills == 0) return 0
        val shift = consecutiveGoKills.coerceAtMost(6)
        return (1 shl shift).coerceAtMost(MAX_BACKOFF_SECS)
    }

    companion object {
        const val TRIP_THRESHOLD = 5
        const val MAX_BACKOFF_SECS = 60
    }
}

class OfflineMeshCoordinator(val watchdog: OemMeshWatchdog = OemMeshWatchdog()) {
    fun selectTier(caps: MeshCapabilities, payloadBytes: Int): MeshPlanResult {
        if (payloadBytes <= 0) {
            return MeshPlanResult.Unavailable("payload must be non-empty")
        }
        val wifiPerm = caps.hasWifiDiscoveryPermission()
        val wifiAwareOk = caps.wifiAwareSupported && wifiPerm
        val microOk = caps.bleSupported || caps.loraAttached
        val ladder = ArrayList<OfflineMeshTier>(3)
        if (wifiAwareOk) {
            ladder.add(OfflineMeshTier.WIFI_AWARE_NAN)
        }
        if (caps.wifiDirectSupported && wifiPerm && !watchdog.isWifiDirectTripped()) {
            ladder.add(OfflineMeshTier.WIFI_DIRECT_P2P_BLE)
        }
        if (microOk) {
            ladder.add(OfflineMeshTier.BLE_LORA_MICRO)
        }
        if (ladder.isEmpty()) {
            return MeshPlanResult.Unavailable(
                "no permitted offline radio (grant NEARBY_WIFI_DEVICES on API 33+ or Location on API <= 32)"
            )
        }
        val noHealthyWifi = !wifiPerm || (!wifiAwareOk && watchdog.isWifiDirectTripped())
        val chosen = if (
            payloadBytes <= OfflineMeshTier.BLE_LORA_MICRO.maxPayloadBytes &&
            noHealthyWifi &&
            microOk
        ) {
            OfflineMeshTier.BLE_LORA_MICRO
        } else {
            ladder.firstOrNull { payloadBytes <= it.maxPayloadBytes }
                ?: return MeshPlanResult.Unavailable("payload $payloadBytes B exceeds permitted tier MTU")
        }
        val chunks = (payloadBytes + chosen.chunkPlaintextBytes - 1) / chosen.chunkPlaintextBytes
        val reason = when (chosen) {
            OfflineMeshTier.WIFI_AWARE_NAN -> "Wi-Fi Aware NAN active"
            OfflineMeshTier.WIFI_DIRECT_P2P_BLE -> "Wi-Fi Direct P2P + BLE discovery active"
            OfflineMeshTier.BLE_LORA_MICRO -> "BLE/LoRa micro-alert fallback active"
        }
        return MeshPlanResult.Ready(chosen, ladder, chunks, watchdog.backoffSecs(), reason)
    }
}
