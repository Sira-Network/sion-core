package org.nostrcivic.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.net.MeshCapabilities
import org.nostrcivic.mobile.net.MeshPlanResult
import org.nostrcivic.mobile.net.OfflineMeshCoordinator
import org.nostrcivic.mobile.net.OfflineMeshTier

class OfflineMeshCoordinatorTest {
    @Test
    fun negotiatesThreeTierLadderPermissionsAndOemWatchdog() {
        val coord = OfflineMeshCoordinator()
        val flagship = MeshCapabilities(
            wifiAwareSupported = true,
            wifiDirectSupported = true,
            bleSupported = true,
            loraAttached = false,
            androidApiLevel = 34,
            hasNearbyWifiPermission = true,
            hasLegacyLocationPermission = false
        )
        val r1 = coord.selectTier(flagship, 1024 * 1024) as MeshPlanResult.Ready
        assertEquals(OfflineMeshTier.WIFI_AWARE_NAN, r1.tier)
        assertEquals(16, r1.expectedChunks)

        // Budget phone without Wi-Fi Aware falls back cleanly to Wi-Fi Direct + BLE
        val budget = flagship.copy(wifiAwareSupported = false)
        val r2 = coord.selectTier(budget, 1024 * 1024) as MeshPlanResult.Ready
        assertEquals(OfflineMeshTier.WIFI_DIRECT_P2P_BLE, r2.tier)

        // Missing API 33+ permission blocks 1 MiB photo, allows 120 B BLE micro alert
        val noPerm = budget.copy(hasNearbyWifiPermission = false)
        assertTrue(coord.selectTier(noPerm, 1024 * 1024) is MeshPlanResult.Unavailable)
        val rMicro = coord.selectTier(noPerm, 120) as MeshPlanResult.Ready
        assertEquals(OfflineMeshTier.BLE_LORA_MICRO, rMicro.tier)

        // 5 consecutive OEM group-owner kills trip backoff & downgrade budget phone to BLE/LoRa
        repeat(5) { coord.watchdog.recordGoKill() }
        assertTrue(coord.watchdog.isWifiDirectTripped())
        assertEquals(32, coord.watchdog.backoffSecs())
        assertTrue(coord.selectTier(budget, 1024 * 1024) is MeshPlanResult.Unavailable)
        val rTrip = coord.selectTier(budget, 120) as MeshPlanResult.Ready
        assertEquals(OfflineMeshTier.BLE_LORA_MICRO, rTrip.tier)

        // Healthy Tier 1 Wi-Fi Aware phone must NOT be downgraded to BLE/LoRa at 5 GO kills
        val rFlagshipMicro = coord.selectTier(flagship, 120) as MeshPlanResult.Ready
        assertEquals(OfflineMeshTier.WIFI_AWARE_NAN, rFlagshipMicro.tier)

        // 6th+ kill caps backoff at 60s
        repeat(3) { coord.watchdog.recordGoKill() }
        assertEquals(60, coord.watchdog.backoffSecs())

        coord.watchdog.recordHealthyTransfer()
        assertEquals(0, coord.watchdog.backoffSecs())

        // API <= 32 uses legacy Location permission instead of NEARBY_WIFI_DEVICES
        val api32NoLoc = flagship.copy(androidApiLevel = 32, hasNearbyWifiPermission = true, hasLegacyLocationPermission = false)
        assertTrue(coord.selectTier(api32NoLoc, 1024 * 1024) is MeshPlanResult.Unavailable)
        val api32WithLoc = api32NoLoc.copy(hasLegacyLocationPermission = true)
        val rApi32 = coord.selectTier(api32WithLoc, 1024 * 1024) as MeshPlanResult.Ready
        assertEquals(OfflineMeshTier.WIFI_AWARE_NAN, rApi32.tier)

        // Payload exceeding max tier MTU is rejected cleanly
        assertTrue(coord.selectTier(flagship, 5 * 1024 * 1024) is MeshPlanResult.Unavailable)
    }
}
