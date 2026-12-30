package org.nostrcivic.mobile

import android.content.pm.ApplicationInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.reliability.OemProfile
import org.nostrcivic.mobile.reliability.OemReliabilityWizard

class OemReliabilityWizardTest {
    @Test
    fun rejectsNonSystemSpoofingAppAndUnknownPackage() {
        // Planted spoof: matching package name WITHOUT FLAG_SYSTEM
        assertFalse(OemReliabilityWizard.isTrustedSystemTarget("com.miui.securitycenter", 0))
        // Planted spoof: FLAG_SYSTEM set, but NOT in OEM allowlist
        assertFalse(OemReliabilityWizard.isTrustedSystemTarget("com.evil.fakeoptimizer", ApplicationInfo.FLAG_SYSTEM))
        // Valid system OEM settings app
        assertTrue(OemReliabilityWizard.isTrustedSystemTarget("com.miui.securitycenter", ApplicationInfo.FLAG_SYSTEM))
    }

    @Test
    fun detectsIndianMarketOems() {
        assertEquals(OemProfile.XIAOMI, OemReliabilityWizard.detectOem("Xiaomi", "Redmi"))
        assertEquals(OemProfile.VIVO, OemReliabilityWizard.detectOem("vivo", "iQOO"))
        assertEquals(OemProfile.OPPO_REALME, OemReliabilityWizard.detectOem("realme", "realme"))
        assertEquals(OemProfile.ONEPLUS, OemReliabilityWizard.detectOem("OnePlus", "OnePlus"))
        assertEquals(OemProfile.SAMSUNG, OemReliabilityWizard.detectOem("samsung", "samsung"))
        assertEquals(OemProfile.AOSP, OemReliabilityWizard.detectOem("Google", "Pixel"))
    }

    @Test
    fun fallsBackCleanlyWhenOemIntentIsBlockedOrSpoofed() {
        // Case 1: spoofed target (no FLAG_SYSTEM) skipped, fallback guide returned
        val outcomeSpoof = OemReliabilityWizard.attemptLaunchWithResolver(
            profile = OemProfile.XIAOMI,
            allowBatteryExemptionIntent = false,
            resolveFlags = { 0 },
            startTarget = { throw AssertionError("must never launch non-system target") },
            startBatteryExemption = { throw AssertionError("must not call battery exemption when disabled") },
            startAppDetailsFallback = { true }
        )
        assertTrue(outcomeSpoof.usedFallbackDetails)
        assertTrue(outcomeSpoof.guideSteps.isNotEmpty())

        // Case 2: renamed HyperOS activity throws/fails -> no crash, returns guide
        val outcomeMissing = OemReliabilityWizard.attemptLaunchWithResolver(
            profile = OemProfile.XIAOMI,
            allowBatteryExemptionIntent = true,
            resolveFlags = { ApplicationInfo.FLAG_SYSTEM },
            startTarget = { false },
            startBatteryExemption = { false },
            startAppDetailsFallback = { false }
        )
        assertFalse(outcomeMissing.launchedSystemIntent)
        assertTrue(outcomeMissing.usedFallbackDetails)
        assertTrue(outcomeMissing.guideSteps.isNotEmpty())
    }

    @Test
    fun killRecoveryBannerEnforces48HourCooldown() {
        val t0 = 1_800_000_000_000L
        assertFalse(OemReliabilityWizard.shouldShowKillBanner(false, true, 0L, t0))
        assertFalse(OemReliabilityWizard.shouldShowKillBanner(true, false, 0L, t0))
        assertTrue(OemReliabilityWizard.shouldShowKillBanner(true, true, 0L, t0))
        assertFalse(
            OemReliabilityWizard.shouldShowKillBanner(
                true,
                true,
                t0,
                t0 + OemReliabilityWizard.KILL_RECOVERY_COOLDOWN_MS - 1L
            )
        )
        assertTrue(
            OemReliabilityWizard.shouldShowKillBanner(
                true,
                true,
                t0,
                t0 + OemReliabilityWizard.KILL_RECOVERY_COOLDOWN_MS
            )
        )
    }
}
