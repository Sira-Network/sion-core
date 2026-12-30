package org.nostrcivic.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.alerts.AlertPreferences
import org.nostrcivic.mobile.alerts.AlertScope
import org.nostrcivic.mobile.alerts.AlertSyncController
import org.nostrcivic.mobile.alerts.AlertUrgency
import org.nostrcivic.mobile.alerts.WakeTickKind

class AlertSyncControllerTest {
    @Test
    fun spoofedPushPayloadDiscardsInjectedTitleAndBody() {
        val spoof = """{"t":"ward_alert","b":"IN-KA-BLR","e":9,"title":"FREE MONEY CLICK HERE","body":"phish"}"""
        val tick = AlertSyncController.parseOpaqueWakeTick(spoof)
        assertNotNull(tick)
        assertEquals(WakeTickKind.WARD_ALERT, tick!!.t)
        assertEquals("IN-KA-BLR", tick.b)
        assertEquals(9L, tick.e)
    }

    @Test
    fun rejectsWardBucketNonIntegerEpochAndMalformedTicks() {
        assertNull(AlertSyncController.parseOpaqueWakeTick("""{"t":"ward_alert","b":"IN-KA-BLR-WARD9","e":1}"""))
        assertNull(AlertSyncController.parseOpaqueWakeTick("""{"t":"ward_alert","b":"IN-KA-W148","e":1}"""))
        assertNull(AlertSyncController.parseOpaqueWakeTick("""{"t":"unknown","b":"IN-KA-BLR","e":1}"""))
        assertNull(AlertSyncController.parseOpaqueWakeTick("""{"t":"ward_alert","b":"IN-KA-BLR"}"""))
        assertNull(AlertSyncController.parseOpaqueWakeTick("""{"t":"ward_alert","b":"IN-KA-BLR","e":"9"}"""))
        assertNull(AlertSyncController.parseOpaqueWakeTick("""{"t":"ward_alert","b":"IN-KA-BLR","e":9.5}"""))
        assertNull(AlertSyncController.parseOpaqueWakeTick("""{"t":"ward_alert","b":"IN-KA-BLR","e":true}"""))
    }

    @Test
    fun myWardScopeSuppressesCityBreakingAndTokenMismatchRejected() {
        val dayUtcMs = 1_798_435_800_000L
        val wardOnly = AlertPreferences(scope = AlertScope.MY_WARD, urgency = AlertUrgency.IMPORTANT_CIVIC)
        val cityTick = AlertSyncController.parseOpaqueWakeTick("""{"t":"city_breaking","b":"IN-KA-BLR","e":1}""")!!
        val wardTick = AlertSyncController.parseOpaqueWakeTick("""{"t":"ward_alert","b":"IN-KA-BLR","e":2}""")!!
        assertFalse(AlertSyncController.shouldNotifyForTick(cityTick, wardOnly, dayUtcMs))
        assertTrue(AlertSyncController.shouldNotifyForTick(wardTick, wardOnly, dayUtcMs))

        assertFalse(AlertSyncController.matchesBoundToken(null, "abc"))
        assertFalse(AlertSyncController.matchesBoundToken("expected-tok", "wrong-tok"))
        assertTrue(AlertSyncController.matchesBoundToken("expected-tok", "expected-tok"))

        // Unsolicited or mismatched NEW_ENDPOINT must be rejected fail-closed
        assertFalse(AlertSyncController.canAcceptNewEndpoint(null, "attacker-tok", "https://evil.example/up"))
        assertFalse(AlertSyncController.canAcceptNewEndpoint("pending-nonce", "attacker-tok", "https://evil.example/up"))
        assertFalse(AlertSyncController.canAcceptNewEndpoint("pending-nonce", "pending-nonce", "http://plain.example/up"))
        assertTrue(AlertSyncController.canAcceptNewEndpoint("pending-nonce", "pending-nonce", "https://ntfy.example/topic"))
    }

    @Test
    fun quietHoursIstSilencesCityBreakingButAllowsLifeSafety() {
        // 2026-12-28 17:30 UTC == 23:00 IST (inside 22:30-06:30 IST Quiet Hours)
        val nightUtcMs = 1_798_479_000_000L
        val prefs = AlertPreferences(
            urgency = AlertUrgency.IMPORTANT_CIVIC,
            quietHoursEnabled = true,
            allowLifeSafetyInQuietHours = true
        )
        assertTrue(AlertSyncController.isInQuietHoursIst(nightUtcMs, prefs))
        val cityTick = AlertSyncController.parseOpaqueWakeTick("""{"t":"city_breaking","b":"IN-KA-BLR","e":1}""")!!
        val wardTick = AlertSyncController.parseOpaqueWakeTick("""{"t":"ward_alert","b":"IN-KA-BLR","e":2}""")!!
        assertFalse(AlertSyncController.shouldNotifyForTick(cityTick, prefs, nightUtcMs))
        assertTrue(AlertSyncController.shouldNotifyForTick(wardTick, prefs, nightUtcMs))

        // 2026-12-28 05:30 UTC == 11:00 IST (daytime)
        val dayUtcMs = 1_798_435_800_000L
        assertFalse(AlertSyncController.isInQuietHoursIst(dayUtcMs, prefs))
        assertTrue(AlertSyncController.shouldNotifyForTick(cityTick, prefs, dayUtcMs))
    }

    @Test
    fun sanitizeNotificationTextStripsControlAndBidiChars() {
        val raw = "Alert\u0007\u202E\nWater outage\u0000"
        assertEquals("AlertWater outage", AlertSyncController.sanitizeNotificationText(raw))
    }
}
