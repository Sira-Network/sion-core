package org.nostrcivic.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.net.IrohDualHashRef
import org.nostrcivic.mobile.net.IrohFlavour
import org.nostrcivic.mobile.net.IrohP2pController
import org.nostrcivic.mobile.net.IrohSessionDecision
import org.nostrcivic.mobile.net.IrohSessionMode
import org.nostrcivic.mobile.net.NoOpIrohTransport

class IrohP2pControllerTest {
    @Test
    fun civicPlayForbidsBackgroundDaemonAndTearsDownOnBackgroundWithoutCharger() {
        val tx = NoOpIrohTransport()
        val ctrl = IrohP2pController(IrohFlavour.CIVIC_PLAY, tx)

        val deniedBg = ctrl.requestStart(IrohSessionMode.BACKGROUND_DAEMON)
        assertTrue(deniedBg is IrohSessionDecision.Denied)
        assertNull(ctrl.activeMode)

        // Cannot start foreground before foreground event
        assertTrue(ctrl.requestStart(IrohSessionMode.FOREGROUND_INTERACTIVE) is IrohSessionDecision.Denied)

        ctrl.onAppForegrounded()
        assertEquals(IrohSessionMode.FOREGROUND_INTERACTIVE, ctrl.activeMode)
        assertEquals(IrohSessionMode.FOREGROUND_INTERACTIVE, tx.runningMode)

        // Leaving foreground without charger tears down immediately
        ctrl.onAppBackgrounded()
        assertNull(ctrl.activeMode)
        assertNull(tx.runningMode)
        assertEquals(1, tx.stopCount)

        // Plugging in charger while idle permits ChargingIdleWindow; unplugging stops it
        ctrl.onChargingIdleChanged(true)
        assertEquals(IrohSessionMode.CHARGING_IDLE_WINDOW, ctrl.activeMode)
        ctrl.onChargingIdleChanged(false)
        assertNull(ctrl.activeMode)
        assertEquals(2, tx.stopCount)
    }

    @Test
    fun civicFullOpenAndFlossAllowBackgroundDaemonTransitions() {
        for (flavour in listOf(IrohFlavour.CIVIC_FULL_OPEN, IrohFlavour.CIVIC_FLOSS)) {
            val tx = NoOpIrohTransport()
            val ctrl = IrohP2pController(flavour, tx)
            assertTrue(ctrl.requestStart(IrohSessionMode.BACKGROUND_DAEMON) is IrohSessionDecision.Permitted)
            assertEquals(IrohSessionMode.BACKGROUND_DAEMON, ctrl.activeMode)

            ctrl.onAppForegrounded()
            assertEquals(IrohSessionMode.FOREGROUND_INTERACTIVE, ctrl.activeMode)
            ctrl.onAppBackgrounded()
            assertEquals(IrohSessionMode.BACKGROUND_DAEMON, ctrl.activeMode)
        }
    }

    @Test
    fun rejectsUnsafeRelayUrlsAndValidatesDualHashRef() {
        val ctrl = IrohP2pController(IrohFlavour.CIVIC_FULL_OPEN)
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("http://relay.sira.example"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://127.0.0.1:8443"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://169.254.169.254/meta"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://[::1]:8443"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example:22"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example:6379"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://foo.localhost"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://foo.home.arpa"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://user@relay.sira.example"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example?x=1"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example:/"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example:0443"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example:70000"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example:2375"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example:6443"))
        assertFalse(IrohP2pController.isSafeRelayHttpsUrl("https://rälay.sira.example"))
        assertTrue(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example"))
        assertTrue(IrohP2pController.isSafeRelayHttpsUrl("https://relay.sira.example:8443"))
        assertTrue(
            ctrl.requestStart(IrohSessionMode.BACKGROUND_DAEMON, "http://169.254.169.254")
                is IrohSessionDecision.Denied
        )

        // Relay URL is preserved across mode transitions; failed start clears stale activeMode
        val tx = NoOpIrohTransport()
        val pCtrl = IrohP2pController(IrohFlavour.CIVIC_PLAY, tx)
        pCtrl.onAppForegrounded("https://relay.sira.example")
        assertEquals("https://relay.sira.example", tx.lastRelayUrl)
        pCtrl.onChargingIdleChanged(true)
        pCtrl.onAppBackgrounded()
        assertEquals(IrohSessionMode.CHARGING_IDLE_WINDOW, pCtrl.activeMode)
        assertEquals("https://relay.sira.example", tx.lastRelayUrl)

        tx.failNextStart = true
        assertTrue(pCtrl.requestStart(IrohSessionMode.CHARGING_IDLE_WINDOW) is IrohSessionDecision.Denied)
        assertNull(pCtrl.activeMode)

        // destroyAsync tombstone blocks late foreground start
        tx.failNextStart = false
        pCtrl.onAppForegrounded("https://relay.sira.example")
        pCtrl.destroyAsync()
        pCtrl.stop()
        pCtrl.onAppForegrounded("https://relay.sira.example")
        assertTrue(pCtrl.isDestroyed)
        assertNull(pCtrl.activeMode)

        val goodHex = "a".repeat(64)
        assertTrue(IrohDualHashRef(goodHex, goodHex, 1024).isValid())
        assertFalse(IrohDualHashRef("A".repeat(64), goodHex, 1024).isValid())
        assertFalse(IrohDualHashRef(goodHex, goodHex, 0).isValid())
        assertFalse(IrohDualHashRef(goodHex, goodHex, IrohDualHashRef.MAX_IROH_BLOB_BYTES + 1).isValid())
    }
}
