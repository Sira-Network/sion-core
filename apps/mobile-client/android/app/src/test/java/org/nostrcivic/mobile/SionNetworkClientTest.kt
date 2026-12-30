package org.nostrcivic.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.net.RelayPostEvent
import org.nostrcivic.mobile.net.SionNetworkClient

class SionNetworkClientTest {
    private val validEventJson = """["EVENT","sion-horizon-feed",{"id":"ev123","pubkey":"${"ab".repeat(32)}","created_at":1766041200,"kind":1,"tags":[["ward","IN-KA-BLR-W148"]],"content":"Legit update","sig":"${"cd".repeat(64)}"}]"""

    @Test
    fun dropsForgedSignatureFrame() {
        var verifierCalled = false
        val received = mutableListOf<RelayPostEvent>()
        val client = SionNetworkClient(
            eventVerifier = {
                verifierCalled = true
                false
            },
            onIncomingEvent = { received += it }
        )
        client.handleIncomingFrame(validEventJson)
        assertTrue(verifierCalled)
        assertTrue(received.isEmpty())
    }

    @Test
    fun dropsOversizedFrameBeforeVerifier() {
        var verifierCalled = false
        val received = mutableListOf<RelayPostEvent>()
        val client = SionNetworkClient(
            eventVerifier = {
                verifierCalled = true
                true
            },
            onIncomingEvent = { received += it }
        )
        val oversized = "x".repeat(SionNetworkClient.MAX_FRAME_BYTES + 1)
        client.handleIncomingFrame(oversized)
        assertFalse(verifierCalled)
        assertTrue(received.isEmpty())

        // Multi-byte UTF-8: char length (200_000) <= 524_288, UTF-8 byte length (600_000) > 524_288
        val multibyteOversized = "€".repeat(200_000)
        client.handleIncomingFrame(multibyteOversized)
        assertFalse(verifierCalled)
        assertTrue(received.isEmpty())
    }

    @Test
    fun dropsMalformedAndNonEventFrames() {
        var verifierCalled = false
        val received = mutableListOf<RelayPostEvent>()
        val client = SionNetworkClient(
            eventVerifier = {
                verifierCalled = true
                true
            },
            onIncomingEvent = { received += it }
        )
        client.handleIncomingFrame("{not valid json")
        client.handleIncomingFrame("""["EOSE","sion-horizon-feed"]""")
        client.handleIncomingFrame("""["NOTICE","hello"]""")
        assertFalse(verifierCalled)
        assertTrue(received.isEmpty())
    }

    @Test
    fun acceptsVerifiedEventAndExtractsWardTag() {
        val received = mutableListOf<RelayPostEvent>()
        val client = SionNetworkClient(
            eventVerifier = { true },
            onIncomingEvent = { received += it }
        )
        client.handleIncomingFrame(validEventJson)
        assertEquals(1, received.size)
        val ev = received.single()
        assertEquals("ev123", ev.id)
        assertEquals("ab".repeat(32), ev.pubkey)
        assertEquals("Legit update", ev.content)
        assertEquals("IN-KA-BLR-W148", ev.wardTag)
        assertEquals(1, ev.kind)
    }
}
