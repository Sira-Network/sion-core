package org.nostrcivic.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.security.RelayUrlValidator
import java.net.InetAddress

class RelayUrlValidatorTest {
    @Test
    fun acceptsValidPublicWssRelayAndHttps() {
        val res = RelayUrlValidator.validatePublicWssUrl("wss://relay.damus.io")
        assertTrue(res.isSuccess)
        assertEquals("wss://relay.damus.io/", res.getOrNull())
        assertTrue(RelayUrlValidator.validateHttpsUrl("https://sion.example/api/health").isSuccess)
        assertTrue(RelayUrlValidator.validateHttpsUrl("http://127.0.0.1:8080/health", allowDebugLoopback = true).isSuccess)
    }

    @Test
    fun rejectsCleartextPrivateIpUserinfoLocalAndIntegerIp() {
        val bad = listOf(
            "ws://127.0.0.1:7777",
            "ws://relay.damus.io",
            "wss://10.0.0.1/relay",
            "wss://127.0.0.1/relay",
            "wss://[::1]/relay",
            "wss://user:pass@relay.example/r",
            "wss://node.local/relay",
            "wss://2130706433/relay",
            "wss://0x7f.0.0.1/relay",
            "wss://relay.example/#frag"
        )
        for (url in bad) {
            assertTrue("Expected rejection for $url", RelayUrlValidator.validatePublicWssUrl(url).isFailure)
        }
        // Userinfo bypass on debug loopback must fail closed
        assertTrue(RelayUrlValidator.validateHttpsUrl("http://127.0.0.1:80@evil.com/x", allowDebugLoopback = true).isFailure)
        assertTrue(RelayUrlValidator.validateHttpsUrl("http://127.0.0.1:8080/x", allowDebugLoopback = false).isFailure)
    }

    @Test
    fun rejectsNonPublicResolvedIps() {
        val blocked = listOf(
            "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.10",
            "100.64.0.1", "169.254.169.254", "0.0.0.0",
            "192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1",
            "fc00::1", "::1", "::ffff:127.0.0.1",
            "2001:0::1", "2001:1::1", "2001:2::1", "2001:3::1", "2001:10::1", "2001:20::1",
            "2001:db8::1", "2002:c000:0201::1", "3fff::1", "64:ff9b::1.1.1.1", "100::1"
        )
        for (ip in blocked) {
            assertFalse("Expected IP block for $ip", RelayUrlValidator.isPublicIpAddress(InetAddress.getByName(ip)))
        }
        assertTrue(RelayUrlValidator.isPublicIpAddress(InetAddress.getByName("1.1.1.1")))
        assertTrue(RelayUrlValidator.isPublicIpAddress(InetAddress.getByName("8.8.8.8")))
        assertTrue(RelayUrlValidator.isPublicIpAddress(InetAddress.getByName("2606:4700:4700::1111")))
    }
}
