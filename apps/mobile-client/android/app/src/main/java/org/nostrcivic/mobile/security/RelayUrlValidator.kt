package org.nostrcivic.mobile.security

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI

/**
 * Allow-by-construction public DNS wss:// / https:// validator + IP pinning guard
 * preventing SSRF, cleartext leaks, private/loopback/CGNAT/ULA IPs, userinfo, and fragments.
 */
object RelayUrlValidator {
    private val DNS_LABEL_RE = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    private val ALL_DIGITS_RE = Regex("^[0-9]+$")
    private val HEX_OR_OCTAL_INT_RE = Regex("^(0x[0-9a-f]+|0[0-7]+)$")
    private val TLD_ALPHA_RE = Regex("^[a-z]{2,24}$")
    private val BLOCKED_SUFFIXES = listOf(".local", ".localhost", ".internal", ".home.arpa", ".lan")
    private val BLOCKED_EXACT = setOf("localhost", "ip6-localhost", "ip6-loopback")

    fun validatePublicWssUrl(raw: String): Result<String> =
        validateSchemeAndHost(raw, allowedScheme = "wss", allowDebugLoopback = false)

    fun validateHttpsUrl(raw: String, allowDebugLoopback: Boolean = false): Result<String> {
        val trimmed = raw.trim()
        if (allowDebugLoopback && trimmed.startsWith("http://", ignoreCase = true)) {
            return validateSchemeAndHost(trimmed, allowedScheme = "http", allowDebugLoopback = true, requireLoopback = true)
        }
        return validateSchemeAndHost(trimmed, allowedScheme = "https", allowDebugLoopback = false)
    }

    private fun validateSchemeAndHost(
        raw: String,
        allowedScheme: String,
        allowDebugLoopback: Boolean,
        requireLoopback: Boolean = false
    ): Result<String> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > 256) {
            return Result.failure(IllegalArgumentException("Enter a valid $allowedScheme:// URL (max 256 chars)."))
        }
        if (trimmed.any { it.code < 0x21 || it.code > 0x7e }) {
            return Result.failure(IllegalArgumentException("URL contains invalid whitespace or control characters."))
        }
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return Result.failure(IllegalArgumentException("Malformed URL."))
        }
        if (uri.scheme?.lowercase() != allowedScheme) {
            return Result.failure(IllegalArgumentException("Only $allowedScheme:// URLs are allowed."))
        }
        if (uri.userInfo != null || trimmed.contains('@')) {
            return Result.failure(IllegalArgumentException("Credentials in URLs are not allowed."))
        }
        if (uri.fragment != null || trimmed.contains('#')) {
            return Result.failure(IllegalArgumentException("Fragments in URLs are not allowed."))
        }
        if (uri.port != -1 && (uri.port < 1 || uri.port > 65535)) {
            return Result.failure(IllegalArgumentException("Port out of valid range."))
        }
        val host = uri.host?.lowercase()?.trimEnd('.')
            ?: return Result.failure(IllegalArgumentException("URL must include a hostname."))
        if (requireLoopback) {
            if (!allowDebugLoopback || (host != "127.0.0.1" && host != "localhost")) {
                return Result.failure(IllegalArgumentException("Cleartext HTTP allowed strictly for debug loopback."))
            }
        } else if (!isPublicDnsHostname(host)) {
            return Result.failure(IllegalArgumentException("Only public DNS hostnames are allowed (no IP literals or local domains)."))
        }
        val path = uri.rawPath.orEmpty().ifEmpty { "/" }
        val defaultPort = if (allowedScheme == "http") 80 else 443
        val portPart = if (uri.port == -1 || uri.port == defaultPort) "" else ":${uri.port}"
        val queryPart = if (uri.rawQuery.isNullOrEmpty()) "" else "?${uri.rawQuery}"
        return Result.success("$allowedScheme://$host$portPart$path$queryPart")
    }

    fun isPublicDnsHostname(rawHost: String): Boolean {
        val host = rawHost.lowercase().trimEnd('.')
        if (host.isEmpty() || host.length > 253) return false
        if (host.contains(':') || host.contains('[') || host.contains(']')) return false
        if (host in BLOCKED_EXACT) return false
        if (BLOCKED_SUFFIXES.any { host.endsWith(it) }) return false
        if (ALL_DIGITS_RE.matches(host) || HEX_OR_OCTAL_INT_RE.matches(host)) return false

        val labels = host.split('.')
        if (labels.size < 2) return false
        if (labels.any { !DNS_LABEL_RE.matches(it) }) return false
        if (labels.all { ALL_DIGITS_RE.matches(it) || HEX_OR_OCTAL_INT_RE.matches(it) }) return false
        return TLD_ALPHA_RE.matches(labels.last())
    }

    /**
     * Rejects loopback, RFC1918, link-local, multicast, unspecified, CGNAT (100.64/10),
     * TEST/benchmark ranges, IPv6 ULA (fc00::/7), and IPv4-mapped IPv6 addresses.
     */
    fun isPublicIpAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) return false
        val raw = addr.address
        if (addr is Inet4Address && raw.size == 4) {
            val b0 = raw[0].toInt() and 0xFF
            val b1 = raw[1].toInt() and 0xFF
            val b2 = raw[2].toInt() and 0xFF
            if (b0 == 0) return false
            if (b0 == 10) return false
            if (b0 == 100 && b1 in 64..127) return false
            if (b0 == 127) return false
            if (b0 == 169 && b1 == 254) return false
            if (b0 == 172 && b1 in 16..31) return false
            if (b0 == 192 && b1 == 0 && b2 == 0) return false
            if (b0 == 192 && b1 == 0 && b2 == 2) return false // TEST-NET-1
            if (b0 == 192 && b1 == 88 && b2 == 99) return false // 6to4 relay anycast
            if (b0 == 192 && b1 == 168) return false
            if (b0 == 198 && b1 in 18..19) return false
            if (b0 == 198 && b1 == 51 && b2 == 100) return false // TEST-NET-2
            if (b0 == 203 && b1 == 0 && b2 == 113) return false // TEST-NET-3
            if (b0 >= 224) return false
            return true
        }
        if (addr is Inet6Address && raw.size == 16) {
            val b0 = raw[0].toInt() and 0xFF
            val b1 = raw[1].toInt() and 0xFF
            val b2 = raw[2].toInt() and 0xFF
            val b3 = raw[3].toInt() and 0xFF
            val b4 = raw[4].toInt() and 0xFF
            val b5 = raw[5].toInt() and 0xFF
            // Strictly require IPv6 Global Unicast 2000::/3 (implicitly excludes ::1, ::, fc00::/7, fe80::/10, ff00::/8, ::ffff:0:0/96, 64:ff9b::/96, 100::/64)
            if ((b0 and 0xE0) != 0x20) return false
            // Reject 2002::/16 (6to4)
            if (b0 == 0x20 && b1 == 0x02) return false
            // Reject 3fff::/20 (RFC 9637 documentation)
            if (b0 == 0x3F && b1 == 0xFF && (b2 and 0xF0) == 0x00) return false
            if (b0 == 0x20 && b1 == 0x01) {
                // Reject 2001:0000::/32 (Teredo)
                if (b2 == 0x00 && b3 == 0x00) return false
                // Reject 2001:0001::/48 (discard/port-control anycast)
                if (b2 == 0x00 && b3 == 0x01 && b4 == 0x00 && b5 == 0x00) return false
                // Reject 2001:0002::/48 (benchmarking)
                if (b2 == 0x00 && b3 == 0x02 && b4 == 0x00 && b5 == 0x00) return false
                // Reject 2001:0003::/32 (AMT)
                if (b2 == 0x00 && b3 == 0x03) return false
                // Reject 2001:0010::/28 and 2001:0020::/28 (ORCHID / ORCHIDv2)
                if (b2 == 0x00 && ((b3 and 0xF0) == 0x10 || (b3 and 0xF0) == 0x20)) return false
                // Reject 2001:0db8::/32 (documentation)
                if (b2 == 0x0D && b3 == 0xB8) return false
            }
            return true
        }
        return false
    }
}
