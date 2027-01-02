package org.nostrcivic.mobile.security

import java.net.URI

data class HandleCheckResult(
    val ok: Boolean,
    val handle: String,
    val reason: String = ""
)

data class BunkerParseResult(
    val ok: Boolean,
    val pubkeyHex: String = "",
    val relays: List<String> = emptyList(),
    val error: String = ""
)

data class HelpArticle(
    val id: String,
    val title: String,
    val body: String
)

object OnboardingV2Helpers {
    private val HANDLE_RE = Regex("^[a-z0-9_]+$")
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")
    private val PRIV_172_RE = Regex("^172\\.(1[6-9]|2\\d|3[01])\\.")

    val RESERVED_HANDLES: Set<String> = setOf(
        "admin", "administrator", "root", "system", "support", "security", "billing",
        "official", "mod", "moderator", "owner", "operator", "sira", "sion", "siranetwork",
        "sionhub", "staff", "help", "mayor", "police", "collector", "commissioner", "govt",
        "government", "nic", "india", "guardian", "relay", "noreply", "postmaster", "webmaster",
        "contact", "info", "api", "www"
    )

    val HELP_ARTICLES: List<HelpArticle> = listOf(
        HelpArticle(
            "fingerprint",
            "How does Fingerprint Unlock work without a password?",
            "When you turn on Fingerprint or Face Unlock, your device quietly creates a private digital lock tied to its built-in security chip. Nobody — not even SiON — can see your fingerprint, and you never have to remember a password."
        ),
        HelpArticle(
            "stolen-phone",
            "What happens if my phone is lost or stolen?",
            "Your private account key is automatically split into two locked halves: one stays on your phone, and a harmless half stays with a backup server. Neither half can read your messages alone. You can restore your account with your Backup Word Card or a second linked device."
        ),
        HelpArticle(
            "extra-privacy-lock",
            "What is the Extra Privacy Lock (Optional)?",
            "If someone ever forces you to unlock your phone, typing your second secret PIN hides your chats and opens a harmless screen instead. Most people never need this — you can turn it on or off anytime inside Safety Settings."
        ),
        HelpArticle(
            "backup-words",
            "What is a Backup Word Card (12 Words)?",
            "It is a simple list of 12 everyday words created just for your account. Write them on paper and store them safely at home. If you ever break or lose your phone, entering those 12 words brings your account back."
        ),
        HelpArticle(
            "private-google",
            "Can I sign in with Google without Google tracking me?",
            "Yes — SiON uses privacy-first Google Sign-In. You confirm who you are in a normal browser popup, and a math proof lets you into SiON without Google seeing what you read or post, and without SiON saving your email address."
        ),
        HelpArticle(
            "advanced",
            "For Power Users: Own Key, External Signer & Custom Website Handle",
            "If you already use other Nostr apps, Settings → Advanced lets you verify with your own website (for example you@mynewsroom.in), connect an external signer app (NIP-46 bunker://), or use a browser extension signer (NIP-07). Everyday users can ignore this completely."
        )
    )

    fun validateHandle(raw: String): HandleCheckResult {
        val h = raw.trim().trimStart('@').lowercase()
        if (h.length !in 3..24) {
            return HandleCheckResult(false, h, "Use 3 to 24 letters, numbers, or underscores.")
        }
        if (!HANDLE_RE.matches(h)) {
            return HandleCheckResult(false, h, "Use only lowercase letters, numbers, and underscores.")
        }
        if (h.startsWith('_') || h.endsWith('_') || h.contains("__")) {
            return HandleCheckResult(false, h, "Cannot start, end, or repeat underscores.")
        }
        if (h in RESERVED_HANDLES) {
            return HandleCheckResult(false, h, "This username is reserved — try another.")
        }
        return HandleCheckResult(true, h)
    }

    fun suggestHandles(raw: String): List<String> {
        val clean = raw.trim().trimStart('@').lowercase()
            .filter { it in 'a'..'z' || it in '0'..'9' || it == '_' }
            .take(18)
        val stem = if (clean.length >= 3) clean.trim('_').ifEmpty { "member" } else "member"
        return listOf("_in", "26", "_1")
            .map { "$stem$it" }
            .filter { validateHandle(it).ok }
    }

    /**
     * Builds WebAuthn / Android CredentialManager discoverable passkey creation JSON.
     * Explicitly OMITS `authenticatorAttachment` and sets `residentKey: "required"` so
     * 1Password, Bitwarden, and Google Password Manager appear in the system chooser.
     */
    fun buildPasskeyCreateJson(rpId: String, handle: String, displayName: String, challengeB64Url: String, userIdB64Url: String): String {
        val cleanHandle = handle.trim().trimStart('@').ifEmpty { "member" }
        val cleanName = displayName.ifBlank { cleanHandle }.take(64)
        val pubKeyParams = org.json.JSONArray()
            .put(org.json.JSONObject().put("type", "public-key").put("alg", -7))
            .put(org.json.JSONObject().put("type", "public-key").put("alg", -257))
            .put(org.json.JSONObject().put("type", "public-key").put("alg", -8))
        return org.json.JSONObject()
            .put("challenge", challengeB64Url)
            .put("rp", org.json.JSONObject().put("id", rpId).put("name", "SiON"))
            .put(
                "user",
                org.json.JSONObject()
                    .put("id", userIdB64Url)
                    .put("name", "$cleanHandle@siranetwork.org")
                    .put("displayName", cleanName)
            )
            .put("pubKeyCredParams", pubKeyParams)
            .put(
                "authenticatorSelection",
                org.json.JSONObject()
                    .put("residentKey", "required")
                    .put("requireResidentKey", true)
                    .put("userVerification", "preferred")
            )
            .put("timeout", 60000)
            .toString()
    }

    /**
     * Builds discoverable passkey assertion JSON (`allowCredentials: []`) so 1Password /
     * OS passkey picker lists saved SiON passkeys automatically.
     */
    fun buildPasskeyGetJson(rpId: String, challengeB64Url: String): String =
        org.json.JSONObject()
            .put("challenge", challengeB64Url)
            .put("rpId", rpId)
            .put("allowCredentials", org.json.JSONArray())
            .put("userVerification", "preferred")
            .put("timeout", 60000)
            .toString()

    fun passkeyRegStartPopMessage(npubHex: String, tsUtc: Long): String =
        "SION-PASSKEY-REG-START-V1|${npubHex.trim().lowercase()}|$tsUtc"

    fun passkeyRegFinishPopMessage(npubHex: String, challengeId: String, vaultSha256Hex: String, tsUtc: Long): String =
        "SION-PASSKEY-REG-FINISH-V1|${npubHex.trim().lowercase()}|${challengeId.trim()}|${vaultSha256Hex.trim().lowercase()}|$tsUtc"

    /**
     * Encrypts a cross-device passkey vault envelope with the user's Account PIN
     * (PBKDF2-HMAC-SHA256, 210,000 iterations + AES-256-GCM bound to rpId & npubHex).
     * Exact wire format shared with Web PWA and Guardian `validate_passkey_vault_envelope`.
     */
    fun encryptPinVaultEnvelope(payloadJson: String, pin: String, rpId: String, npubHex: String): String {
        val cleanPin = pin.trim()
        val cleanRp = rpId.trim().lowercase()
        val cleanNpub = npubHex.trim().lowercase()
        require(cleanPin.length >= 4 && cleanRp.isNotEmpty() && Regex("^[0-9a-f]{64}$").matches(cleanNpub)) {
            "Invalid PIN vault envelope parameters"
        }
        val rng = java.security.SecureRandom()
        val salt = ByteArray(16).also { rng.nextBytes(it) }
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val spec = javax.crypto.spec.PBEKeySpec(cleanPin.toCharArray(), salt, 210_000, 256)
        val keyBytes = try {
            javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
        try {
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                javax.crypto.Cipher.ENCRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(keyBytes, "AES"),
                javax.crypto.spec.GCMParameterSpec(128, iv),
            )
            cipher.updateAAD("SION-PASSKEY-PINVAULT-V1|$cleanRp|$cleanNpub".toByteArray(Charsets.UTF_8))
            val ct = cipher.doFinal(payloadJson.toByteArray(Charsets.UTF_8))
            val b64 = java.util.Base64.getEncoder()
            val env = org.json.JSONObject()
                .put("v", 1)
                .put("mode", "pin_vault")
                .put("salt_b64", b64.encodeToString(salt))
                .put("iv_b64", b64.encodeToString(iv))
                .put("ct_b64", b64.encodeToString(ct))
                .toString()
            return b64.encodeToString(env.toByteArray(Charsets.UTF_8))
        } finally {
            keyBytes.fill(0)
        }
    }

    fun decryptPinVaultEnvelope(wrappedB64: String, pin: String, rpId: String, npubHex: String): String {
        val cleanPin = pin.trim()
        val cleanRp = rpId.trim().lowercase()
        val cleanNpub = npubHex.trim().lowercase()
        require(cleanPin.length >= 4 && cleanRp.isNotEmpty() && Regex("^[0-9a-f]{64}$").matches(cleanNpub)) {
            "Invalid PIN vault envelope parameters"
        }
        val dec = java.util.Base64.getDecoder()
        val env = org.json.JSONObject(String(dec.decode(wrappedB64), Charsets.UTF_8))
        require(env.optInt("v", -1) == 1 && env.optString("mode") == "pin_vault") {
            "Unsupported vault envelope"
        }
        val salt = dec.decode(env.getString("salt_b64"))
        val iv = dec.decode(env.getString("iv_b64"))
        val ct = dec.decode(env.getString("ct_b64"))
        require(salt.size in 16..32 && iv.size == 12 && ct.size >= 16) {
            "Invalid vault envelope field lengths"
        }
        val spec = javax.crypto.spec.PBEKeySpec(cleanPin.toCharArray(), salt, 210_000, 256)
        val keyBytes = try {
            javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
        try {
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                javax.crypto.Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(keyBytes, "AES"),
                javax.crypto.spec.GCMParameterSpec(128, iv),
            )
            cipher.updateAAD("SION-PASSKEY-PINVAULT-V1|$cleanRp|$cleanNpub".toByteArray(Charsets.UTF_8))
            return String(cipher.doFinal(ct), Charsets.UTF_8)
        } finally {
            keyBytes.fill(0)
        }
    }

    private fun isBlockedIpv4Parts(a: Int, b: Int, c: Int, d: Int): Boolean {
        if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return true
        if (a == 0 || a == 10 || a == 127) return true
        if (a == 100 && b in 64..127) return true
        if (a == 169 && b == 254) return true
        if (a == 172 && b in 16..31) return true
        if (a == 192 && b == 168) return true
        return false
    }

    private fun expandIpv6Groups(raw: String): IntArray? {
        var s = raw.trim().lowercase()
        if (s.contains('%')) return null // refuse zone IDs
        val lastColon = s.lastIndexOf(':')
        if (lastColon >= 0 && s.substring(lastColon + 1).contains('.')) {
            val v4Parts = s.substring(lastColon + 1).split('.')
            if (v4Parts.size != 4) return null
            val v4 = v4Parts.map { p ->
                if (!Regex("^[0-9]{1,3}$").matches(p)) return null
                val n = p.toIntOrNull() ?: return null
                if (n !in 0..255) return null
                n
            }
            val hi = ((v4[0] shl 8) or v4[1]).toString(16)
            val lo = ((v4[2] shl 8) or v4[3]).toString(16)
            s = s.substring(0, lastColon + 1) + "$hi:$lo"
        }
        val halves = s.split("::")
        if (halves.size > 2) return null
        val left = if (halves[0].isEmpty()) emptyList() else halves[0].split(':')
        val right = if (halves.size == 2 && halves[1].isNotEmpty()) halves[1].split(':') else emptyList()
        val groups = if (halves.size == 2) {
            val missing = 8 - left.size - right.size
            if (missing < 1) return null
            left + List(missing) { "0" } + right
        } else {
            if (left.size != 8) return null
            left
        }
        if (groups.size != 8) return null
        val out = IntArray(8)
        for (i in 0 until 8) {
            val g = groups[i]
            if (!Regex("^[0-9a-f]{1,4}$").matches(g)) return null
            out[i] = g.toInt(16)
        }
        return out
    }

    private fun isBlockedHost(rawHost: String): Boolean {
        var host = rawHost.trim().lowercase()
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length - 1)
        }
        host = host.trimEnd('.')
        if (host.isEmpty()) return true
        if (host == "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return true

        if (host.contains(':')) {
            val g = expandIpv6Groups(host) ?: return true // fail closed on unparseable IPv6
            val allZero5 = g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0
            val allZero6 = allZero5 && g[5] == 0
            // ::, ::1, and deprecated IPv4-compatible ::/96 (e.g. ::127.0.0.1, ::7f00:1)
            if (allZero6) return true
            // ::ffff:0:0/96 (IPv4-mapped)
            if (allZero5 && g[5] == 0xFFFF) {
                return isBlockedIpv4Parts((g[6] shr 8) and 0xFF, g[6] and 0xFF, (g[7] shr 8) and 0xFF, g[7] and 0xFF)
            }
            // ::ffff:0:0:0/96 (IPv4-translated)
            if (g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0xFFFF && g[5] == 0) {
                return isBlockedIpv4Parts((g[6] shr 8) and 0xFF, g[6] and 0xFF, (g[7] shr 8) and 0xFF, g[7] and 0xFF)
            }
            // 64:ff9b::/96 (NAT64)
            if (g[0] == 0x0064 && g[1] == 0xFF9B && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0) {
                return isBlockedIpv4Parts((g[6] shr 8) and 0xFF, g[6] and 0xFF, (g[7] shr 8) and 0xFF, g[7] and 0xFF)
            }
            if ((g[0] and 0xFE00) == 0xFC00) return true // fc00::/7
            if ((g[0] and 0xFFC0) == 0xFE80) return true // fe80::/10
            if ((g[0] and 0xFF00) == 0xFF00) return true // ff00::/8
            return false
        }

        // Reject ambiguous non-canonical IPv4 encodings (decimal, hex, octal, short forms like 127.1)
        if (Regex("^[0-9]+$").matches(host) || Regex("^0x[0-9a-f]+$").matches(host)) return true
        val parts = host.split('.')
        if (parts.all { Regex("^(0x[0-9a-f]+|[0-9]+)$").matches(it) }) {
            if (parts.size != 4) return true
            if (parts.any { it.startsWith("0x") || (it.length > 1 && it.startsWith("0")) }) return true
            val nums = parts.map { it.toIntOrNull() ?: return true }
            return isBlockedIpv4Parts(nums[0], nums[1], nums[2], nums[3])
        }
        return false
    }

    /**
     * Strictly validates a NIP-46 `bunker://` URI fail-closed (no cleartext `ws://`, no `javascript:`,
     * no loopback / RFC1918 / link-local / CGNAT / IPv4-mapped / decimal / hex / octal SSRF addresses).
     */
    fun validateBunkerUri(raw: String): BunkerParseResult {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("bunker://")) {
            return BunkerParseResult(false, error = "Link must start with bunker://")
        }
        val uri = try {
            URI("https://" + trimmed.removePrefix("bunker://"))
        } catch (_: Exception) {
            return BunkerParseResult(false, error = "Invalid bunker:// link format")
        }
        val pubkey = (uri.host ?: "").lowercase()
        if (!HEX64_RE.matches(pubkey)) {
            return BunkerParseResult(false, error = "Invalid signer key (expected 64 hex characters)")
        }
        val query = uri.rawQuery ?: ""
        val relays = try {
            query.split('&').mapNotNull { part ->
                val eq = part.indexOf('=')
                if (eq > 0 && part.substring(0, eq) == "relay") {
                    java.net.URLDecoder.decode(part.substring(eq + 1), "UTF-8")
                } else null
            }
        } catch (_: Exception) {
            return BunkerParseResult(false, error = "Malformed URL encoding inside bunker:// link")
        }
        if (relays.isEmpty()) {
            return BunkerParseResult(false, error = "bunker:// link must include at least one wss:// relay")
        }
        for (relay in relays) {
            if (!relay.startsWith("wss://")) {
                return BunkerParseResult(false, error = "Only encrypted wss:// relays are allowed")
            }
            val rHost = try {
                URI(relay).host ?: ""
            } catch (_: Exception) {
                return BunkerParseResult(false, error = "Malformed relay URL inside bunker:// link")
            }
            if (isBlockedHost(rHost)) {
                return BunkerParseResult(false, error = "Local or private relay addresses are blocked for safety")
            }
        }
        return BunkerParseResult(true, pubkeyHex = pubkey, relays = relays)
    }
}
