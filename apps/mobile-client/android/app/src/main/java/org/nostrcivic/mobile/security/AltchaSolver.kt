package org.nostrcivic.mobile.security

import org.json.JSONObject
import java.security.MessageDigest

/**
 * Standard ALTCHA v1 (MIT) silent SHA-256 Proof-of-Work solver.
 * Pure Kotlin + java.security.MessageDigest so it runs cleanly on all Android API levels
 * and pure JVM unit tests without android.util.Base64.
 */
object AltchaSolver {
    const val MAX_ALLOWED_NUMBER: Int = 500_000
    private const val B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private val HEX_64 = Regex("^[0-9a-fA-F]{64}$")

    fun solveFromJson(challengeJson: String): String {
        val ch = JSONObject(challengeJson)
        val algorithm = ch.optString("algorithm", "")
        val challenge = ch.optString("challenge", "")
        val salt = ch.optString("salt", "")
        val signature = ch.optString("signature", "")
        val maxNumber = ch.optLong("maxnumber", -1L)

        require(algorithm == "SHA-256") { "Unsupported anti-bot algorithm." }
        require(maxNumber in 0L..MAX_ALLOWED_NUMBER.toLong()) { "Anti-bot difficulty out of bounds." }
        require(HEX_64.matches(challenge)) { "Invalid anti-bot challenge hash." }
        require(salt.isNotEmpty() && salt.length <= 128) { "Invalid anti-bot salt." }
        require(HEX_64.matches(signature)) { "Invalid anti-bot signature." }

        val target = challenge.lowercase()
        val md = MessageDigest.getInstance("SHA-256")
        val saltBytes = salt.toByteArray(Charsets.UTF_8)

        for (n in 0..maxNumber.toInt()) {
            md.reset()
            md.update(saltBytes)
            md.update(n.toString().toByteArray(Charsets.UTF_8))
            val hex = bytesToHex(md.digest())
            if (hex == target) {
                val payload = JSONObject()
                    .put("algorithm", algorithm)
                    .put("challenge", challenge)
                    .put("number", n)
                    .put("salt", salt)
                    .put("signature", signature)
                    .toString()
                return encodeBase64(payload.toByteArray(Charsets.UTF_8))
            }
        }
        error("Anti-bot check could not be solved.")
    }

    internal fun bytesToHex(bytes: ByteArray): String {
        val hexChars = CharArray(bytes.size * 2)
        val alphabet = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            hexChars[i * 2] = alphabet[v ushr 4]
            hexChars[i * 2 + 1] = alphabet[v and 0x0F]
        }
        return String(hexChars)
    }

    internal fun encodeBase64(input: ByteArray): String {
        val out = StringBuilder(((input.size + 2) / 3) * 4)
        var i = 0
        while (i < input.size) {
            val b0 = input[i].toInt() and 0xFF
            val hasB1 = i + 1 < input.size
            val hasB2 = i + 2 < input.size
            val b1 = if (hasB1) input[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) input[i + 2].toInt() and 0xFF else 0

            val triple = (b0 shl 16) or (b1 shl 8) or b2
            out.append(B64_CHARS[(triple ushr 18) and 0x3F])
            out.append(B64_CHARS[(triple ushr 12) and 0x3F])
            out.append(if (hasB1) B64_CHARS[(triple ushr 6) and 0x3F] else '=')
            out.append(if (hasB2) B64_CHARS[triple and 0x3F] else '=')
            i += 3
        }
        return out.toString()
    }
}
