package org.nostrcivic.mobile.security

import android.graphics.Bitmap
import android.graphics.Color
import android.util.Base64
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

sealed class QrScanResult {
    data class PairCode(val pairId: String, val claimToken: String, val keyHex: String) : QrScanResult()
    data class BunkerUri(val uri: String, val pubkeyHex: String, val relays: List<String>) : QrScanResult()
    data class Invalid(val error: String) : QrScanResult()
}

/**
 * FOSS Apache-2.0 QR encoder/decoder + strict allowlist URI parser for Android.
 * Wire-compatible with Web PWA `qr_codec.js` and `onboarding_v2.js` (`12-byte IV || ciphertext+tag`).
 */
object QrPairingCodec {
    private val HEX16 = Regex("^[0-9a-f]{16}$")
    private val HEX32 = Regex("^[0-9a-f]{32}$")
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val rng = SecureRandom()

    fun buildPairingUri(pairId: String, claimToken: String, keyHex: String): String {
        val pid = pairId.trim().lowercase()
        val tok = claimToken.trim().lowercase()
        val key = keyHex.trim().lowercase()
        require(HEX16.matches(pid)) { "Invalid pairing code" }
        require(HEX32.matches(tok)) { "Invalid pairing claim token" }
        require(HEX64.matches(key)) { "Invalid pairing encryption key" }
        return "sion-pair://$pid?t=$tok&k=$key"
    }

    /**
     * Single strict allowlist parser for scanned or pasted QR payloads.
     */
    fun parseQrPayload(raw: String): QrScanResult {
        val s = raw.trim()
        if (s.isEmpty()) return QrScanResult.Invalid("Empty QR code or link.")
        if (s.length > 1024) return QrScanResult.Invalid("QR code content is too long.")

        if (s.startsWith("sion-pair://")) {
            val uri = try {
                URI(s.replaceFirst("sion-pair://", "https://"))
            } catch (_: Exception) {
                return QrScanResult.Invalid("Malformed device-link QR code.")
            }
            if (!uri.path.isNullOrEmpty() && uri.path != "/") {
                return QrScanResult.Invalid("Unexpected path in device-link QR code.")
            }
            val pairId = (uri.host ?: "").lowercase()
            val params = parseQueryParams(uri.rawQuery ?: "")
            val claimToken = (params["t"] ?: "").trim().lowercase()
            val keyHex = (params["k"] ?: "").trim().lowercase()
            if (!HEX16.matches(pairId) || !HEX32.matches(claimToken) || !HEX64.matches(keyHex)) {
                return QrScanResult.Invalid("Invalid or incomplete device-link QR code.")
            }
            return QrScanResult.PairCode(pairId, claimToken, keyHex)
        }

        if (s.startsWith("bunker://")) {
            val res = OnboardingV2Helpers.validateBunkerUri(s)
            if (!res.ok) return QrScanResult.Invalid(res.error)
            return QrScanResult.BunkerUri(s, res.pubkeyHex, res.relays)
        }

        return QrScanResult.Invalid("Unrecognized QR code. Scan a SiON device-link or bunker:// QR.")
    }

    private fun parseQueryParams(rawQuery: String): Map<String, String> {
        if (rawQuery.isBlank()) return emptyMap()
        return rawQuery.split('&').mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx <= 0) return@mapNotNull null
            val k = part.substring(0, idx)
            val v = part.substring(idx + 1)
            k to v
        }.toMap()
    }

    fun generateRandomHex(numBytes: Int): String {
        val buf = ByteArray(numBytes)
        rng.nextBytes(buf)
        return buf.joinToString("") { "%02x".format(it) }
    }

    fun sha256Hex(utf8Text: String): String = sha256Hex(utf8Text.toByteArray(Charsets.UTF_8))

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Odd hex length" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    /**
     * Encrypts pairing payload JSON as `Base64(12-byte IV || AES-256-GCM ciphertext+tag)`,
     * matching Web PWA `encryptQrPairingPayload()` byte-for-byte.
     * When `aad` is provided, binds ciphertext cryptographically to the pairing session ID.
     */
    fun encryptPairingPayload(plaintextJson: String, keyBytes32: ByteArray, aad: String? = null): String {
        require(keyBytes32.size == 32) { "Key must be 32 bytes" }
        val iv = ByteArray(12)
        rng.nextBytes(iv)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes32, "AES"), GCMParameterSpec(128, iv))
        if (aad != null) {
            cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
        }
        val ct = cipher.doFinal(plaintextJson.toByteArray(Charsets.UTF_8))
        val out = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, out, 0, iv.size)
        System.arraycopy(ct, 0, out, iv.size, ct.size)
        return java.util.Base64.getEncoder().encodeToString(out)
    }

    fun decryptPairingPayload(
        ciphertextB64: String,
        keyBytes32: ByteArray,
        aad: String? = null,
        allowLegacyNoAad: Boolean = true
    ): String {
        require(keyBytes32.size == 32) { "Key must be 32 bytes" }
        val raw = java.util.Base64.getMimeDecoder().decode(ciphertextB64)
        require(raw.size > 28) { "Pairing ciphertext too short" }
        val iv = raw.copyOfRange(0, 12)
        val ct = raw.copyOfRange(12, raw.size)
        fun openWith(optAad: String?): String {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes32, "AES"), GCMParameterSpec(128, iv))
            if (optAad != null) {
                cipher.updateAAD(optAad.toByteArray(Charsets.UTF_8))
            }
            return String(cipher.doFinal(ct), Charsets.UTF_8)
        }
        return if (aad != null) {
            try {
                openWith(aad)
            } catch (e: javax.crypto.AEADBadTagException) {
                if (allowLegacyNoAad) openWith(null) else throw e
            }
        } else {
            openWith(null)
        }
    }

    /**
     * Generates a crisp high-contrast QR Bitmap (white quiet zone + dark modules).
     */
    fun encodeQrBitmap(content: String, sizePx: Int = 512): Bitmap {
        val hints = mapOf(
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8"
        )
        val bitMatrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val w = bitMatrix.width
        val h = bitMatrix.height
        val pixels = IntArray(w * h)
        for (y in 0 until h) {
            val rowOff = y * w
            for (x in 0 until w) {
                pixels[rowOff + x] = if (bitMatrix[x, y]) Color.BLACK else Color.WHITE
            }
        }
        return Bitmap.createBitmap(pixels, w, h, Bitmap.Config.ARGB_8888)
    }
}
