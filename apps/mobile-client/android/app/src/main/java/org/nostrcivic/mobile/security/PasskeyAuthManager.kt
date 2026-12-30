package org.nostrcivic.mobile.security

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class WrappedPasskeyVault(
    val credentialIdB64: String,
    val saltB64: String,
    val ivB64: String,
    val ciphertextB64: String
) {
    override fun toString(): String = "WrappedPasskeyVault([redacted])"
}

sealed class PasskeyAuthResult<out T> {
    data class Success<T>(val value: T) : PasskeyAuthResult<T>()
    data class FallbackToPinOrGuardian(val reason: String) : PasskeyAuthResult<Nothing>()
}

interface PasskeyProviderBackend {
    fun isCredentialProviderAvailable(): Boolean
    fun createPasskeyAndEvalPrf(rpId: String, userName: String, salt: ByteArray): Pair<String, ByteArray>?
    fun getPasskeyPrf(rpId: String, credentialIdB64: String, salt: ByteArray): ByteArray?
}

/**
 * Passkey PRF vault wrapper (`Rank #9 / #101`), fully `civicFloss`-safe:
 * - Zero hard dependency on Google Play Services Credential Provider.
 * - Rejects empty/delimiter-bearing `rpId`/`credentialIdB64`, short/all-zero PRF, invalid salt/iv/ct lengths.
 * - Always zeroizes PRF and derived AES key bytes in `finally` blocks.
 */
class PasskeyAuthManager(private val provider: PasskeyProviderBackend) {
    private val rng = SecureRandom()

    private fun isSafeAadField(s: String): Boolean =
        s.isNotEmpty() && s.length <= 256 && !s.contains('|') && s.none { it.code <= 0x20 || it.code >= 0x7f }

    fun enrollAndWrap(vaultPlaintext: ByteArray, rpId: String, userName: String): PasskeyAuthResult<WrappedPasskeyVault> {
        if (!isSafeAadField(rpId)) {
            return PasskeyAuthResult.FallbackToPinOrGuardian("invalid passkey rpId")
        }
        if (!provider.isCredentialProviderAvailable()) {
            return PasskeyAuthResult.FallbackToPinOrGuardian("passkey provider unavailable on device")
        }
        val salt = ByteArray(32).also { rng.nextBytes(it) }
        val res = try {
            provider.createPasskeyAndEvalPrf(rpId, userName, salt)
        } catch (_: Exception) {
            return PasskeyAuthResult.FallbackToPinOrGuardian("passkey enrollment cancelled or unsupported")
        } ?: return PasskeyAuthResult.FallbackToPinOrGuardian("passkey PRF extension not supported")

        val (credIdB64, prfBytes) = res
        var key: ByteArray? = null
        return try {
            if (!isSafeAadField(credIdB64)) {
                return PasskeyAuthResult.FallbackToPinOrGuardian("invalid credential identifier")
            }
            key = deriveWrappingKey(prfBytes, salt)
                ?: return PasskeyAuthResult.FallbackToPinOrGuardian("invalid or zero PRF output")
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            cipher.updateAAD("SION-PASSKEY-PRF-V1|$rpId|$credIdB64".toByteArray(Charsets.UTF_8))
            val ct = cipher.doFinal(vaultPlaintext)
            PasskeyAuthResult.Success(
                WrappedPasskeyVault(
                    credentialIdB64 = credIdB64,
                    saltB64 = b64Encode(salt),
                    ivB64 = b64Encode(iv),
                    ciphertextB64 = b64Encode(ct)
                )
            )
        } catch (_: Exception) {
            PasskeyAuthResult.FallbackToPinOrGuardian("vault wrapping failed")
        } finally {
            key?.fill(0)
            prfBytes.fill(0)
        }
    }

    fun unlockAndUnwrap(wrapped: WrappedPasskeyVault, rpId: String): PasskeyAuthResult<ByteArray> {
        if (!isSafeAadField(rpId) || !isSafeAadField(wrapped.credentialIdB64)) {
            return PasskeyAuthResult.FallbackToPinOrGuardian("invalid passkey metadata")
        }
        if (!provider.isCredentialProviderAvailable()) {
            return PasskeyAuthResult.FallbackToPinOrGuardian("passkey provider unavailable on device")
        }
        val salt = b64DecodeStrict(wrapped.saltB64)
        val iv = b64DecodeStrict(wrapped.ivB64)
        val ct = b64DecodeStrict(wrapped.ciphertextB64)
        if (salt == null || salt.size != 32 || iv == null || iv.size != 12 || ct == null || ct.size < 16) {
            return PasskeyAuthResult.FallbackToPinOrGuardian("corrupt passkey vault envelope")
        }
        val prfBytes = try {
            provider.getPasskeyPrf(rpId, wrapped.credentialIdB64, salt)
        } catch (_: Exception) {
            return PasskeyAuthResult.FallbackToPinOrGuardian("passkey unlock failed or cancelled")
        } ?: return PasskeyAuthResult.FallbackToPinOrGuardian("passkey PRF extension not supported")

        var key: ByteArray? = null
        return try {
            key = deriveWrappingKey(prfBytes, salt)
                ?: return PasskeyAuthResult.FallbackToPinOrGuardian("invalid or zero PRF output")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            cipher.updateAAD("SION-PASSKEY-PRF-V1|$rpId|${wrapped.credentialIdB64}".toByteArray(Charsets.UTF_8))
            PasskeyAuthResult.Success(cipher.doFinal(ct))
        } catch (_: Exception) {
            PasskeyAuthResult.FallbackToPinOrGuardian("vault authentication failed")
        } finally {
            key?.fill(0)
            prfBytes.fill(0)
        }
    }

    private fun deriveWrappingKey(prf: ByteArray, salt: ByteArray): ByteArray? {
        if (prf.size < 32 || salt.size != 32 || prf.all { it == 0.toByte() }) return null
        val prkMac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(salt, "HmacSHA256"))
        }
        val prk = prkMac.doFinal(prf)
        val okmMac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(prk, "HmacSHA256"))
        }
        okmMac.update("SION-PASSKEY-PRF-WRAP-V1".toByteArray(Charsets.UTF_8))
        okmMac.update(0x01.toByte())
        val okm = okmMac.doFinal()
        prk.fill(0)
        return okm
    }

    private fun b64Encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun b64DecodeStrict(str: String): ByteArray? {
        if (str.isEmpty() || !B64URL_RE.matches(str)) return null
        return try {
            Base64.getUrlDecoder().decode(str)
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        private val B64URL_RE = Regex("^[A-Za-z0-9_-]+$")
    }
}
