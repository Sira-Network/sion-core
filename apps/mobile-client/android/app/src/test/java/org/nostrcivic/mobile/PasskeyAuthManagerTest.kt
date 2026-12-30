package org.nostrcivic.mobile

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.security.PasskeyAuthManager
import org.nostrcivic.mobile.security.PasskeyAuthResult
import org.nostrcivic.mobile.security.PasskeyProviderBackend

class PasskeyAuthManagerTest {
    @Test
    fun enrollWrapUnlockUnwrapAndFallbackOnMissingOrZeroPrf() {
        val secretPrf = ByteArray(32) { (it + 7).toByte() }
        val okProvider = object : PasskeyProviderBackend {
            override fun isCredentialProviderAvailable(): Boolean = true
            override fun createPasskeyAndEvalPrf(rpId: String, userName: String, salt: ByteArray) =
                Pair("cred-01", secretPrf.copyOf())
            override fun getPasskeyPrf(rpId: String, credentialIdB64: String, salt: ByteArray) =
                secretPrf.copyOf()
        }
        val mgr = PasskeyAuthManager(okProvider)
        val plain = "sion-frostr-share-1".toByteArray(Charsets.UTF_8)
        val wrapped = (mgr.enrollAndWrap(plain, "sion.sira.org", "asha") as PasskeyAuthResult.Success).value
        val opened = (mgr.unlockAndUnwrap(wrapped, "sion.sira.org") as PasskeyAuthResult.Success).value
        assertArrayEquals(plain, opened)

        // Wrong rpId fails AAD authentication cleanly with fallback
        assertTrue(mgr.unlockAndUnwrap(wrapped, "evil.example") is PasskeyAuthResult.FallbackToPinOrGuardian)

        // Redacted toString() must never expose base64url envelope fields
        val str = wrapped.toString()
        assertEquals("WrappedPasskeyVault([redacted])", str)
        assertFalse(str.contains(wrapped.ciphertextB64))
        assertFalse(str.contains(wrapped.saltB64))

        // Empty salt rejected
        assertTrue(mgr.unlockAndUnwrap(wrapped.copy(saltB64 = ""), "sion.sira.org") is PasskeyAuthResult.FallbackToPinOrGuardian)

        // rpId containing delimiter "|" rejected on both enroll and unlock
        assertTrue(mgr.enrollAndWrap(plain, "sion.sira.org|evil", "asha") is PasskeyAuthResult.FallbackToPinOrGuardian)
        assertTrue(mgr.unlockAndUnwrap(wrapped, "sion.sira.org|evil") is PasskeyAuthResult.FallbackToPinOrGuardian)

        // Short 16-byte PRF rejected
        val shortPrf = object : PasskeyProviderBackend {
            override fun isCredentialProviderAvailable(): Boolean = true
            override fun createPasskeyAndEvalPrf(rpId: String, userName: String, salt: ByteArray) =
                Pair("cred-03", ByteArray(16) { 0x42 })
            override fun getPasskeyPrf(rpId: String, credentialIdB64: String, salt: ByteArray) =
                ByteArray(16) { 0x42 }
        }
        assertTrue(
            PasskeyAuthManager(shortPrf).enrollAndWrap(plain, "sion.sira.org", "asha")
                is PasskeyAuthResult.FallbackToPinOrGuardian
        )

        // All-zero PRF output rejected (never derives weak key)
        val zeroPrf = object : PasskeyProviderBackend {
            override fun isCredentialProviderAvailable(): Boolean = true
            override fun createPasskeyAndEvalPrf(rpId: String, userName: String, salt: ByteArray) =
                Pair("cred-02", ByteArray(32))
            override fun getPasskeyPrf(rpId: String, credentialIdB64: String, salt: ByteArray) =
                ByteArray(32)
        }
        assertTrue(
            PasskeyAuthManager(zeroPrf).enrollAndWrap(plain, "sion.sira.org", "asha")
                is PasskeyAuthResult.FallbackToPinOrGuardian
        )

        // De-Googled civicFloss without Credential Provider falls back cleanly to PIN/Guardian
        val unavailable = object : PasskeyProviderBackend {
            override fun isCredentialProviderAvailable(): Boolean = false
            override fun createPasskeyAndEvalPrf(rpId: String, userName: String, salt: ByteArray) = null
            override fun getPasskeyPrf(rpId: String, credentialIdB64: String, salt: ByteArray) = null
        }
        assertTrue(
            PasskeyAuthManager(unavailable).enrollAndWrap(plain, "sion.sira.org", "asha")
                is PasskeyAuthResult.FallbackToPinOrGuardian
        )
    }
}
