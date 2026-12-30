package org.nostrcivic.mobile

import android.security.keystore.StrongBoxUnavailableException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.nostrcivic.mobile.security.CaptureAttestationResult
import org.nostrcivic.mobile.security.CaptureAttestationTier
import org.nostrcivic.mobile.security.CaptureKeystoreBackend
import org.nostrcivic.mobile.security.HardwareCaptureAttester

class HardwareCaptureAttesterTest {
    @Test
    fun reportsStrongBoxWhenAvailableAndHonestTeeFallbackWhenUnavailable() {
        val sbBackend = object : CaptureKeystoreBackend {
            override fun signWithHardware(
                contentSha256Bytes: ByteArray,
                contentSha256Hex: String,
                geohash7: String,
                capturedAtUtc: Long,
                challenge: ByteArray,
                requireStrongBox: Boolean
            ): CaptureAttestationResult = CaptureAttestationResult(
                tier = if (requireStrongBox) CaptureAttestationTier.STRONGBOX_HARDWARE else CaptureAttestationTier.TEE_KEYSTORE,
                contentSha256Hex = contentSha256Hex,
                certChainSha256Hex = "b".repeat(64),
                signatureHex = "c".repeat(128),
                keyAlgorithm = "ECDSA-P256-SHA256"
            )
        }
        val sbRes = HardwareCaptureAttester(sbBackend, sdkInt = 34).attestScrubbedImage(byteArrayOf(1, 2, 3), "tdr1v9q", 1766200000L)
        assertEquals(CaptureAttestationTier.STRONGBOX_HARDWARE, sbRes.tier)
        assertNotNull(sbRes.certChainSha256Hex)

        // On API 27 (pre-StrongBox), must skip StrongBox and use TEE_KEYSTORE cleanly
        val api27Res = HardwareCaptureAttester(sbBackend, sdkInt = 27).attestScrubbedImage(byteArrayOf(1, 2, 3), "tdr1v9q", 1766200000L)
        assertEquals(CaptureAttestationTier.TEE_KEYSTORE, api27Res.tier)

        // When StrongBoxUnavailableException fires on API 28+, tier MUST downgrade honestly to TEE_KEYSTORE
        val teeOnlyBackend = object : CaptureKeystoreBackend {
            override fun signWithHardware(
                contentSha256Bytes: ByteArray,
                contentSha256Hex: String,
                geohash7: String,
                capturedAtUtc: Long,
                challenge: ByteArray,
                requireStrongBox: Boolean
            ): CaptureAttestationResult {
                if (requireStrongBox) throw StrongBoxUnavailableException("no HSM chip")
                return CaptureAttestationResult(
                    tier = CaptureAttestationTier.TEE_KEYSTORE,
                    contentSha256Hex = contentSha256Hex,
                    certChainSha256Hex = "d".repeat(64),
                    signatureHex = "e".repeat(128),
                    keyAlgorithm = "ECDSA-P256-SHA256"
                )
            }
        }
        val teeRes = HardwareCaptureAttester(teeOnlyBackend, sdkInt = 34).attestScrubbedImage(byteArrayOf(1, 2, 3), "tdr1v9q", 1766200000L)
        assertEquals(CaptureAttestationTier.TEE_KEYSTORE, teeRes.tier)
        assertEquals(75, teeRes.tier.trustScore)

        // When keystore fails entirely, tier MUST be SOFTWARE_UNATTESTED with null hardware proof
        val brokenBackend = object : CaptureKeystoreBackend {
            override fun signWithHardware(
                contentSha256Bytes: ByteArray,
                contentSha256Hex: String,
                geohash7: String,
                capturedAtUtc: Long,
                challenge: ByteArray,
                requireStrongBox: Boolean
            ): CaptureAttestationResult = throw IllegalStateException("keystore unavailable")
        }
        val swRes = HardwareCaptureAttester(brokenBackend, sdkInt = 34).attestScrubbedImage(byteArrayOf(1, 2, 3), "tdr1v9q", 1766200000L)
        assertEquals(CaptureAttestationTier.SOFTWARE_UNATTESTED, swRes.tier)
        assertNull(swRes.certChainSha256Hex)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsRawGpsInsteadOfGeohash7() {
        val dummy = object : CaptureKeystoreBackend {
            override fun signWithHardware(
                contentSha256Bytes: ByteArray,
                contentSha256Hex: String,
                geohash7: String,
                capturedAtUtc: Long,
                challenge: ByteArray,
                requireStrongBox: Boolean
            ): CaptureAttestationResult = error("should not be called")
        }
        HardwareCaptureAttester(dummy).attestScrubbedImage(byteArrayOf(1), "12.9716,77.5946", 100L)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsInvalidBase32Geohash7() {
        val dummy = object : CaptureKeystoreBackend {
            override fun signWithHardware(
                contentSha256Bytes: ByteArray,
                contentSha256Hex: String,
                geohash7: String,
                capturedAtUtc: Long,
                challenge: ByteArray,
                requireStrongBox: Boolean
            ): CaptureAttestationResult = error("should not be called")
        }
        HardwareCaptureAttester(dummy).attestScrubbedImage(byteArrayOf(1), "123456!", 100L)
    }
}
