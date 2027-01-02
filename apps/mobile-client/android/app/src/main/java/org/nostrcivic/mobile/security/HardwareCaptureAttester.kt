package org.nostrcivic.mobile.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID

enum class CaptureAttestationTier(val wireName: String, val badgeLabel: String, val trustScore: Int) {
    STRONGBOX_HARDWARE("strongbox_hardware", "Hardware-Verified Camera (StrongBox)", 95),
    TEE_KEYSTORE("tee_keystore", "Trusted Camera (TEE Keystore)", 75),
    SOFTWARE_UNATTESTED("software_unattested", "Unattested Capture", 20)
}

data class CaptureAttestationResult(
    val tier: CaptureAttestationTier,
    val contentSha256Hex: String,
    val certChainSha256Hex: String?,
    val signatureHex: String,
    val keyAlgorithm: String
)

interface CaptureKeystoreBackend {
    fun signWithHardware(
        contentSha256Bytes: ByteArray,
        contentSha256Hex: String,
        geohash7: String,
        capturedAtUtc: Long,
        challenge: ByteArray,
        requireStrongBox: Boolean
    ): CaptureAttestationResult
}

@RequiresApi(Build.VERSION_CODES.P)
private object StrongBoxApi28Helper {
    fun applyStrongBox(builder: KeyGenParameterSpec.Builder) {
        builder.setIsStrongBoxBacked(true)
    }

    fun isStrongBoxUnavailable(t: Throwable): Boolean = t is StrongBoxUnavailableException
}

/**
 * Real Android Keystore EC P-256 (`SHA256withECDSA`) capture attester (`Rank #8 / #100`):
 * - Uses per-capture ephemeral key alias bound to fresh attestation `challenge` (contentHash+geohash7+ts),
 *   deleted in `finally`.
 * - Checks actual `KeyInfo` security level (never assumes StrongBox on API 26–27 or software keys).
 * - Requires non-empty certificate chain (never emits `SHA-256("")`).
 * - Safely guards API 28+ `StrongBoxUnavailableException` so API 26–27 never hits `NoClassDefFoundError`.
 */
class AndroidCaptureKeystoreBackend : CaptureKeystoreBackend {
    companion object {
        private const val PROVIDER = "AndroidKeyStore"
        private const val ALIAS_PREFIX = "org.sira.sion.c2pa_cap_"

        fun purgeCaptureKeys() {
            runCatching {
                val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
                val aliases = ks.aliases()?.toList().orEmpty()
                for (alias in aliases) {
                    if (alias.startsWith(ALIAS_PREFIX)) {
                        runCatching { ks.deleteEntry(alias) }
                    }
                }
            }
        }
    }

    override fun signWithHardware(
        contentSha256Bytes: ByteArray,
        contentSha256Hex: String,
        geohash7: String,
        capturedAtUtc: Long,
        challenge: ByteArray,
        requireStrongBox: Boolean
    ): CaptureAttestationResult {
        require(contentSha256Bytes.size == 32) { "expected 32-byte SHA-256 digest" }
        val tryStrongBox = requireStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val alias = "org.sira.sion.c2pa_cap_${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        return try {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
            if (tryStrongBox) {
                StrongBoxApi28Helper.applyStrongBox(builder)
            }
            kpg.initialize(builder.build())
            kpg.generateKeyPair()

            val entry = ks.getEntry(alias, null) as KeyStore.PrivateKeyEntry
            val certs = ks.getCertificateChain(alias)
            if (certs == null || certs.isEmpty()) {
                return CaptureAttestationResult(
                    tier = CaptureAttestationTier.SOFTWARE_UNATTESTED,
                    contentSha256Hex = contentSha256Hex,
                    certChainSha256Hex = null,
                    signatureHex = "",
                    keyAlgorithm = "NONE"
                )
            }
            // Verify ACTUAL hardware backing via KeyInfo — never trust requested flag blindly.
            val kf = KeyFactory.getInstance(entry.privateKey.algorithm, PROVIDER)
            val info = kf.getKeySpec(entry.privateKey, KeyInfo::class.java)
            val actualTier = when {
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
                    when (info.securityLevel) {
                        KeyProperties.SECURITY_LEVEL_STRONGBOX -> CaptureAttestationTier.STRONGBOX_HARDWARE
                        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> CaptureAttestationTier.TEE_KEYSTORE
                        else -> CaptureAttestationTier.SOFTWARE_UNATTESTED
                    }
                }
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware -> {
                    if (tryStrongBox) CaptureAttestationTier.STRONGBOX_HARDWARE else CaptureAttestationTier.TEE_KEYSTORE
                }
                else -> CaptureAttestationTier.SOFTWARE_UNATTESTED
            }
            if (actualTier == CaptureAttestationTier.SOFTWARE_UNATTESTED) {
                return CaptureAttestationResult(
                    tier = CaptureAttestationTier.SOFTWARE_UNATTESTED,
                    contentSha256Hex = contentSha256Hex,
                    certChainSha256Hex = null,
                    signatureHex = "",
                    keyAlgorithm = "NONE"
                )
            }

            // Sign canonical domain-separated message (no double-hashing of raw SHA-256 bytes).
            val sigMsg = "SION-C2PA-SIG-V1|$contentSha256Hex|$geohash7|$capturedAtUtc".toByteArray(Charsets.UTF_8)
            val sig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(entry.privateKey)
                update(sigMsg)
            }.sign()
            val chainDigest = MessageDigest.getInstance("SHA-256")
            for (c in certs) chainDigest.update(c.encoded)
            CaptureAttestationResult(
                tier = actualTier,
                contentSha256Hex = contentSha256Hex,
                certChainSha256Hex = chainDigest.digest().toHexLower(),
                signatureHex = sig.toHexLower(),
                keyAlgorithm = "ECDSA-P256-SHA256"
            )
        } finally {
            try {
                if (ks.containsAlias(alias)) ks.deleteEntry(alias)
            } catch (_: Exception) {
                // Best-effort cleanup of ephemeral key alias.
            }
        }
    }
}

class HardwareCaptureAttester(
    private val backend: CaptureKeystoreBackend = AndroidCaptureKeystoreBackend(),
    private val sdkInt: Int = Build.VERSION.SDK_INT
) {
    fun attestScrubbedImage(
        scrubbedImageBytes: ByteArray,
        geohash7: String,
        capturedAtUtc: Long
    ): CaptureAttestationResult {
        require(scrubbedImageBytes.isNotEmpty()) { "empty image bytes rejected" }
        require(GEOHASH7_RE.matches(geohash7)) { "geohash7 must be exact 7-char Base32 (never raw GPS)" }
        val sha256 = MessageDigest.getInstance("SHA-256").digest(scrubbedImageBytes)
        val sha256Hex = sha256.toHexLower()
        val challenge = MessageDigest.getInstance("SHA-256")
            .digest("SION-C2PA-ATTEST|$sha256Hex|$geohash7|$capturedAtUtc".toByteArray(Charsets.UTF_8))
        return try {
            if (sdkInt >= Build.VERSION_CODES.P) {
                backend.signWithHardware(sha256, sha256Hex, geohash7, capturedAtUtc, challenge, requireStrongBox = true)
            } else {
                backend.signWithHardware(sha256, sha256Hex, geohash7, capturedAtUtc, challenge, requireStrongBox = false)
            }
        } catch (t: Throwable) {
            if (sdkInt >= Build.VERSION_CODES.P && StrongBoxApi28Helper.isStrongBoxUnavailable(t)) {
                return try {
                    backend.signWithHardware(sha256, sha256Hex, geohash7, capturedAtUtc, challenge, requireStrongBox = false)
                } catch (_: Throwable) {
                    unattestedFallback(sha256Hex)
                }
            }
            unattestedFallback(sha256Hex)
        }
    }

    private fun unattestedFallback(sha256Hex: String) = CaptureAttestationResult(
        tier = CaptureAttestationTier.SOFTWARE_UNATTESTED,
        contentSha256Hex = sha256Hex,
        certChainSha256Hex = null,
        signatureHex = "",
        keyAlgorithm = "NONE"
    )

    companion object {
        private val GEOHASH7_RE = Regex("^[0-9bcdefghjkmnpqrstuvwxyz]{7}$")
    }
}

private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }
