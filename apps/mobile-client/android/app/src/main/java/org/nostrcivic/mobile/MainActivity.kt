package org.nostrcivic.mobile

import android.Manifest
import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaRecorder
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.StatFs
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ViewModelProvider
import org.nostrcivic.mobile.alerts.AlertPreferencesStore
import org.nostrcivic.mobile.alerts.AlertSyncController
import org.nostrcivic.mobile.reliability.OemReliabilityWizard
import org.nostrcivic.mobile.security.AndroidCaptureKeystoreBackend
import org.nostrcivic.mobile.security.OnboardingV2Helpers
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import org.nostrcivic.core.bridge.CivicCoreBridge
import org.nostrcivic.mobile.data.CivicEngineRepository
import org.nostrcivic.mobile.data.UniFfiCivicEngineBackend
import org.nostrcivic.mobile.net.IrohFlavour
import org.nostrcivic.mobile.net.IrohP2pController
import org.nostrcivic.mobile.net.SionNetworkClient
import org.nostrcivic.mobile.net.UniFfiIrohTransport
import org.nostrcivic.mobile.security.HardwareKeystoreVault
import org.nostrcivic.mobile.spec.UiSpecLoader
import org.nostrcivic.mobile.state.PhotoAttachment
import org.nostrcivic.mobile.state.SionHorizonController
import org.nostrcivic.mobile.ui.HorizonApp
import java.io.ByteArrayOutputStream
import java.io.File

class SionHorizonHostViewModel(app: Application) : AndroidViewModel(app) {
    val vmIoScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val vmMainScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    val spec = UiSpecLoader.loadFromAssets(app)
    val vault = HardwareKeystoreVault(app)
    val rustBackend = UniFfiCivicEngineBackend("IN-KA-BLR-W148", "tdr1v9q", 250)
    val engineRepo = CivicEngineRepository(rustBackend, BuildConfig.ENABLE_MICRO_RELAY)
    val irohController = IrohP2pController(
        flavour = IrohFlavour.fromBuildFlavor(),
        transport = UniFfiIrohTransport(CivicCoreBridge("IN-KA-BLR-W148", "tdr1v9q", 250u))
    )
    lateinit var controller: SionHorizonController
    val networkClient: SionNetworkClient = SionNetworkClient(
        eventVerifier = { evJson -> engineRepo.verifyNip01Event(evJson) },
        onIncomingEvent = { ev ->
            vmMainScope.launch {
                if (::controller.isInitialized) controller.onIncomingRelayEvent(ev)
            }
        }
    )

    init {
        controller = SionHorizonController(
            spec = spec,
            vault = vault,
            engineRepo = engineRepo,
            networkClient = networkClient,
            ioDispatcher = Dispatchers.IO,
            ioScope = vmIoScope
        )
        vmMainScope.launch {
            networkClient.connected.collectLatest { isLive ->
                controller.setRelayConnected(isLive, networkClient.activeRelayUrl.value)
            }
        }
        val initialRelay = if (BuildConfig.DEBUG) {
            SionNetworkClient.DEBUG_LOOPBACK_RELAY
        } else {
            controller.state.value.customRelays.firstOrNull() ?: SionNetworkClient.DEFAULT_PUBLIC_RELAY
        }
        networkClient.connectRelay(initialRelay)
    }

    override fun onCleared() {
        irohController.destroyAsync()
        networkClient.disconnect()
        vmMainScope.cancel()
        vmIoScope.cancel()
        super.onCleared()
    }
}

class MainActivity : FragmentActivity() {
    private val mainScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private lateinit var hostVm: SionHorizonHostViewModel
    private lateinit var controller: SionHorizonController
    private lateinit var networkClient: SionNetworkClient
    private lateinit var irohController: IrohP2pController

    private var pendingPhotoCallback: ((PhotoAttachment) -> Unit)? = null
    private var pendingVoiceCallback: ((String) -> Unit)? = null
    private var activeRecorder: MediaRecorder? = null
    private var activeAudioFile: File? = null

    companion object {
        private const val MAX_GALLERY_BYTES = 4 * 1024 * 1024
        private const val PREVIEW_W = 36
        private const val PREVIEW_H = 32
        private const val EDGE_GALLERY_PKG = "com.google.ai.edge.gallery"
        private const val EDGE_GALLERY_PLAY_URL = "https://play.google.com/store/apps/details?id=com.google.ai.edge.gallery"
        private const val STORAGE_TIER_MIN_FREE_GB = 32L
        private const val MIN_FREE_DISK_GB = 10L
        private const val MIN_FREE_DISK_PCT = 15L
        internal const val VOICE_TARGET_BITRATE_BPS = 16_000
        internal const val VOICE_SAMPLE_RATE_HZ = 16_000
        internal const val VOICE_MAX_DURATION_MS = 15_000

        /**
         * Selects compact 16 kbps mono OGG/Opus on API 29+ (Android 10–16) with safe
         * MPEG-4/AAC fallback on older devices or OEMs lacking an Opus encoder.
         */
        internal fun selectVoiceCodec(sdkInt: Int, preferOpus: Boolean = true): VoiceCodecSpec {
            return if (sdkInt >= Build.VERSION_CODES.Q && preferOpus) {
                VoiceCodecSpec(
                    extension = ".ogg",
                    outputFormat = MediaRecorder.OutputFormat.OGG,
                    audioEncoder = MediaRecorder.AudioEncoder.OPUS,
                    bitRateBps = VOICE_TARGET_BITRATE_BPS,
                    sampleRateHz = VOICE_SAMPLE_RATE_HZ,
                    channels = 1
                )
            } else {
                VoiceCodecSpec(
                    extension = ".m4a",
                    outputFormat = MediaRecorder.OutputFormat.MPEG_4,
                    audioEncoder = MediaRecorder.AudioEncoder.AAC,
                    bitRateBps = VOICE_TARGET_BITRATE_BPS,
                    sampleRateHz = VOICE_SAMPLE_RATE_HZ,
                    channels = 1
                )
            }
        }
    }

    private fun ensureBiometricKey(): javax.crypto.SecretKey {
        val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(HardwareKeystoreVault.BIOMETRIC_KEY_ALIAS, null) as? javax.crypto.SecretKey)?.let { return it }
        val gen = javax.crypto.KeyGenerator.getInstance(
            android.security.keystore.KeyProperties.KEY_ALGORITHM_AES,
            "AndroidKeyStore"
        )
        val builder = android.security.keystore.KeyGenParameterSpec.Builder(
            HardwareKeystoreVault.BIOMETRIC_KEY_ALIAS,
            android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or android.security.keystore.KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(256)
            .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, android.security.keystore.KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        gen.init(builder.build())
        return gen.generateKey()
    }

    private fun isBiometricAvailable(): Boolean = try {
        val mgr = BiometricManager.from(this)
        mgr.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
    } catch (_: Exception) {
        false
    }

    private fun tryCredentialManagerPasskeyEnroll(pinToSeal: String, vault: HardwareKeystoreVault, onResult: (Boolean) -> Unit): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return false
        return try {
            val mgr = CredentialManager.create(this)
            val rnd = java.security.SecureRandom()
            val chal = ByteArray(32).also(rnd::nextBytes)
            val uid = ByteArray(16).also(rnd::nextBytes)
            val b64 = { b: ByteArray ->
                android.util.Base64.encodeToString(b, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
            }
            val json = OnboardingV2Helpers.buildPasskeyCreateJson(
                rpId = "sionhub.com",
                handle = controller.state.value.handle,
                displayName = controller.state.value.displayName,
                challengeB64Url = b64(chal),
                userIdB64Url = b64(uid)
            )
            val req = CreatePublicKeyCredentialRequest(json)
            mainScope.launch {
                try {
                    mgr.createCredential(this@MainActivity, req)
                    vault.putBoolean("passkey_1p_enrolled", true)
                    promptBiometricEnrollLocal(vault, pinToSeal, onResult)
                } catch (_: Exception) {
                    // Fallback gracefully to device BiometricPrompt (user may cancel 1Password or prefer local sensor)
                    promptBiometricEnrollLocal(vault, pinToSeal, onResult)
                }
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun promptBiometricEnroll(vault: HardwareKeystoreVault, pinToSeal: String, onResult: (Boolean) -> Unit) {
        if (tryCredentialManagerPasskeyEnroll(pinToSeal, vault, onResult)) return
        promptBiometricEnrollLocal(vault, pinToSeal, onResult)
    }

    private fun promptBiometricEnrollLocal(vault: HardwareKeystoreVault, pinToSeal: String, onResult: (Boolean) -> Unit) {
        runOnUiThread {
            if (!isBiometricAvailable() || pinToSeal.length < 4) {
                onResult(false)
                return@runOnUiThread
            }
            try {
                val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, ensureBiometricKey())
                val executor = ContextCompat.getMainExecutor(this)
                val prompt = BiometricPrompt(
                    this,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            val c = result.cryptoObject?.cipher ?: run { onResult(false); return }
                            try {
                                val ct = c.doFinal(pinToSeal.toByteArray(Charsets.UTF_8))
                                val ivB64 = android.util.Base64.encodeToString(c.iv, android.util.Base64.NO_WRAP)
                                val ctB64 = android.util.Base64.encodeToString(ct, android.util.Base64.NO_WRAP)
                                onResult(vault.putSealedSecret("biometric_sealed_pin", "$ivB64:$ctB64"))
                            } catch (_: Exception) {
                                onResult(false)
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            onResult(false)
                        }
                    }
                )
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Turn On Fingerprint Unlock")
                    .setSubtitle("Confirm once to protect your Account PIN")
                    .setNegativeButtonText("Skip for now")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build()
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            } catch (_: Exception) {
                onResult(false)
            }
        }
    }

    private fun promptBiometricUnlock(vault: HardwareKeystoreVault, onPinDecrypted: (String?) -> Unit) {
        runOnUiThread {
            if (!isBiometricAvailable()) {
                onPinDecrypted(null)
                return@runOnUiThread
            }
            val blob = vault.getUnsealedSecret("biometric_sealed_pin") ?: run {
                onPinDecrypted(null)
                return@runOnUiThread
            }
            val parts = blob.split(':', limit = 2)
            if (parts.size != 2) {
                onPinDecrypted(null)
                return@runOnUiThread
            }
            try {
                val iv = android.util.Base64.decode(parts[0], android.util.Base64.NO_WRAP)
                val ct = android.util.Base64.decode(parts[1], android.util.Base64.NO_WRAP)
                val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    javax.crypto.Cipher.DECRYPT_MODE,
                    ensureBiometricKey(),
                    javax.crypto.spec.GCMParameterSpec(128, iv)
                )
                val executor = ContextCompat.getMainExecutor(this)
                val prompt = BiometricPrompt(
                    this,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            val c = result.cryptoObject?.cipher ?: run { onPinDecrypted(null); return }
                            try {
                                val pin = String(c.doFinal(ct), Charsets.UTF_8)
                                onPinDecrypted(pin)
                            } catch (_: Exception) {
                                onPinDecrypted(null)
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            onPinDecrypted(null)
                        }
                    }
                )
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Unlock SiON")
                    .setSubtitle("Verify your fingerprint to continue")
                    .setNegativeButtonText("Use PIN instead")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build()
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            } catch (_: Exception) {
                onPinDecrypted(null)
            }
        }
    }

    private fun isEdgeGalleryInstalled(): Boolean = try {
        packageManager.getLaunchIntentForPackage(EDGE_GALLERY_PKG) != null
    } catch (_: Exception) {
        false
    }

    private fun openOrGetEdgeGallery() {
        try {
            val launch = packageManager.getLaunchIntentForPackage(EDGE_GALLERY_PKG)
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                startActivity(launch)
            } else {
                val view = Intent(Intent.ACTION_VIEW, Uri.parse(EDGE_GALLERY_PLAY_URL)).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivity(view)
            }
        } catch (_: Exception) {
            // No handler available on device; fail safely without crashing.
        }
    }

    private fun readDiskTierLabel(): String = try {
        val stat = StatFs(filesDir.path)
        val totalBytes = stat.totalBytes.coerceAtLeast(1L)
        val freeBytes = stat.availableBytes.coerceAtLeast(0L)
        val freeGb = freeBytes / (1024L * 1024L * 1024L)
        val freePct = ((freeBytes * 100L) / totalBytes).toInt()
        when {
            freeGb >= STORAGE_TIER_MIN_FREE_GB && freePct >= MIN_FREE_DISK_PCT ->
                "Storage Node (${freeGb} GB free / ${freePct}%)"
            freeGb < MIN_FREE_DISK_GB || freePct < MIN_FREE_DISK_PCT ->
                "Relay/Micro-Task (${freeGb} GB free / ${freePct}% — storage cache paused)"
            else ->
                "Relay/Micro-Task (${freeGb} GB free / ${freePct}%)"
        }
    } catch (_: Exception) {
        "Relay/Micro-Task (disk stats unavailable)"
    }

    private val cameraLauncher = registerForActivityResult(
        ActivityResultContracts.TakePicturePreview()
    ) { bitmap ->
        val cb = pendingPhotoCallback
        pendingPhotoCallback = null
        if (bitmap != null && cb != null) {
            ioScope.launch {
                val att = buildPhotoAttachment(bitmap, "Camera photo (${bitmap.width}×${bitmap.height})")
                mainScope.launch { cb(att) }
            }
        }
    }

    private val galleryLauncher = registerForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        val cb = pendingPhotoCallback
        pendingPhotoCallback = null
        if (uri != null && cb != null) {
            ioScope.launch {
                val bmp = decodeBoundedGalleryBitmap(uri)
                if (bmp != null) {
                    val att = buildPhotoAttachment(bmp, "Gallery photo ready", recycleSource = true)
                    mainScope.launch { cb(att) }
                }
            }
        }
    }

    private val cameraPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) cameraLauncher.launch(null)
    }

    private val micPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        val cb = pendingVoiceCallback
        pendingVoiceCallback = null
        if (granted && cb != null) {
            startVoiceRecording(cb)
        } else {
            cb?.invoke("Microphone permission denied")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        hostVm = ViewModelProvider(this)[SionHorizonHostViewModel::class.java]
        val vault = hostVm.vault
        irohController = hostVm.irohController
        networkClient = hostVm.networkClient
        controller = hostVm.controller
        val appCtx = applicationContext
        controller.onDuressWipeHook = {
            stopAndDeleteActiveRecorder()
            org.nostrcivic.mobile.ui.screens.BlossomBitmapCache.clear()
            runCatching { appCtx.stopService(Intent(appCtx, CivicMicroRelayForegroundService::class.java)) }
            runCatching { irohController.dispatchAppBackgrounded() }
            AlertSyncController.cancelAll(appCtx)
            AlertPreferencesStore.wipeSync(appCtx)
            OemReliabilityWizard.wipeSync(appCtx)
            AndroidCaptureKeystoreBackend.purgeCaptureKeys()
            runCatching { File(appCtx.filesDir, "civic_blossom_ring").deleteRecursively() }
            runCatching { appCtx.cacheDir.listFiles()?.forEach { it.deleteRecursively() } }
        }
        controller.onSignOutHook = {
            org.nostrcivic.mobile.ui.screens.BlossomBitmapCache.clear()
            AlertPreferencesStore.wipeSync(appCtx)
            runCatching { appCtx.cacheDir.listFiles()?.forEach { it.deleteRecursively() } }
        }
        controller.onClearUiCachesHook = {
            org.nostrcivic.mobile.ui.screens.BlossomBitmapCache.clear()
        }

        val edgeGalleryInstalled = isEdgeGalleryInstalled()
        val diskTierLabel = readDiskTierLabel()
        val biometricAvailable = isBiometricAvailable()

        intent?.dataString?.let { controller.openDeepLinkUri(it) }

        setContent {
            HorizonApp(
                controller = controller,
                diskTierLabel = diskTierLabel,
                edgeGalleryInstalled = edgeGalleryInstalled,
                biometricAvailable = biometricAvailable,
                onBiometricEnroll = { pinToSeal, cb ->
                    promptBiometricEnroll(vault, pinToSeal, cb)
                },
                onBiometricUnlock = { cb ->
                    promptBiometricUnlock(vault, cb)
                },
                onPrivateGoogleClick = {
                    controller.startPrivateGoogleSignIn { authUrl ->
                        runOnUiThread {
                            runCatching {
                                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(authUrl)))
                            }.onFailure {
                                controller.showStatusToast("Could not open browser for Google Sign-In.")
                            }
                        }
                    }
                },
                onOpenOrGetEdgeGallery = { openOrGetEdgeGallery() },
                onTakeCameraPhoto = { cb ->
                    pendingPhotoCallback = cb
                    if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                        cameraLauncher.launch(null)
                    } else {
                        cameraPermLauncher.launch(Manifest.permission.CAMERA)
                    }
                },
                onPickGalleryPhoto = { cb ->
                    pendingPhotoCallback = cb
                    galleryLauncher.launch("image/*")
                },
                onToggleVoiceRecord = { start, cb ->
                    if (start) {
                        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                            pendingVoiceCallback = null
                            startVoiceRecording(cb)
                        } else {
                            pendingVoiceCallback = cb
                            micPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                        }
                    } else {
                        pendingVoiceCallback = null
                        stopVoiceRecording(cb)
                    }
                }
            )
        }
    }

    private fun decodeBoundedGalleryBitmap(uri: Uri): Bitmap? {
        return try {
            val bytes = contentResolver.openInputStream(uri)?.use { stream ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = stream.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > MAX_GALLERY_BYTES) return null
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            } ?: return null
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
            var sample = 1
            while ((bounds.outWidth / sample) > 2048 || (bounds.outHeight / sample) > 2048) {
                sample *= 2
            }
            val opts = BitmapFactory.Options().apply { inSampleSize = sample }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
        } catch (_: Exception) {
            null
        }
    }

    private fun buildPhotoAttachment(bmp: Bitmap, label: String, recycleSource: Boolean = false): PhotoAttachment {
        val jpegOut = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.JPEG, 75, jpegOut)
        val jpegBytes = jpegOut.toByteArray()
        val scaled = Bitmap.createScaledBitmap(bmp, PREVIEW_W, PREVIEW_H, true)
        val rgb = ByteArray(PREVIEW_W * PREVIEW_H * 3)
        val pixels = IntArray(PREVIEW_W * PREVIEW_H)
        scaled.getPixels(pixels, 0, PREVIEW_W, 0, 0, PREVIEW_W, PREVIEW_H)
        for (i in pixels.indices) {
            val c = pixels[i]
            rgb[i * 3] = ((c shr 16) and 0xFF).toByte()
            rgb[i * 3 + 1] = ((c shr 8) and 0xFF).toByte()
            rgb[i * 3 + 2] = (c and 0xFF).toByte()
        }
        if (scaled !== bmp) scaled.recycle()
        if (recycleSource) bmp.recycle()
        return PhotoAttachment(
            note = "$label (${jpegBytes.size / 1024} KB)",
            jpegBytes = jpegBytes,
            rgbWidth = PREVIEW_W,
            rgbHeight = PREVIEW_H,
            rgbPreviewBytes = rgb
        )
    }

    internal data class VoiceCodecSpec(
        val extension: String,
        val outputFormat: Int,
        val audioEncoder: Int,
        val bitRateBps: Int,
        val sampleRateHz: Int,
        val channels: Int
    )

    private fun tryStartRecorder(spec: VoiceCodecSpec): Boolean {
        val outFile = try {
            File.createTempFile("sion_voice_", spec.extension, cacheDir)
        } catch (_: Exception) {
            return false
        }
        var recorder: MediaRecorder? = null
        return try {
            recorder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                MediaRecorder(this)
            } else {
                @Suppress("DEPRECATION")
                MediaRecorder()
            }
            recorder.apply {
                setAudioSource(MediaRecorder.AudioSource.MIC)
                setOutputFormat(spec.outputFormat)
                setAudioEncoder(spec.audioEncoder)
                setAudioChannels(spec.channels)
                setAudioSamplingRate(spec.sampleRateHz)
                setAudioEncodingBitRate(spec.bitRateBps)
                setMaxDuration(VOICE_MAX_DURATION_MS)
                setOutputFile(outFile.absolutePath)
                prepare()
                start()
            }
            activeAudioFile = outFile
            activeRecorder = recorder
            true
        } catch (_: Exception) {
            try { recorder?.release() } catch (_: Exception) {}
            outFile.delete()
            false
        }
    }

    @Synchronized
    private fun startVoiceRecording(cb: (String) -> Unit) {
        stopAndDeleteActiveRecorder()
        val primary = selectVoiceCodec(Build.VERSION.SDK_INT, preferOpus = true)
        if (tryStartRecorder(primary)) return
        if (primary.outputFormat != MediaRecorder.OutputFormat.MPEG_4) {
            val fallback = selectVoiceCodec(Build.VERSION.SDK_INT, preferOpus = false)
            if (tryStartRecorder(fallback)) return
        }
        cb("Voice recorder unavailable on this device")
    }

    @Synchronized
    private fun stopVoiceRecording(cb: (String) -> Unit) {
        val recorder = activeRecorder
        val audioFile = activeAudioFile
        activeRecorder = null
        activeAudioFile = null
        try {
            if (recorder == null) {
                cb("Voice clip discarded (not recording)")
                return
            }
            recorder.stop()
            val kb = ((audioFile?.length() ?: 0L) / 1024L).coerceAtLeast(1L)
            cb("Voice clip attached (${kb} KB)")
        } catch (_: Exception) {
            cb("Voice clip discarded (too short)")
        } finally {
            try { recorder?.release() } catch (_: Exception) {}
            audioFile?.delete()
        }
    }

    @Synchronized
    private fun stopAndDeleteActiveRecorder() {
        try { activeRecorder?.stop() } catch (_: Exception) {}
        try { activeRecorder?.release() } catch (_: Exception) {}
        activeRecorder = null
        activeAudioFile?.delete()
        activeAudioFile = null
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (::controller.isInitialized) {
            intent.dataString?.let { controller.openDeepLinkUri(it) }
        }
    }

    override fun onStart() {
        super.onStart()
        if (::irohController.isInitialized) {
            irohController.dispatchAppForegrounded()
        }
    }

    override fun onResume() {
        super.onResume()
        if (::controller.isInitialized) {
            controller.checkInactivityAutoLock()
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        if (::controller.isInitialized) {
            controller.recordUserActivity()
        }
    }

    override fun onStop() {
        if (::irohController.isInitialized) {
            irohController.dispatchAppBackgrounded()
        }
        super.onStop()
    }

    override fun onDestroy() {
        stopAndDeleteActiveRecorder()
        if (::controller.isInitialized && !isChangingConfigurations) {
            controller.onDuressWipeHook = {}
            controller.onSignOutHook = {}
            controller.onClearUiCachesHook = {}
        }
        mainScope.cancel()
        ioScope.cancel()
        super.onDestroy()
    }
}
