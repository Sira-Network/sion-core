package org.nostrcivic.mobile.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.nostrcivic.mobile.security.QrPairingCodec
import org.nostrcivic.mobile.security.QrScanResult
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Pure FOSS CameraX + ZXing QR Scanner dialog (zero Google MLKit / Play Services).
 * Accepts strictly validated `sion-pair://` and `bunker://` URIs via `QrPairingCodec`.
 */
@Composable
fun QrScannerDialog(
    onScanned: (QrScanResult) -> Unit,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var statusMsg by remember { mutableStateOf("Point your camera at the SiON QR code.") }
    var manualUri by remember { mutableStateOf("") }
    val delivered = remember { AtomicBoolean(false) }

    val reader = remember {
        MultiFormatReader().apply {
            setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)))
        }
    }

    val permLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
        if (!granted) {
            statusMsg = "Camera permission declined — pick a QR photo or paste the link below."
        }
    }

    val scope = rememberCoroutineScope()
    val cameraProviderRef = remember { AtomicReference<ProcessCameraProvider?>(null) }

    val photoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val outcome = withContext(Dispatchers.Default) {
                try {
                    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                    context.contentResolver.openInputStream(uri)?.use {
                        BitmapFactory.decodeStream(it, null, bounds)
                    }
                    var sample = 1
                    while (bounds.outWidth / sample > 1024 || bounds.outHeight / sample > 1024) {
                        sample *= 2
                    }
                    val bmp = context.contentResolver.openInputStream(uri)?.use {
                        BitmapFactory.decodeStream(it, null, BitmapFactory.Options().apply { inSampleSize = sample })
                    } ?: return@withContext Result.failure<QrScanResult>(IllegalStateException("Could not open that image."))
                    try {
                        val w = bmp.width
                        val h = bmp.height
                        val pixels = IntArray(w * h)
                        bmp.getPixels(pixels, 0, w, 0, 0, w, h)
                        val src = RGBLuminanceSource(w, h, pixels)
                        val photoReader = MultiFormatReader().apply {
                            setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)))
                        }
                        val raw = runCatching { photoReader.decodeWithState(BinaryBitmap(HybridBinarizer(src))).text }.getOrNull()
                        photoReader.reset()
                        if (raw.isNullOrBlank()) {
                            Result.success(QrScanResult.Invalid("No QR code found in that image — try a clearer screenshot."))
                        } else {
                            Result.success(QrPairingCodec.parseQrPayload(raw))
                        }
                    } finally {
                        bmp.recycle()
                    }
                } catch (e: Exception) {
                    Result.failure(e)
                }
            }
            outcome.onSuccess { parsed ->
                if (parsed is QrScanResult.Invalid) statusMsg = parsed.error else onScanned(parsed)
            }.onFailure { err ->
                statusMsg = "Could not scan photo: ${err.message}"
            }
        }
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            permLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    val analyzerExecutor = remember { Executors.newSingleThreadExecutor() }
    DisposableEffect(Unit) {
        onDispose {
            cameraProviderRef.getAndSet(null)?.unbindAll()
            analyzerExecutor.shutdown()
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Scan QR Code") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (hasCameraPermission) {
                    AndroidView(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(220.dp)
                            .clip(RoundedCornerShape(14.dp)),
                        factory = { ctx ->
                            val previewView = PreviewView(ctx)
                            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                            cameraProviderFuture.addListener({
                                val provider = cameraProviderFuture.get()
                                cameraProviderRef.set(provider)
                                val preview = Preview.Builder().build().also {
                                    it.setSurfaceProvider(previewView.surfaceProvider)
                                }
                                val analysis = ImageAnalysis.Builder()
                                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                    .build()
                                    .also { ia ->
                                        ia.setAnalyzer(analyzerExecutor) { imageProxy ->
                                            decodeImageProxy(imageProxy, reader)?.let { raw ->
                                                if (delivered.get()) return@let
                                                val parsed = QrPairingCodec.parseQrPayload(raw)
                                                if (parsed is QrScanResult.Invalid) {
                                                    ContextCompat.getMainExecutor(ctx).execute {
                                                        statusMsg = parsed.error
                                                    }
                                                } else if (delivered.compareAndSet(false, true)) {
                                                    ContextCompat.getMainExecutor(ctx).execute {
                                                        onScanned(parsed)
                                                    }
                                                }
                                            }
                                            imageProxy.close()
                                        }
                                    }
                                try {
                                    provider.unbindAll()
                                    provider.bindToLifecycle(
                                        lifecycleOwner,
                                        CameraSelector.DEFAULT_BACK_CAMERA,
                                        preview,
                                        analysis
                                    )
                                } catch (e: Exception) {
                                    statusMsg = "Camera unavailable — paste the link below."
                                }
                            }, ContextCompat.getMainExecutor(ctx))
                            previewView
                        }
                    )
                }
                Text(statusMsg, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { photoPickerLauncher.launch("image/*") }, modifier = Modifier.weight(1f)) {
                        Text("Pick QR Photo")
                    }
                    if (!hasCameraPermission) {
                        OutlinedButton(onClick = { permLauncher.launch(Manifest.permission.CAMERA) }, modifier = Modifier.weight(1f)) {
                            Text("Enable Camera")
                        }
                    }
                }
                OutlinedTextField(
                    value = manualUri,
                    onValueChange = { manualUri = it },
                    label = { Text("Or paste sion-pair:// or bunker:// link") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        val parsed = QrPairingCodec.parseQrPayload(manualUri)
                        if (parsed is QrScanResult.Invalid) {
                            statusMsg = parsed.error
                        } else {
                            onScanned(parsed)
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Use Pasted Link", color = Color.White) }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}

private fun decodeImageProxy(image: ImageProxy, reader: MultiFormatReader): String? {
    val plane = image.planes.firstOrNull() ?: return null
    val buffer = plane.buffer
    val data = ByteArray(buffer.remaining())
    buffer.get(data)
    return try {
        val source = PlanarYUVLuminanceSource(
            data,
            plane.rowStride,
            image.height,
            0,
            0,
            image.width.coerceAtMost(plane.rowStride),
            image.height,
            false
        )
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        reader.decodeWithState(bitmap).text
    } catch (_: Exception) {
        null
    } finally {
        reader.reset()
    }
}
