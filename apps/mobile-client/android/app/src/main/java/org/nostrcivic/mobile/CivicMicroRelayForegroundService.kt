package org.nostrcivic.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Debug
import android.os.IBinder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.nostrcivic.core.bridge.CivicCoreBridge

/**
 * Opt-in Android Foreground Service running the user-governed Smartphone Micro-Relay
 * (`NodeRole::WARD_CACHE`, `FROSTR_GUARDIAN`, `BLOSSOM_MIRROR`, `CVM_AI_WORKER`, `BLE_MESH_MULE`).
 *
 * Samples OS battery %, charging status, tenths-Celsius thermal sensor, metered/unmetered
 * network state, and resident memory every 30 seconds and enforces `< 100 ms` pause/resume
 * via `CivicCoreBridge.onForegroundTelemetryTick`.
 */
class CivicMicroRelayForegroundService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var loopJob: Job? = null
    private lateinit var bridge: CivicCoreBridge

    override fun onCreate() {
        super.onCreate()
        bridge = CivicCoreBridge("IN-KA-BLR-W148", "tdr1v9q", 2048u)
        startForeground(NOTIFICATION_ID, buildStatusNotification("Initializing hardware governor..."))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP_NODE) {
            stopSelf()
            return START_NOT_STICKY
        }
        startGovernorLoopIfNeeded()
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onTimeout(startId: Int, fgsType: Int) {
        // Android 15 (API 35+) 6-hour dataSync FGS budget reached: demote cleanly to prevent ANR
        loopJob?.cancel()
        stopForeground(STOP_FOREGROUND_DETACH)
        stopSelf(startId)
    }

    override fun onDestroy() {
        loopJob?.cancel()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startGovernorLoopIfNeeded() {
        if (loopJob?.isActive == true) return
        loopJob = serviceScope.launch {
            while (isActive) {
                val (batteryPct, isCharging, thermalTenthsC) = readBatteryAndThermalTelemetry()
                val radioMode = readRadioLinkMode()
                val ramUsedMb = readProcessResidentRamMb()
                val storageUsedMb = readVaultDirectoryUsedMb()

                val outcome = bridge.onForegroundTelemetryTick(
                    batteryPct = batteryPct.toUByte(),
                    isCharging = isCharging,
                    thermalTenthsC = thermalTenthsC.toUShort(),
                    ramUsedMb = ramUsedMb.toUInt(),
                    storageUsedMb = storageUsedMb.toUInt(),
                    radioLinkMode = radioMode
                )

                val summary = if (outcome.pausedByGovernor) {
                    "Paused by Governor (${thermalTenthsC / 10.0}°C, $batteryPct%)"
                } else {
                    "Active Stage ${outcome.activeTransportStage} • Roles 0x${outcome.admittedRolesMask.toString(16)}"
                }
                updateNotification(summary)
                delay(30_000L)
            }
        }
    }

    private fun readBatteryAndThermalTelemetry(): Triple<Int, Boolean, Int> {
        val intent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = intent?.getIntExtra(BatteryManager.EXTRA_LEVEL, 50) ?: 50
        val scale = (intent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100).coerceAtLeast(1)
        val pct = ((level * 100) / scale).coerceIn(0, 100)

        val status = intent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL

        // Android BatteryManager.EXTRA_TEMPERATURE is natively reported in tenths of degrees Celsius!
        val tenthsC = (intent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 330) ?: 330)
            .coerceIn(150, 600)
        return Triple(pct, charging, tenthsC)
    }

    private fun readRadioLinkMode(): String {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return "offline"
        val net = cm.activeNetwork ?: return "offline"
        val caps = cm.getNetworkCapabilities(net) ?: return "offline"
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            return "offline"
        }
        return if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) {
            "wifi"
        } else {
            "cellular"
        }
    }

    private fun readProcessResidentRamMb(): Int {
        val pssKb = Debug.getPss()
        return (pssKb / 1024L).toInt().coerceAtLeast(16)
    }

    private fun readVaultDirectoryUsedMb(): Int {
        val dir = filesDir.resolve("civic_blossom_ring")
        if (!dir.exists()) return 1
        val bytes = dir.walkTopDown().filter { it.isFile }.sumOf { it.length() }
        return (bytes / (1024L * 1024L)).toInt().coerceAtLeast(1)
    }

    private fun buildStatusNotification(statusLine: String): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Civic Micro-Relay Node",
            NotificationManager.IMPORTANCE_LOW
        )
        nm.createNotificationChannel(channel)
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Civic Ward Node")
            .setContentText(statusLine)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(statusLine: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildStatusNotification(statusLine))
    }

    companion object {
        private const val CHANNEL_ID = "civic_micro_relay_channel"
        private const val NOTIFICATION_ID = 30166
        const val ACTION_STOP_NODE = "org.nostrcivic.mobile.ACTION_STOP_NODE"
    }
}
