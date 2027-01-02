package org.nostrcivic.mobile.alerts

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import org.json.JSONObject
import org.nostrcivic.mobile.MainActivity
import java.security.MessageDigest
import java.security.SecureRandom

enum class WakeTickKind(val wireName: String) {
    SYNC_TICK("sync_tick"),
    WARD_ALERT("ward_alert"),
    CITY_BREAKING("city_breaking"),
    DM_TICK("dm_tick");

    companion object {
        fun fromWire(raw: String): WakeTickKind? = entries.firstOrNull { it.wireName == raw }
    }
}

enum class AlertScope(val label: String) {
    MY_WARD("My Ward"),
    FOLLOWED_WARDS("Other Followed Wards"),
    MY_CITY("My City"),
    MY_STATE("My State")
}

enum class AlertUrgency(val label: String) {
    EMERGENCIES_ONLY("Emergencies Only"),
    IMPORTANT_CIVIC("Important Civic Updates"),
    OFF("Off")
}

/**
 * Compiler-enforced zero-leakage opaque wake tick (`SION-SPEC-04`).
 * Contains ONLY tick kind, coarse bucket ID, and monotonic epoch integer.
 */
data class OpaqueWakeTick(
    val t: WakeTickKind,
    val b: String,
    val e: Long
)

data class AlertPreferences(
    val scope: AlertScope = AlertScope.MY_CITY,
    val urgency: AlertUrgency = AlertUrgency.IMPORTANT_CIVIC,
    val quietHoursEnabled: Boolean = true,
    val quietStartIstMin: Int = 22 * 60 + 30,
    val quietEndIstMin: Int = 6 * 60 + 30,
    val allowLifeSafetyInQuietHours: Boolean = true
)

object AlertPreferencesStore {
    private const val PREFS_NAME = "sion_alert_prefs_v1"
    private const val KEY_SCOPE = "scope"
    private const val KEY_URGENCY = "urgency"
    private const val KEY_QUIET = "quiet_hours"
    private const val KEY_ALLOW_SAFETY = "allow_safety_quiet"
    private const val KEY_UP_TOKEN = "unified_push_token"
    private const val KEY_UP_PENDING_TOKEN = "unified_push_pending_token"
    private val secureRandom = SecureRandom()

    fun load(context: Context): AlertPreferences {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val scope = prefs.getString(KEY_SCOPE, null)
            ?.let { raw -> AlertScope.entries.firstOrNull { it.name == raw } }
            ?: AlertScope.MY_CITY
        val urgency = prefs.getString(KEY_URGENCY, null)
            ?.let { raw -> AlertUrgency.entries.firstOrNull { it.name == raw } }
            ?: AlertUrgency.IMPORTANT_CIVIC
        return AlertPreferences(
            scope = scope,
            urgency = urgency,
            quietHoursEnabled = prefs.getBoolean(KEY_QUIET, true),
            allowLifeSafetyInQuietHours = prefs.getBoolean(KEY_ALLOW_SAFETY, true)
        )
    }

    fun save(context: Context, value: AlertPreferences) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_SCOPE, value.scope.name)
            .putString(KEY_URGENCY, value.urgency.name)
            .putBoolean(KEY_QUIET, value.quietHoursEnabled)
            .putBoolean(KEY_ALLOW_SAFETY, value.allowLifeSafetyInQuietHours)
            .apply()
    }

    fun loadUnifiedPushToken(context: Context): String? =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_UP_TOKEN, null)
            ?.takeIf { it.isNotBlank() }

    /**
     * Generates a single-use 128-bit pending registration token before sending a UnifiedPush
     * register request so unsolicited `NEW_ENDPOINT` broadcasts can never hijack the binding.
     */
    fun beginPendingUnifiedPushRegistration(context: Context): String {
        val bytes = ByteArray(16)
        secureRandom.nextBytes(bytes)
        val hex = bytes.joinToString("") { "%02x".format(it) }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_UP_PENDING_TOKEN, hex)
            .apply()
        return hex
    }

    /**
     * Consumes the app-initiated pending registration token in constant time and promotes it
     * to the bound token. Refuses unsolicited broadcasts or mismatches fail-closed.
     */
    fun consumePendingUnifiedPushToken(context: Context, suppliedToken: String?, endpoint: String?): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val pending = prefs.getString(KEY_UP_PENDING_TOKEN, null)
        if (!AlertSyncController.canAcceptNewEndpoint(pending, suppliedToken, endpoint)) {
            return false
        }
        prefs.edit()
            .putString(KEY_UP_TOKEN, suppliedToken!!.trim())
            .remove(KEY_UP_PENDING_TOKEN)
            .apply()
        return true
    }

    fun clearUnifiedPushToken(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_UP_TOKEN)
            .remove(KEY_UP_PENDING_TOKEN)
            .apply()
    }

    fun wipe(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .clear()
            .apply()
    }

    fun wipeSync(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .clear()
            .commit()
    }
}

object AlertSyncController {
    const val CHANNEL_URGENT_INCIDENT = "sion_urgent_incident"
    const val CHANNEL_CITY_BREAKING = "sion_city_breaking"
    const val CHANNEL_FEED_DIGEST = "sion_feed_digest"
    const val CHANNEL_DIRECT_MESSAGE = "sion_direct_message"

    const val JOB_ID_PERIODIC_SYNC = 23084
    const val PERIODIC_SYNC_INTERVAL_MS = 20L * 60L * 1000L
    const val MAX_WAKE_PAYLOAD_BYTES = 512
    private const val IST_OFFSET_MINUTES = 5 * 60 + 30
    private val COARSE_BUCKET_REGEX = Regex("^[A-Z]{2}-[A-Z]{2,4}-[A-Z]{2,6}$")

    /**
     * Strict gate for UnifiedPush `NEW_ENDPOINT`: requires a matching app-initiated pending token
     * and a valid bounded HTTPS endpoint so local apps cannot hijack the bound token.
     */
    fun canAcceptNewEndpoint(pendingToken: String?, suppliedToken: String?, endpoint: String?): Boolean {
        if (pendingToken.isNullOrBlank() || suppliedToken.isNullOrBlank()) return false
        if (suppliedToken.length > 128) return false
        val ep = endpoint?.trim().orEmpty()
        if (!ep.startsWith("https://") || ep.length > 2048) return false
        return matchesBoundToken(pendingToken, suppliedToken)
    }

    /**
     * Constant-time token match helper used by UnifiedPush receiver to reject spoofed broadcasts.
     */
    fun matchesBoundToken(expected: String?, supplied: String?): Boolean {
        if (expected.isNullOrBlank() || supplied.isNullOrBlank()) return false
        return MessageDigest.isEqual(expected.toByteArray(Charsets.UTF_8), supplied.toByteArray(Charsets.UTF_8))
    }

    /**
     * Strictly parses ONLY `{ "t", "b", "e" }` and discards any injected `title`, `body`, `text`,
     * `content`, or `url` fields (`SION-SPEC-04 §6` zero-trust wake rule).
     * Rejects non-integer `e` values (String, Double, Boolean) to avoid `optLong` coercion.
     */
    fun parseOpaqueWakeTick(rawJson: String): OpaqueWakeTick? {
        if (rawJson.length > MAX_WAKE_PAYLOAD_BYTES) return null
        return try {
            val obj = JSONObject(rawJson)
            val tRaw = obj.optString("t", "")
            val bRaw = obj.optString("b", "").trim()
            if (!obj.has("e")) return null
            val eAny = obj.get("e")
            val eRaw = when (eAny) {
                is Int -> eAny.toLong()
                is Long -> eAny
                else -> return null
            }
            val kind = WakeTickKind.fromWire(tRaw) ?: return null
            if (!COARSE_BUCKET_REGEX.matches(bRaw) || bRaw.contains("WARD") || bRaw.startsWith("NPUB1")) {
                return null
            }
            if (eRaw < 0L) return null
            OpaqueWakeTick(t = kind, b = bRaw, e = eRaw)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Strips ASCII control chars, bidi overrides, and enforces strict display length.
     */
    fun sanitizeNotificationText(raw: String, maxLen: Int = 120): String {
        val cleaned = buildString(raw.length.coerceAtMost(maxLen)) {
            for (ch in raw) {
                val code = ch.code
                val isCtrl = code in 0x00..0x1F || code == 0x7F
                val isBidi = code in 0x202A..0x202E || code in 0x2066..0x2069 || code == 0x200E || code == 0x200F
                if (!isCtrl && !isBidi) {
                    append(ch)
                    if (length >= maxLen) break
                }
            }
        }
        return cleaned.trim()
    }

    /**
     * Deterministically checks whether `utcMillis` falls inside configured IST (`UTC+5:30`) Quiet Hours.
     * Supports overnight ranges like `22:30 -> 06:30 IST`.
     */
    fun isInQuietHoursIst(utcMillis: Long, prefs: AlertPreferences): Boolean {
        if (!prefs.quietHoursEnabled) return false
        val totalMinutesUtc = Math.floorDiv(utcMillis, 60_000L)
        val istMinuteOfDay = Math.floorMod(totalMinutesUtc + IST_OFFSET_MINUTES, 1440L).toInt()
        val start = prefs.quietStartIstMin.coerceIn(0, 1439)
        val end = prefs.quietEndIstMin.coerceIn(0, 1439)
        return if (start <= end) {
            istMinuteOfDay in start until end
        } else {
            istMinuteOfDay >= start || istMinuteOfDay < end
        }
    }

    fun shouldNotifyForTick(
        tick: OpaqueWakeTick,
        prefs: AlertPreferences,
        utcMillis: Long
    ): Boolean {
        if (prefs.urgency == AlertUrgency.OFF) return false
        if (tick.t == WakeTickKind.SYNC_TICK) return false
        if (prefs.scope == AlertScope.MY_WARD && tick.t == WakeTickKind.CITY_BREAKING) {
            return false
        }
        if (prefs.urgency == AlertUrgency.EMERGENCIES_ONLY && tick.t != WakeTickKind.WARD_ALERT) {
            return false
        }
        if (isInQuietHoursIst(utcMillis, prefs)) {
            return tick.t == WakeTickKind.WARD_ALERT && prefs.allowLifeSafetyInQuietHours
        }
        return true
    }

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channels = listOf(
            NotificationChannel(CHANNEL_URGENT_INCIDENT, "Urgent Ward Alerts", NotificationManager.IMPORTANCE_HIGH),
            NotificationChannel(CHANNEL_CITY_BREAKING, "City Breaking Updates", NotificationManager.IMPORTANCE_DEFAULT),
            NotificationChannel(CHANNEL_FEED_DIGEST, "Feed Sync Digest", NotificationManager.IMPORTANCE_LOW),
            NotificationChannel(CHANNEL_DIRECT_MESSAGE, "Private Messages", NotificationManager.IMPORTANCE_DEFAULT)
        )
        channels.forEach { nm.createNotificationChannel(it) }
    }

    fun schedulePeriodicSync(context: Context): Boolean {
        val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return false
        val info = JobInfo.Builder(
            JOB_ID_PERIODIC_SYNC,
            ComponentName(context, AlertSyncJobService::class.java)
        )
            .setPeriodic(PERIODIC_SYNC_INTERVAL_MS)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setRequiresBatteryNotLow(true)
            .setPersisted(false)
            .build()
        return scheduler.schedule(info) == JobScheduler.RESULT_SUCCESS
    }

    fun cancelAll(context: Context) {
        val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
        runCatching { scheduler.cancel(JOB_ID_PERIODIC_SYNC) }
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        runCatching { nm?.cancelAll() }
    }

    fun dispatchParsedTick(
        context: Context,
        tick: OpaqueWakeTick,
        prefs: AlertPreferences = AlertPreferencesStore.load(context)
    ): Boolean {
        if (!shouldNotifyForTick(tick, prefs, System.currentTimeMillis())) return false
        ensureChannels(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return false
        val channelId = when (tick.t) {
            WakeTickKind.WARD_ALERT -> CHANNEL_URGENT_INCIDENT
            WakeTickKind.CITY_BREAKING -> CHANNEL_CITY_BREAKING
            WakeTickKind.DM_TICK -> CHANNEL_DIRECT_MESSAGE
            WakeTickKind.SYNC_TICK -> CHANNEL_FEED_DIGEST
        }
        val title = sanitizeNotificationText(
            when (tick.t) {
                WakeTickKind.WARD_ALERT -> "Urgent update in your area"
                WakeTickKind.CITY_BREAKING -> "Breaking civic update"
                WakeTickKind.DM_TICK -> "New private message"
                WakeTickKind.SYNC_TICK -> "Feed updated"
            }
        )
        val body = sanitizeNotificationText("Tap to open SiON and verify signed details.")
        val launchIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val reqCode = (tick.e and 0x7fff_ffffL).toInt()
        val pi = PendingIntent.getActivity(
            context,
            reqCode,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            android.app.Notification.Builder(context, channelId)
        } else {
            @Suppress("DEPRECATION")
            android.app.Notification.Builder(context)
        }
        val notification = builder
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle(title)
            .setContentText(body)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()
        return try {
            nm.notify(JOB_ID_PERIODIC_SYNC + tick.t.ordinal, notification)
            true
        } catch (_: SecurityException) {
            false
        }
    }

    fun handleIncomingOpaqueTick(
        context: Context,
        rawPayload: String,
        prefs: AlertPreferences = AlertPreferencesStore.load(context)
    ): Boolean {
        val tick = parseOpaqueWakeTick(rawPayload) ?: return false
        return dispatchParsedTick(context, tick, prefs)
    }
}

class AlertSyncJobService : JobService() {
    override fun onStartJob(params: JobParameters?): Boolean {
        AlertSyncController.ensureChannels(this)
        jobFinished(params, false)
        return false
    }

    override fun onStopJob(params: JobParameters?): Boolean = true
}
