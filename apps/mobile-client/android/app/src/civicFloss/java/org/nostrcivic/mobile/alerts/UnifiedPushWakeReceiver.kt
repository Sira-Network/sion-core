package org.nostrcivic.mobile.alerts

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Zero-Google UnifiedPush wake receiver for `civicFloss` (F-Droid / Zapstore).
 * Verifies the bound registration token, bounds payload length before decoding,
 * and strictly ignores any message content other than opaque `{ "t", "b", "e" }` ticks.
 */
class UnifiedPushWakeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val token = intent.getStringExtra("token")
        when (intent.action) {
            "org.unifiedpush.android.connector.NEW_ENDPOINT" -> {
                val endpoint = intent.getStringExtra("endpoint")
                AlertPreferencesStore.consumePendingUnifiedPushToken(context, token, endpoint)
            }
            "org.unifiedpush.android.connector.UNREGISTERED" -> {
                val bound = AlertPreferencesStore.loadUnifiedPushToken(context)
                if (AlertSyncController.matchesBoundToken(bound, token)) {
                    AlertPreferencesStore.clearUnifiedPushToken(context)
                }
            }
            "org.unifiedpush.android.connector.MESSAGE" -> {
                val bound = AlertPreferencesStore.loadUnifiedPushToken(context)
                if (!AlertSyncController.matchesBoundToken(bound, token)) return
                val bytes = intent.getByteArrayExtra("message") ?: return
                if (bytes.isEmpty() || bytes.size > AlertSyncController.MAX_WAKE_PAYLOAD_BYTES) return
                val raw = bytes.decodeToString()
                AlertSyncController.handleIncomingOpaqueTick(context, raw, AlertPreferencesStore.load(context))
            }
        }
    }
}
