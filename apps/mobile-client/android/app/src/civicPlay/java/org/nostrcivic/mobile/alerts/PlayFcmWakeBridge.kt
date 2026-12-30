package org.nostrcivic.mobile.alerts

import android.content.Context

/**
 * Isolated `civicPlay` zero-leakage FCM wake adapter stub (`SION-SPEC-04 §7 Phase 3`).
 * Firebase dependency is intentionally NOT linked until Play Store project credentials are provided;
 * even when wired, every incoming wake payload parses once through `parseOpaqueWakeTick` and discards text.
 */
object PlayFcmWakeBridge {
    fun onOpaqueDataTick(
        context: Context,
        rawJson: String,
        prefs: AlertPreferences = AlertPreferencesStore.load(context)
    ): Boolean {
        val tick = AlertSyncController.parseOpaqueWakeTick(rawJson) ?: return false
        return AlertSyncController.dispatchParsedTick(context, tick, prefs)
    }
}
