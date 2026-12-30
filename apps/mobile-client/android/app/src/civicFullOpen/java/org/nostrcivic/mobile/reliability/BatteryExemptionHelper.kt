package org.nostrcivic.mobile.reliability

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings

/**
 * Open full-node flavour helper: launches Doze exemption only after verifying system-package ownership.
 */
object BatteryExemptionHelper {
    fun tryLaunch(context: Context): Boolean {
        return try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
                .setData(Uri.parse("package:${context.packageName}"))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val ai = context.packageManager.resolveActivity(intent, 0)?.activityInfo ?: return false
            if (!OemReliabilityWizard.isTrustedSystemTarget(ai.packageName, ai.applicationInfo?.flags ?: 0)) {
                return false
            }
            context.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
