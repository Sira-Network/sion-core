package org.nostrcivic.mobile.reliability

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import org.nostrcivic.mobile.BuildConfig

enum class OemProfile(
    val displayName: String,
    val steps: List<String>
) {
    XIAOMI(
        "Xiaomi / Redmi / Poco (HyperOS/MIUI)",
        listOf(
            "Open App info → Autostart and turn it ON.",
            "Open Battery saver → choose No restrictions.",
            "Lock SiON in Recents if your phone still stops it."
        )
    ),
    VIVO(
        "Vivo / iQOO (FuntouchOS)",
        listOf(
            "Open App info → Permissions → Autostart and turn it ON.",
            "Open Battery → High background power consumption → Allow.",
            "Return to SiON to confirm status."
        )
    ),
    OPPO_REALME(
        "Oppo / Realme (ColorOS)",
        listOf(
            "Open App info → Battery usage → Allow background activity.",
            "Turn ON Allow auto-launch.",
            "Return to SiON to confirm status."
        )
    ),
    ONEPLUS(
        "OnePlus (OxygenOS)",
        listOf(
            "Open App info → Battery usage → Allow background activity.",
            "Turn ON Allow auto-launch.",
            "Return to SiON to confirm status."
        )
    ),
    SAMSUNG(
        "Samsung (One UI)",
        listOf(
            "Open App info → Battery → choose Unrestricted.",
            "Remove SiON from Sleeping apps in Device Care.",
            "Return to SiON to confirm status."
        )
    ),
    AOSP(
        "Android (Standard)",
        listOf(
            "Open App info → App battery usage.",
            "Choose Unrestricted so background sync stays alive.",
            "Return to SiON to confirm status."
        )
    )
}

data class OemLaunchTarget(
    val packageName: String,
    val className: String
)

data class WizardLaunchOutcome(
    val launchedSystemIntent: Boolean,
    val usedFallbackDetails: Boolean,
    val message: String,
    val guideSteps: List<String>
)

data class KillRecoveryBanner(
    val visible: Boolean,
    val reasonLabel: String,
    val exitTimestampMs: Long
)

object OemReliabilityWizard {
    const val KILL_RECOVERY_COOLDOWN_MS: Long = 48L * 60L * 60L * 1000L
    private const val PREFS_NAME = "sion_oem_reliability_v1"
    private const val KEY_LAST_BANNER_SHOWN_MS = "last_recovery_banner_ms"

    val ALLOWED_SYSTEM_PACKAGES: Set<String> = setOf(
        "com.miui.securitycenter",
        "com.iqoo.secure",
        "com.vivo.permissionmanager",
        "com.coloros.safecenter",
        "com.oplus.battery",
        "com.oneplus.security",
        "com.samsung.android.lool",
        "com.android.settings"
    )

    fun detectOem(manufacturer: String, brand: String = ""): OemProfile {
        val m = "$manufacturer $brand".lowercase()
        return when {
            "xiaomi" in m || "redmi" in m || "poco" in m -> OemProfile.XIAOMI
            "vivo" in m || "iqoo" in m -> OemProfile.VIVO
            "oppo" in m || "realme" in m -> OemProfile.OPPO_REALME
            "oneplus" in m -> OemProfile.ONEPLUS
            "samsung" in m -> OemProfile.SAMSUNG
            else -> OemProfile.AOSP
        }
    }

    fun candidateTargetsFor(profile: OemProfile): List<OemLaunchTarget> = when (profile) {
        OemProfile.XIAOMI -> listOf(
            OemLaunchTarget("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"),
            OemLaunchTarget("com.miui.securitycenter", "com.miui.powercenter.PowerSettings")
        )
        OemProfile.VIVO -> listOf(
            OemLaunchTarget("com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.BgStartUpManager"),
            OemLaunchTarget("com.vivo.permissionmanager", "com.vivo.permissionmanager.activity.BgStartUpManagerActivity")
        )
        OemProfile.OPPO_REALME -> listOf(
            OemLaunchTarget("com.coloros.safecenter", "com.coloros.safecenter.permission.startup.StartupAppListActivity"),
            OemLaunchTarget("com.oplus.battery", "com.oplus.powermanager.fuelgaue.PowerUsageModelActivity")
        )
        OemProfile.ONEPLUS -> listOf(
            OemLaunchTarget("com.oplus.battery", "com.oplus.powermanager.fuelgaue.PowerUsageModelActivity"),
            OemLaunchTarget("com.oneplus.security", "com.oneplus.security.chainlaunch.view.ChainLaunchAppListActivity")
        )
        OemProfile.SAMSUNG -> listOf(
            OemLaunchTarget("com.samsung.android.lool", "com.samsung.android.sm.battery.ui.BatteryActivity")
        )
        OemProfile.AOSP -> emptyList()
    }

    /**
     * Strict trust gate (`SION-SPEC-06 §4`): only allow hardcoded OS/OEM packages that carry
     * `ApplicationInfo.FLAG_SYSTEM` so third-party lookalikes can never hijack the Intent.
     */
    fun isTrustedSystemTarget(
        packageName: String?,
        applicationFlags: Int,
        allowlist: Set<String> = ALLOWED_SYSTEM_PACKAGES
    ): Boolean {
        if (packageName.isNullOrBlank()) return false
        if (packageName !in allowlist) return false
        return (applicationFlags and ApplicationInfo.FLAG_SYSTEM) != 0
    }

    /**
     * Pure testable launch planner separating trust check & fallback behavior from Android framework.
     */
    fun attemptLaunchWithResolver(
        profile: OemProfile,
        allowBatteryExemptionIntent: Boolean,
        resolveFlags: (OemLaunchTarget) -> Int?,
        startTarget: (OemLaunchTarget) -> Boolean,
        startBatteryExemption: () -> Boolean,
        startAppDetailsFallback: () -> Boolean
    ): WizardLaunchOutcome {
        for (target in candidateTargetsFor(profile)) {
            val flags = resolveFlags(target) ?: continue
            if (!isTrustedSystemTarget(target.packageName, flags)) {
                continue
            }
            if (startTarget(target)) {
                return WizardLaunchOutcome(
                    launchedSystemIntent = true,
                    usedFallbackDetails = false,
                    message = "Opened ${profile.displayName} background settings.",
                    guideSteps = profile.steps
                )
            }
        }
        if (allowBatteryExemptionIntent && startBatteryExemption()) {
            return WizardLaunchOutcome(
                launchedSystemIntent = true,
                usedFallbackDetails = false,
                message = "Opened battery protection settings.",
                guideSteps = profile.steps
            )
        }
        val fallbackOk = startAppDetailsFallback()
        return WizardLaunchOutcome(
            launchedSystemIntent = fallbackOk,
            usedFallbackDetails = true,
            message = if (fallbackOk) {
                "Opened App Info — follow the 3 steps below."
            } else {
                "Your phone blocked the shortcut — follow the 3 steps below."
            },
            guideSteps = profile.steps
        )
    }

    fun isBatteryOptimizationIgnored(context: Context): Boolean {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    fun launchReliabilitySettings(context: Context): WizardLaunchOutcome {
        val profile = detectOem(Build.MANUFACTURER.orEmpty(), Build.BRAND.orEmpty())
        val pm = context.packageManager
        val pkgName = context.packageName
        return attemptLaunchWithResolver(
            profile = profile,
            allowBatteryExemptionIntent = BuildConfig.ENABLE_MICRO_RELAY,
            resolveFlags = { target ->
                val intent = Intent().setComponent(ComponentName(target.packageName, target.className))
                val resolved = pm.resolveActivity(intent, 0)?.activityInfo ?: return@attemptLaunchWithResolver null
                if (resolved.packageName != target.packageName) return@attemptLaunchWithResolver null
                resolved.applicationInfo?.flags
            },
            startTarget = { target ->
                try {
                    val intent = Intent()
                        .setComponent(ComponentName(target.packageName, target.className))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    context.startActivity(intent)
                    true
                } catch (_: ActivityNotFoundException) {
                    false
                } catch (_: SecurityException) {
                    false
                }
            },
            startBatteryExemption = { BatteryExemptionHelper.tryLaunch(context) },
            startAppDetailsFallback = {
                try {
                    val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                        .setData(Uri.parse("package:$pkgName"))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    val ai = pm.resolveActivity(intent, 0)?.activityInfo ?: return@attemptLaunchWithResolver false
                    if (!isTrustedSystemTarget(ai.packageName, ai.applicationInfo?.flags ?: 0)) {
                        return@attemptLaunchWithResolver false
                    }
                    context.startActivity(intent)
                    true
                } catch (_: ActivityNotFoundException) {
                    false
                } catch (_: SecurityException) {
                    false
                }
            }
        )
    }

    fun shouldShowKillBanner(
        appNodeEnabled: Boolean,
        isActionableKill: Boolean,
        lastShownMs: Long,
        nowMs: Long
    ): Boolean {
        if (!appNodeEnabled || !isActionableKill) return false
        if (lastShownMs <= 0L) return true
        return (nowMs - lastShownMs) >= KILL_RECOVERY_COOLDOWN_MS
    }

    fun inspectRecentBackgroundKill(
        context: Context,
        appNodeEnabled: Boolean,
        nowMs: Long = System.currentTimeMillis()
    ): KillRecoveryBanner {
        if (!appNodeEnabled || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return KillRecoveryBanner(false, "", 0L)
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val lastShown = prefs.getLong(KEY_LAST_BANNER_SHOWN_MS, 0L)
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            ?: return KillRecoveryBanner(false, "", 0L)
        val reasons = try {
            am.getHistoricalProcessExitReasons(context.packageName, 0, 5)
        } catch (_: SecurityException) {
            emptyList()
        }
        val match = reasons.firstOrNull { info ->
            info.timestamp > lastShown &&
                (info.reason == ApplicationExitInfo.REASON_LOW_MEMORY ||
                    info.reason == ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE ||
                    info.reason == ApplicationExitInfo.REASON_OTHER)
        } ?: return KillRecoveryBanner(false, "", 0L)
        if (!shouldShowKillBanner(appNodeEnabled, true, lastShown, nowMs)) {
            return KillRecoveryBanner(false, "", 0L)
        }
        val label = when (match.reason) {
            ApplicationExitInfo.REASON_LOW_MEMORY -> "Low memory cleanup"
            ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "Battery / resource stop"
            else -> "Phone background stop"
        }
        return KillRecoveryBanner(true, label, match.timestamp)
    }

    fun dismissKillBanner(context: Context, nowMs: Long = System.currentTimeMillis()) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_LAST_BANNER_SHOWN_MS, nowMs)
            .apply()
    }

    fun wipeSync(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .clear()
            .commit()
    }
}
