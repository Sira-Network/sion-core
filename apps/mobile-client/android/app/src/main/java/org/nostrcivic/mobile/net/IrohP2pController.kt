package org.nostrcivic.mobile.net

import org.nostrcivic.core.bridge.CivicCoreBridge
import org.nostrcivic.mobile.BuildConfig
import java.net.URI
import java.util.concurrent.Executors

/**
 * Mirrors Rust `civic_iroh_node::IrohSessionMode` and enforces Grill-Me Q3 (`#98`):
 * - `civicFullOpen` & `civicFloss` allow foreground, charging-idle, and background daemon P2P.
 * - `civicPlay` ships live Iroh QUIC sockets strictly locked to foreground or charging-idle windows.
 */
enum class IrohSessionMode(val wireName: String) {
    FOREGROUND_INTERACTIVE("foreground_interactive"),
    CHARGING_IDLE_WINDOW("charging_idle_window"),
    BACKGROUND_DAEMON("background_daemon");
}

enum class IrohFlavour(val wireName: String, val allowsBackgroundDaemon: Boolean) {
    CIVIC_FULL_OPEN("civicFullOpen", true),
    CIVIC_FLOSS("civicFloss", true),
    CIVIC_PLAY("civicPlay", false);

    companion object {
        fun fromBuildFlavor(flavor: String = BuildConfig.FLAVOR): IrohFlavour = when {
            flavor.startsWith("civicFullOpen") -> CIVIC_FULL_OPEN
            flavor.startsWith("civicFloss") -> CIVIC_FLOSS
            else -> CIVIC_PLAY // Fail-safe: default to strictest policy.
        }
    }
}

sealed class IrohSessionDecision {
    data class Permitted(val mode: IrohSessionMode) : IrohSessionDecision()
    data class Denied(val reason: String) : IrohSessionDecision()
}

data class IrohDualHashRef(
    val blake3Hex: String,
    val sha256Hex: String,
    val sizeBytes: Long
) {
    fun isValid(): Boolean =
        isLowerHex64(blake3Hex) && isLowerHex64(sha256Hex) && sizeBytes in 1..MAX_IROH_BLOB_BYTES

    companion object {
        const val MAX_IROH_BLOB_BYTES: Long = 16L * 1024L * 1024L
        private val HEX64 = Regex("^[0-9a-f]{64}$")
        fun isLowerHex64(value: String): Boolean = HEX64.matches(value)
    }
}

interface IrohNativeTransport {
    fun startSession(flavour: IrohFlavour, mode: IrohSessionMode, relayHttpsUrl: String?): Boolean
    fun stopSession()
}

/** Real UniFFI transport wired to Rust `civic-iroh-node` (`iroh 1.7.0`). */
class UniFfiIrohTransport(private val bridge: CivicCoreBridge) : IrohNativeTransport {
    @Volatile var lastEndpointId: String? = null
        private set

    override fun startSession(
        flavour: IrohFlavour,
        mode: IrohSessionMode,
        relayHttpsUrl: String?
    ): Boolean = try {
        val id = bridge.startIrohP2p(flavour.wireName, mode.wireName, relayHttpsUrl)
        if (id.isNotEmpty()) {
            lastEndpointId = id
            true
        } else {
            lastEndpointId = null
            false
        }
    } catch (_: Exception) {
        // Rust slot.take() may already have stopped any prior node; clear stale ID.
        lastEndpointId = null
        false
    }

    override fun stopSession() {
        try {
            bridge.stopIrohP2p()
        } catch (_: Exception) {
            // Best-effort teardown on lifecycle exit.
        } finally {
            lastEndpointId = null
        }
    }
}

class NoOpIrohTransport : IrohNativeTransport {
    @Volatile var runningMode: IrohSessionMode? = null
        private set
    @Volatile var lastRelayUrl: String? = null
        private set
    @Volatile var stopCount: Int = 0
        private set
    @Volatile var failNextStart: Boolean = false
    override fun startSession(
        flavour: IrohFlavour,
        mode: IrohSessionMode,
        relayHttpsUrl: String?
    ): Boolean {
        if (failNextStart) {
            runningMode = null
            return false
        }
        runningMode = mode
        lastRelayUrl = relayHttpsUrl
        return true
    }
    override fun stopSession() {
        runningMode = null
        stopCount += 1
    }
}

/**
 * Lifecycle-aware controller with a single dedicated FIFO executor and `destroyed` tombstone:
 * - `onStart()` can never execute after `onStop()` or `destroy()`.
 * - `civicPlay` tears down live Iroh sockets immediately when leaving foreground without a charger.
 * - Failed `startSession` clears `activeMode` so Kotlin state stays consistent with Rust.
 * - Preserves `configuredRelayUrl` across mode transitions.
 */
class IrohP2pController(
    private val flavour: IrohFlavour = IrohFlavour.fromBuildFlavor(),
    private val transport: IrohNativeTransport = NoOpIrohTransport()
) {
    private val fifo = Executors.newSingleThreadExecutor { r ->
        Thread(r, "sion-iroh-lifecycle").apply { isDaemon = true }
    }

    @Volatile var activeMode: IrohSessionMode? = null
        private set
    @Volatile var isForeground: Boolean = false
        private set
    @Volatile var isChargingAndIdle: Boolean = false
        private set
    @Volatile var configuredRelayUrl: String? = null
        private set
    @Volatile var isDestroyed: Boolean = false
        private set

    fun evaluateMode(requested: IrohSessionMode): IrohSessionDecision {
        if (isDestroyed) {
            return IrohSessionDecision.Denied("controller destroyed")
        }
        if (requested == IrohSessionMode.BACKGROUND_DAEMON && !flavour.allowsBackgroundDaemon) {
            return IrohSessionDecision.Denied(
                "civicPlay forbids persistent background Iroh daemons (foreground/charging-idle only)"
            )
        }
        return IrohSessionDecision.Permitted(requested)
    }

    /** Enqueues foreground start onto the single FIFO lifecycle serializer (non-blocking for UI thread). */
    fun dispatchAppForegrounded(relayHttpsUrl: String? = configuredRelayUrl) {
        if (isDestroyed) return
        fifo.execute { onAppForegrounded(relayHttpsUrl) }
    }

    /** Enqueues background transition onto the single FIFO lifecycle serializer (non-blocking for UI thread). */
    fun dispatchAppBackgrounded() {
        if (isDestroyed) return
        fifo.execute { onAppBackgrounded() }
    }

    /** Marks controller permanently destroyed and enqueues final stop behind any in-flight transition. */
    fun destroyAsync() {
        synchronized(this) {
            isDestroyed = true
        }
        try {
            fifo.execute {
                synchronized(this) {
                    isForeground = false
                    stopInternal()
                }
            }
            fifo.shutdown()
        } catch (_: Exception) {
            // Executor already shutting down.
        }
    }

    @Synchronized
    fun requestStart(requested: IrohSessionMode, relayHttpsUrl: String? = configuredRelayUrl): IrohSessionDecision {
        val effectiveRelay = relayHttpsUrl?.trim()?.takeIf { it.isNotEmpty() }
        if (effectiveRelay != null && !isSafeRelayHttpsUrl(effectiveRelay)) {
            return IrohSessionDecision.Denied("unsafe or non-https Iroh relay URL rejected")
        }
        val decision = evaluateMode(requested)
        if (decision is IrohSessionDecision.Denied) {
            return decision
        }
        if (flavour == IrohFlavour.CIVIC_PLAY) {
            val stateOk = when (requested) {
                IrohSessionMode.FOREGROUND_INTERACTIVE -> isForeground
                IrohSessionMode.CHARGING_IDLE_WINDOW -> isChargingAndIdle
                IrohSessionMode.BACKGROUND_DAEMON -> false
            }
            if (!stateOk) {
                return IrohSessionDecision.Denied("civicPlay lifecycle state does not permit $requested")
            }
        }
        configuredRelayUrl = effectiveRelay
        if (transport.startSession(flavour, requested, effectiveRelay)) {
            if (isDestroyed) {
                transport.stopSession()
                activeMode = null
                return IrohSessionDecision.Denied("controller destroyed during start")
            }
            activeMode = requested
            return decision
        }
        // Clear stale activeMode because Rust slot.take() already stopped any previous node.
        activeMode = null
        return IrohSessionDecision.Denied("native Iroh transport failed to start")
    }

    @Synchronized
    fun onAppForegrounded(relayHttpsUrl: String? = configuredRelayUrl) {
        if (isDestroyed) return
        isForeground = true
        requestStart(IrohSessionMode.FOREGROUND_INTERACTIVE, relayHttpsUrl)
    }

    @Synchronized
    fun onAppBackgrounded() {
        isForeground = false
        if (isDestroyed) {
            stopInternal()
            return
        }
        if (flavour == IrohFlavour.CIVIC_PLAY) {
            if (isChargingAndIdle) {
                requestStart(IrohSessionMode.CHARGING_IDLE_WINDOW, configuredRelayUrl)
            } else {
                stopInternal()
            }
        } else if (activeMode == IrohSessionMode.FOREGROUND_INTERACTIVE) {
            requestStart(IrohSessionMode.BACKGROUND_DAEMON, configuredRelayUrl)
        }
    }

    @Synchronized
    fun onChargingIdleChanged(chargingAndIdle: Boolean) {
        isChargingAndIdle = chargingAndIdle
        if (isDestroyed) return
        if (flavour == IrohFlavour.CIVIC_PLAY && !isForeground) {
            if (chargingAndIdle) {
                requestStart(IrohSessionMode.CHARGING_IDLE_WINDOW, configuredRelayUrl)
            } else if (activeMode == IrohSessionMode.CHARGING_IDLE_WINDOW) {
                stopInternal()
            }
        }
    }

    @Synchronized
    fun stop() {
        stopInternal()
    }

    private fun stopInternal() {
        if (activeMode != null) {
            transport.stopSession()
            activeMode = null
        }
    }

    companion object {
        private val FORBIDDEN_PORTS = setOf(
            22, 23, 25, 53, 80, 110, 143, 2375, 2379, 3306, 5432, 6379, 6443, 9200, 10250, 11211, 27017
        )
        private val LABEL_RE = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

        fun isSafeRelayHttpsUrl(raw: String): Boolean {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > 256) return false
            if (trimmed.any { it.code <= 0x20 || it.code >= 0x7f }) return false
            if (trimmed.contains('\\') || trimmed.contains('#') || trimmed.contains('%')) return false
            if (!trimmed.startsWith("https://")) return false
            val rest = trimmed.removePrefix("https://")
            val authority = rest.substringBefore('/')
            if (authority.isEmpty() || authority.contains('@') || authority.contains('?')) return false
            if (authority.startsWith('[')) return false
            val portSep = authority.lastIndexOf(':')
            if (portSep != -1) {
                val pStr = authority.substring(portSep + 1)
                if (pStr.isEmpty() || pStr.length > 5 || pStr.startsWith('0') || !pStr.all { it in '0'..'9' }) {
                    return false
                }
                val p = pStr.toIntOrNull() ?: return false
                if (p !in 1..65535 || p in FORBIDDEN_PORTS) return false
            }
            return try {
                val uri = URI(trimmed)
                if (uri.scheme != "https" || uri.rawUserInfo != null || uri.rawQuery != null) return false
                val rawHost = uri.host ?: return false
                if (rawHost.startsWith('[') || rawHost.contains(':')) return false
                val host = rawHost.lowercase()
                if (host.startsWith('.') || host.endsWith('.') || !host.contains('.')) return false
                if (host == "localhost" || host.endsWith(".localhost") || host.endsWith(".local")
                    || host.endsWith(".internal") || host.endsWith(".home.arpa")
                ) {
                    return false
                }
                val labels = host.split('.')
                if (labels.any { !LABEL_RE.matches(it) }) return false
                val tld = labels.last()
                tld.length >= 2 && tld.all { it in 'a'..'z' }
            } catch (_: Exception) {
                false
            }
        }
    }
}
