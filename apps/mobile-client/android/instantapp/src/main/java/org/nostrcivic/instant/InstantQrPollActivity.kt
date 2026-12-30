package org.nostrcivic.instant

import android.app.Activity
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import org.nostrcivic.core.bridge.CivicCoreBridge

/**
 * `< 2s` Google Play Instant App Entrypoint (BJ Fogg $B = MAP$ Facilitator Prompt):
 * Strictly validates `wardId` and 64-hex `pollIdHex` before invoking native Rust signing.
 */
class InstantQrPollActivity : Activity() {

    private lateinit var bridge: CivicCoreBridge

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val uri = intent?.data
        val segments = uri?.pathSegments ?: emptyList()
        val rawWardId = segments.getOrNull(1)
        val rawPollId = segments.getOrNull(3)

        if (rawWardId == null || rawPollId == null ||
            !WARD_ID_RE.matches(rawWardId) || !HEX64_RE.matches(rawPollId)
        ) {
            finish()
            return
        }

        val wardId = rawWardId
        val pollIdHex = rawPollId.lowercase()
        bridge = CivicCoreBridge(wardId, "tdr1v9q", 64u)

        val statusLabel = TextView(this).apply {
            text = "Ward $wardId Live Priority Vote\nTap once to sign your neighborhood ballot:"
            textSize = 16f
            setPadding(32, 48, 32, 24)
        }

        val voteButton = Button(this).apply {
            text = "Upvote Urgent Sewage & Road Repair (+1)"
            setOnClickListener {
                val signedEventJson = bridge.castColdStartPollVote(pollIdHex, "opt_urgent_fix")
                statusLabel.text = "Signed & Broadcast on Nostr!\nEvent Length: ${signedEventJson.length} B\nInstall full app to earn local ad sats & track statutory 72h SLA."
                isEnabled = false
            }
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(statusLabel)
            addView(voteButton)
        }
        setContentView(root)
    }

    companion object {
        private val WARD_ID_RE = Regex("^[A-Z0-9-]{3,32}$")
        private val HEX64_RE = Regex("^[0-9a-fA-F]{64}$")
    }
}
