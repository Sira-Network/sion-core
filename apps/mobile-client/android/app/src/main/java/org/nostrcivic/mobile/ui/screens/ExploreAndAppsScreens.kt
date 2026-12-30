package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AssistChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.spec.ModuleSpec
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.state.HorizonView
import org.nostrcivic.mobile.state.SocialPost
import org.nostrcivic.mobile.ui.components.DeclarativeModuleToggleList
import org.nostrcivic.mobile.ui.components.HorizonCard
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun ExploreScreen(
    state: HorizonUiState,
    posts: List<SocialPost>,
    t: (String, String?) -> String,
    onSearchChange: (String) -> Unit
) {
    val hc = LocalHorizonColors.current
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            HorizonCard {
                OutlinedTextField(
                    value = state.searchQuery,
                    onValueChange = onSearchChange,
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text(t("searchPlaceholder", "Search posts, cities, or issues...")) },
                    singleLine = true,
                    shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                )
                Text("TRENDING IN YOUR CITY", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf("traffic" to "#MorningTraffic", "bazaar" to "#LocalBazaar", "park" to "#EveningParkWalk", "water" to "#WaterSupply", "monsoon" to "#MonsoonPrep").forEach { (q, label) ->
                        AssistChip(onClick = { onSearchChange(q) }, label = { Text(label) })
                    }
                }
            }
        }
        item {
            HorizonCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column {
                        Text(t("areaHealth", "Area Health Score").uppercase(), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                        Text("${state.selectedWardId} · Active neighborhood updates", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                    Text("${state.areaScore} / 100", style = MaterialTheme.typography.titleMedium, color = hc.green, fontWeight = FontWeight.Bold)
                }
            }
        }
        items(posts, key = { it.id }, contentType = { "explore_post" }) { p ->
            HorizonCard {
                Text(p.author, style = MaterialTheme.typography.titleMedium, color = hc.text)
                Text(p.text, style = MaterialTheme.typography.bodyMedium, color = hc.text)
                Text("${p.wardId} · ${p.likes} likes", style = MaterialTheme.typography.bodySmall, color = hc.muted)
            }
        }
    }
}

@Composable
fun AppsHubScreen(
    state: HorizonUiState,
    modules: List<ModuleSpec>,
    t: (String, String?) -> String,
    onOpenView: (HorizonView) -> Unit,
    onToggleModule: (String, Boolean) -> Unit
) {
    val hc = LocalHorizonColors.current
    val friendlyTitles = mapOf(
        "social_feed" to "Social Feed",
        "explore" to "Explore",
        "civic_fix" to "Civic Fix",
        "private_chat" to "Private Chat",
        "polls" to "City Polls",
        "bazaar" to "Local Bazaar",
        "live_audio" to "Live Audio Rooms",
        "offline_gazette" to "Offline Laws & Gazette",
        "mini_apps" to "Community Mini-Apps",
        "phone_node" to "My Phone Node",
        "background_relay" to "Background Micro-Relay"
    )
    val friendlySubs = mapOf(
        "social_feed" to "X-style neighborhood stream & stories",
        "explore" to "Search topics, trends & area health",
        "civic_fix" to "Report potholes, water leaks & RTI letters",
        "private_chat" to "Encrypted group chats & 1-on-1 DMs",
        "polls" to "Vote on local neighborhood priorities",
        "bazaar" to "Nearby shops & verified INR notices",
        "live_audio" to "Local voice townhalls",
        "offline_gazette" to "Search Indian laws offline on device",
        "mini_apps" to "Sandboxed neighborhood add-on tools",
        "phone_node" to "14-engine self-test, relays & helpers",
        "background_relay" to "Optional sideload/FLOSS relay service"
    )

    val viewMap = mapOf(
        "civic_fix" to HorizonView.CIVIC_FIX,
        "private_chat" to HorizonView.PRIVATE_CHAT,
        "polls" to HorizonView.POLLS,
        "bazaar" to HorizonView.BAZAAR,
        "phone_node" to HorizonView.PHONE_NODE
    )

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            HorizonCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column {
                        Text(t("creditsLabel", "Community Points").uppercase(), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                        Text("Earned by sharing verified neighborhood updates", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                    Text("${state.communityCredits} pts", style = MaterialTheme.typography.titleMedium, color = hc.accent, fontWeight = FontWeight.Bold)
                }
            }
        }

        items(modules.filter { it.id in viewMap && it.id in state.enabledModules }, key = { "card-${it.id}" }, contentType = { "module_card" }) { mod ->
            val accent = when (mod.accentToken) {
                "green" -> hc.green
                "amber" -> hc.amber
                "accent2" -> hc.accent2
                else -> hc.accent
            }
            HorizonCard(modifier = Modifier.clickable { viewMap[mod.id]?.let(onOpenView) }) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(accent.copy(alpha = 0.16f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(mod.badgeGlyph, color = accent, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(t(mod.titleKey, friendlyTitles[mod.id] ?: mod.id), style = MaterialTheme.typography.titleMedium, color = hc.text)
                        Text(t(mod.subtitleKey, friendlySubs[mod.id] ?: ""), style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                }
            }
        }

        item {
            HorizonCard {
                Text("CHOOSE YOUR SION FEATURES", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                Text("Turn optional tools on or off anytime. Feed and Explore stay ready.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                DeclarativeModuleToggleList(
                    modules = modules,
                    enabledIds = state.enabledModules,
                    titleResolver = { mod ->
                        val tr = t(mod.titleKey, "")
                        if (tr.isNotBlank() && tr != mod.titleKey) tr else (friendlyTitles[mod.id] ?: mod.id)
                    },
                    subtitleResolver = { mod ->
                        val tr = t(mod.subtitleKey, "")
                        if (tr.isNotBlank() && tr != mod.subtitleKey) tr else (friendlySubs[mod.id] ?: "")
                    },
                    onToggle = onToggleModule
                )
            }
        }
    }
}
