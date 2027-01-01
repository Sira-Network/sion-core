package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.state.AgeTier
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.ui.components.HorizonCard
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun PollsScreen(
    state: HorizonUiState,
    t: (String, String?) -> String,
    onVote: (String, Int) -> Unit,
    onCreatePoll: (String, String, String) -> Unit,
    onBack: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var q by remember { mutableStateOf("") }
    var opt1 by remember { mutableStateOf("") }
    var opt2 by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                OutlinedButton(onClick = onBack) { Text("Back to Feed") }
                Text(t("pollsAppName", "City Polls"), style = MaterialTheme.typography.titleLarge, color = hc.text)
            }
        }
        items(state.polls, key = { it.id }, contentType = { "poll_card" }) { poll ->
            HorizonCard {
                Text(poll.question, style = MaterialTheme.typography.titleMedium, color = hc.text)
                poll.options.forEachIndexed { idx, (label, count) ->
                    val chosen = poll.votedIndex == idx
                    OutlinedButton(
                        onClick = { onVote(poll.id, idx) },
                        enabled = poll.votedIndex == null,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(HorizonShapeTokens.inputDp.dp)
                    ) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(if (chosen) "✓ $label" else label, color = if (chosen) hc.green else hc.text)
                            Text("$count votes", color = hc.muted)
                        }
                    }
                }
            }
        }
        item {
            HorizonCard {
                Text("START A NEIGHBORHOOD POLL", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                OutlinedTextField(value = q, onValueChange = { q = it }, modifier = Modifier.fillMaxWidth(), placeholder = { Text("Ask your neighborhood a question...") })
                OutlinedTextField(value = opt1, onValueChange = { opt1 = it }, modifier = Modifier.fillMaxWidth(), placeholder = { Text("Option 1") })
                OutlinedTextField(value = opt2, onValueChange = { opt2 = it }, modifier = Modifier.fillMaxWidth(), placeholder = { Text("Option 2") })
                Button(
                    onClick = {
                        onCreatePoll(q, opt1, opt2)
                        q = ""; opt1 = ""; opt2 = ""
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                ) { Text("Publish Poll", color = Color.White) }
            }
        }
    }
}

@Composable
fun BazaarScreen(
    state: HorizonUiState,
    t: (String, String?) -> String,
    onSupportAd: (String) -> Unit,
    onBack: () -> Unit
) {
    val hc = LocalHorizonColors.current
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                OutlinedButton(onClick = onBack) { Text("Back to Feed") }
                Text(t("bazaarAppName", "Local Bazaar"), style = MaterialTheme.typography.titleLarge, color = hc.text)
            }
        }
        if (state.ageTier != AgeTier.ADULT_18_PLUS) {
            item {
                HorizonCard {
                    Text("Minor-safe mode active", style = MaterialTheme.typography.titleMedium, color = hc.amber)
                    Text("Sponsored Bazaar credit rewards require verifying age 18+ inside My Phone Node.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
            }
        }
        items(state.bazaar, key = { it.id }, contentType = { "bazaar_item" }) { item ->
            HorizonCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        if (item.sponsored) Text("SPONSORED · INR / PAYU", style = MaterialTheme.typography.bodySmall, color = hc.amber, fontWeight = FontWeight.Bold)
                        Text(item.shopName, style = MaterialTheme.typography.titleMedium, color = hc.text)
                        Text(item.detail, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                    if (item.rewardPts > 0) {
                        Button(
                            onClick = { onSupportAd(item.id) },
                            colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                            shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                        ) { Text("+${item.rewardPts} pts", color = Color.White) }
                    }
                }
            }
        }
    }
}
