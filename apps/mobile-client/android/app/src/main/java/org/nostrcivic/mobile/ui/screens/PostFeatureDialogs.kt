package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.state.ChatRoom
import org.nostrcivic.mobile.state.PostInteractionGate
import org.nostrcivic.mobile.state.SocialPost
import org.nostrcivic.mobile.state.UserPeopleList
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun PostInteractionSettingsDialog(
    initialGate: PostInteractionGate,
    userLists: Map<String, UserPeopleList>,
    onQuickCreateList: () -> Unit,
    onSave: (PostInteractionGate) -> Unit,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var isNobody by remember(initialGate) { mutableStateOf(initialGate.replyMode == "nobody") }
    var allowFollowers by remember(initialGate) { mutableStateOf(initialGate.allowFollowers) }
    var allowFollowing by remember(initialGate) { mutableStateOf(initialGate.allowFollowing) }
    var allowMentioned by remember(initialGate) { mutableStateOf(initialGate.allowMentioned) }
    val selectedLists = remember(initialGate) {
        mutableStateListOf<String>().apply { addAll(initialGate.allowedListDTags) }
    }
    var allowQuotes by remember(initialGate) { mutableStateOf(initialGate.allowQuotes) }
    var loggedInOnly by remember(initialGate) { mutableStateOf(initialGate.loggedInOnly) }
    var listsExpanded by remember { mutableStateOf(selectedLists.isNotEmpty()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = hc.surface,
        title = {
            Text(
                "Post interaction settings",
                style = MaterialTheme.typography.titleMedium,
                color = hc.text,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Who can reply", style = MaterialTheme.typography.labelLarge, color = hc.text, fontWeight = FontWeight.Bold)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (!isNobody) hc.accentSoft else hc.surface2)
                            .border(1.dp, if (!isNobody) hc.accent else hc.border, RoundedCornerShape(12.dp))
                            .clickable { isNobody = false }
                            .padding(horizontal = 8.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(selected = !isNobody, onClick = { isNobody = false })
                        Text("Anyone", color = hc.text, fontWeight = FontWeight.SemiBold)
                    }
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (isNobody) hc.accentSoft else hc.surface2)
                            .border(1.dp, if (isNobody) hc.accent else hc.border, RoundedCornerShape(12.dp))
                            .clickable {
                                isNobody = true
                                allowFollowers = false
                                allowFollowing = false
                                allowMentioned = false
                                selectedLists.clear()
                            }
                            .padding(horizontal = 8.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = isNobody,
                            onClick = {
                                isNobody = true
                                allowFollowers = false
                                allowFollowing = false
                                allowMentioned = false
                                selectedLists.clear()
                            }
                        )
                        Text("Nobody", color = hc.text, fontWeight = FontWeight.SemiBold)
                    }
                }
                GateCheckRow("Your followers", allowFollowers) {
                    allowFollowers = it
                    if (it) isNobody = false
                }
                GateCheckRow("People you follow", allowFollowing) {
                    allowFollowing = it
                    if (it) isNobody = false
                }
                Text(
                    "Note: Private follows and list slugs stay on your device; only salted hashes are shared to enforce replies.",
                    style = MaterialTheme.typography.labelSmall,
                    color = hc.muted
                )
                GateCheckRow("People you mention", allowMentioned) {
                    allowMentioned = it
                    if (it) isNobody = false
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(hc.surface2)
                        .border(1.dp, hc.border, RoundedCornerShape(12.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        if (listsExpanded) "Select from your lists ▴" else "Select from your lists ▾",
                        color = hc.text,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.fillMaxWidth().clickable { listsExpanded = !listsExpanded }
                    )
                    if (listsExpanded) {
                        if (userLists.isEmpty()) {
                            Text("No lists yet.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                        } else {
                            userLists.values.forEach { list ->
                                val checked = list.dTag in selectedLists
                                GateCheckRow("${list.name} (${list.members.size})", checked) { next ->
                                    if (next) {
                                        if (list.dTag !in selectedLists) selectedLists.add(list.dTag)
                                        isNobody = false
                                    } else {
                                        selectedLists.remove(list.dTag)
                                    }
                                }
                            }
                        }
                        TextButton(onClick = onQuickCreateList) {
                            Text("+ Create a list", color = hc.accent)
                        }
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(hc.surface2)
                        .border(1.dp, hc.border, RoundedCornerShape(12.dp))
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("❞  Allow quote posts", color = hc.text, fontWeight = FontWeight.SemiBold)
                    Switch(checked = allowQuotes, onCheckedChange = { allowQuotes = it })
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(hc.surface2)
                        .border(1.dp, hc.border, RoundedCornerShape(12.dp))
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Only visible to logged-in users", color = hc.text, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                        Text("Off by default for searchability.", color = hc.muted, style = MaterialTheme.typography.labelSmall)
                    }
                    Switch(checked = loggedInOnly, onCheckedChange = { loggedInOnly = it })
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val restricted = allowFollowers || allowFollowing || allowMentioned || selectedLists.isNotEmpty()
                    val mode = when {
                        isNobody -> "nobody"
                        restricted -> "restricted"
                        else -> "anyone"
                    }
                    onSave(
                        initialGate.copy(
                            replyMode = mode,
                            allowFollowers = allowFollowers,
                            allowFollowing = allowFollowing,
                            allowMentioned = allowMentioned,
                            allowedListDTags = selectedLists.toList(),
                            allowQuotes = allowQuotes,
                            loggedInOnly = loggedInOnly
                        )
                    )
                },
                colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                shape = RoundedCornerShape(999.dp)
            ) {
                Text("Save", color = Color.White, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel", color = hc.muted) }
        }
    )
}

@Composable
private fun GateCheckRow(label: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(if (checked) hc.accentSoft else hc.surface2)
            .border(1.dp, if (checked) hc.accent else hc.border, RoundedCornerShape(12.dp))
            .clickable { onCheckedChange(!checked) }
            .padding(horizontal = 8.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Checkbox(checked = checked, onCheckedChange = onCheckedChange)
        Text(label, color = hc.text, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
fun SendViaChatDialog(
    post: SocialPost,
    chatRooms: List<ChatRoom>,
    onSendToRoom: (String) -> Unit,
    onSendToPubkey: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var recipient by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = hc.surface,
        title = { Text("Send via chat", color = hc.text, fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "${post.text.take(100)}\nhttps://sionhub.com/?post=${post.id.lowercase()}",
                    style = MaterialTheme.typography.bodySmall,
                    color = hc.muted
                )
                chatRooms.forEach { room ->
                    OutlinedButton(onClick = { onSendToRoom(room.id) }, modifier = Modifier.fillMaxWidth()) {
                        Text("Group: ${room.name}")
                    }
                }
                OutlinedTextField(
                    value = recipient,
                    onValueChange = { recipient = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Recipient 64-hex ID") },
                    singleLine = true
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { if (recipient.isNotBlank()) onSendToPubkey(recipient.trim()) },
                colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
            ) {
                Text("Send DM", color = Color.White)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close", color = hc.muted) }
        }
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MutedWordsDialog(
    mutedWords: List<String>,
    mutedThreadIds: Set<String>,
    posts: List<SocialPost>,
    onAddWord: (String) -> Unit,
    onRemoveWord: (String) -> Unit,
    onUnmuteThread: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var wordDraft by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = hc.surface,
        title = { Text("Mute words & tags", color = hc.text, fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = wordDraft,
                        onValueChange = { if (it.length <= 64) wordDraft = it },
                        modifier = Modifier.weight(1f),
                        placeholder = { Text("Word or #tag") },
                        singleLine = true
                    )
                    Button(
                        onClick = {
                            if (wordDraft.isNotBlank()) {
                                onAddWord(wordDraft)
                                wordDraft = ""
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                    ) { Text("Add", color = Color.White) }
                }
                if (mutedWords.isEmpty()) {
                    Text("No muted words or tags yet.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                } else {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        mutedWords.forEach { w ->
                            OutlinedButton(onClick = { onRemoveWord(w) }) {
                                Text("$w ×", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
                HorizontalDivider(color = hc.border)
                Text("Muted threads", style = MaterialTheme.typography.labelLarge, color = hc.text, fontWeight = FontWeight.Bold)
                if (mutedThreadIds.isEmpty()) {
                    Text("No muted threads.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                } else {
                    mutedThreadIds.forEach { tid ->
                        val p = posts.firstOrNull { it.id.equals(tid, ignoreCase = true) }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                p?.let { "${it.author}: ${it.text.take(36)}" } ?: "Thread ${tid.take(10)}…",
                                style = MaterialTheme.typography.bodySmall,
                                color = hc.muted,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { onUnmuteThread(tid) }) {
                                Text("Unmute", color = hc.accent)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}

@Composable
fun DeletePostConfirmDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = hc.surface,
        title = { Text("Delete this post?", color = hc.text, fontWeight = FontWeight.Bold) },
        text = {
            Text(
                "This sends a deletion request across relays and removes the post from your feed and bookmarks.",
                color = hc.muted
            )
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                colors = ButtonDefaults.buttonColors(containerColor = hc.danger)
            ) {
                Text("Delete post", color = Color.White)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel", color = hc.text) }
        }
    )
}
