package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.state.SocialPost
import org.nostrcivic.mobile.state.isHex64
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ProfileScreen(
    state: HorizonUiState,
    myPubkeyHex: String,
    onSetTab: (String) -> Unit,
    onFollow: (String) -> Unit,
    onSaveList: (String, List<String>, String?) -> Unit,
    onAddListMember: (String, String) -> Unit = { _, _ -> },
    onDeleteList: (String) -> Unit,
    onToggleBookmark: (String) -> Unit,
    onTogglePin: (String) -> Unit,
    onBack: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val targetPk = (state.profileTargetPubkey ?: myPubkeyHex.ifBlank { "self" }).lowercase()
    val isMe = targetPk == "self" || (myPubkeyHex.isNotBlank() && targetPk == myPubkeyHex.lowercase())
    val samplePost = state.posts.firstOrNull { it.authorPubkey.equals(targetPk, ignoreCase = true) }
    val displayName = if (isMe) state.displayName else (samplePost?.author ?: "Member ${targetPk.take(6)}")
    val handle = if (isMe) state.handle else (samplePost?.authorHandle?.ifBlank { "@${targetPk.take(8)}" } ?: "@${targetPk.take(8)}")
    val pinnedId = state.pinnedPostByPubkey[targetPk]
    val tabs = if (isMe) listOf("posts" to "Posts", "bookmarks" to "Bookmarks", "lists" to "Lists") else listOf("posts" to "Posts")
    val activeTab = if (!isMe && state.profileTab != "posts") "posts" else state.profileTab
    var newListName by remember { mutableStateOf("") }

    Column(modifier = Modifier.fillMaxSize().background(hc.bg)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            TextButton(onClick = onBack) { Text("← Back", color = hc.accent) }
            Text(if (isMe) "Profile" else displayName, style = MaterialTheme.typography.titleMedium, color = hc.text, fontWeight = FontWeight.Bold)
        }
        Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(
                    modifier = Modifier.size(48.dp).clip(CircleShape).background(hc.accentSoft).border(1.dp, hc.border, CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    Text(displayName.take(2).uppercase(), color = hc.accent, fontWeight = FontWeight.Bold)
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(displayName, style = MaterialTheme.typography.titleMedium, color = hc.text, fontWeight = FontWeight.Bold)
                    Text(handle, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
                if (!isMe) {
                    val isF = targetPk in state.followingPubkeys
                    OutlinedButton(onClick = { onFollow(targetPk) }) {
                        Text(if (isF) "Following" else "Follow", color = hc.accent)
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth()) {
                tabs.forEach { (id, label) ->
                    val selected = activeTab == id
                    Column(
                        modifier = Modifier.weight(1f).clickable { onSetTab(id) }.padding(top = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text(label, color = if (selected) hc.text else hc.muted, fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold)
                        Spacer(Modifier.height(8.dp))
                        Box(modifier = Modifier.fillMaxWidth(0.55f).height(3.dp).background(if (selected) hc.accent else Color.Transparent))
                    }
                }
            }
        }
        HorizontalDivider(color = hc.border)

        LazyColumn(
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            when (activeTab) {
                "posts" -> {
                    val authored = state.posts.filter {
                        if (isMe) (it.authorPubkey == "self" || (myPubkeyHex.isNotBlank() && it.authorPubkey.equals(myPubkeyHex, ignoreCase = true)))
                        else it.authorPubkey.equals(targetPk, ignoreCase = true)
                    }
                    val pinned = pinnedId?.let { pid -> authored.firstOrNull { it.id.equals(pid, ignoreCase = true) } }
                    val rest = if (pinned != null) authored.filterNot { it.id == pinned.id } else authored
                    if (pinned != null) {
                        item(key = "pin-${pinned.id}") {
                            ProfileCompactPostCard(pinned, isPinned = true, isMe = isMe, onTogglePin = { onTogglePin(pinned.id) })
                        }
                    }
                    items(rest, key = { it.id }) { p ->
                        ProfileCompactPostCard(p, isPinned = false, isMe = isMe, onTogglePin = { onTogglePin(p.id) })
                    }
                    if (pinned == null && rest.isEmpty()) {
                        item { Text("No posts yet.", color = hc.muted) }
                    }
                }
                "bookmarks" -> {
                    val saved = state.posts.filter { it.id.lowercase() in state.bookmarkedPostIds }
                    items(saved, key = { it.id }) { p ->
                        Column(
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(hc.surface).border(1.dp, hc.border, RoundedCornerShape(12.dp)).padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(p.author, fontWeight = FontWeight.Bold, color = hc.text)
                            Text(p.text, color = hc.text, style = MaterialTheme.typography.bodyMedium)
                            TextButton(onClick = { onToggleBookmark(p.id) }) {
                                Text("Remove bookmark", color = hc.accent)
                            }
                        }
                    }
                    if (saved.isEmpty()) {
                        item { Text("No bookmarked posts yet.", color = hc.muted) }
                    }
                }
                "lists" -> {
                    item(key = "create-list") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(
                                value = newListName,
                                onValueChange = { if (it.length <= 48) newListName = it },
                                modifier = Modifier.weight(1f),
                                placeholder = { Text("New list name (e.g., Friends)") },
                                singleLine = true
                            )
                            Button(
                                onClick = {
                                    if (newListName.isNotBlank()) {
                                        onSaveList(newListName, emptyList(), null)
                                        newListName = ""
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                            ) { Text("Create", color = Color.White) }
                        }
                    }
                    items(state.userLists.values.toList(), key = { it.dTag }) { list ->
                        var memberInput by remember(list.dTag) { mutableStateOf("") }
                        Column(
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(hc.surface).border(1.dp, hc.border, RoundedCornerShape(12.dp)).padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text("${list.name} (${list.members.size})", fontWeight = FontWeight.Bold, color = hc.text)
                                TextButton(onClick = { onDeleteList(list.dTag) }) { Text("Delete", color = hc.danger) }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = memberInput,
                                    onValueChange = { memberInput = it },
                                    modifier = Modifier.weight(1f),
                                    placeholder = { Text("Add @handle or 64-hex ID") },
                                    singleLine = true
                                )
                                OutlinedButton(onClick = {
                                    val raw = memberInput.trim()
                                    if (raw.isNotEmpty()) {
                                        onAddListMember(list.dTag, raw)
                                        memberInput = ""
                                    }
                                }) { Text("Add") }
                            }
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                list.members.forEach { pk ->
                                    val postHandle = state.posts.firstOrNull { it.authorPubkey.equals(pk, ignoreCase = true) }?.authorHandle
                                    val label = list.memberHandles[pk]
                                        ?: postHandle?.takeIf { it.isNotBlank() }
                                        ?: if (myPubkeyHex.isNotBlank() && pk.equals(myPubkeyHex, ignoreCase = true)) state.handle else null
                                        ?: "${pk.take(8)}…"
                                    OutlinedButton(onClick = {
                                        onSaveList(list.name, list.members.filterNot { it == pk }, list.dTag)
                                    }) {
                                        Text("$label ×", style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ProfileCompactPostCard(
    post: SocialPost,
    isPinned: Boolean,
    isMe: Boolean,
    onTogglePin: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(hc.surface).border(1.dp, hc.border, RoundedCornerShape(12.dp)).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        if (isPinned) {
            Text("📌 Pinned", style = MaterialTheme.typography.labelSmall, color = hc.accent, fontWeight = FontWeight.Bold)
        }
        Text(post.author, fontWeight = FontWeight.Bold, color = hc.text)
        Text(post.text, color = hc.text, style = MaterialTheme.typography.bodyMedium)
        if (isMe) {
            TextButton(onClick = onTogglePin) {
                Text(if (isPinned) "Unpin" else "Pin to profile", color = hc.accent)
            }
        }
    }
}
