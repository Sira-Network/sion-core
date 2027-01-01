package org.nostrcivic.mobile.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.ui.components.HorizonCard
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun PrivateChatScreen(
    state: HorizonUiState,
    t: (String, String?) -> String,
    onCreateRoom: (String) -> Unit,
    onInviteMember: (String, String) -> Unit,
    onSendRoomMsg: (String, String) -> Unit,
    onSendDm: (String, String) -> Unit,
    onBack: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    var activeTab by remember { mutableStateOf("groups") }
    var showNewChat by remember { mutableStateOf(false) }
    var newChatTab by remember { mutableStateOf("group") }
    var roomName by remember { mutableStateOf("") }
    var inviteCode by remember { mutableStateOf("") }
    var activeRoomId by remember { mutableStateOf(state.chatRooms.firstOrNull()?.id ?: "") }
    var msgDraft by remember { mutableStateOf("") }
    var dmPeer by remember { mutableStateOf("") }
    var dmDraft by remember { mutableStateOf("") }

    val latestRoomId = state.chatRooms.firstOrNull()?.id ?: ""
    var lastLatestRoomId by remember { mutableStateOf(latestRoomId) }
    LaunchedEffect(latestRoomId) {
        if (latestRoomId.isNotBlank() && latestRoomId != lastLatestRoomId) {
            activeRoomId = latestRoomId
            lastLatestRoomId = latestRoomId
        } else if (latestRoomId.isNotBlank() && state.chatRooms.none { it.id == activeRoomId }) {
            activeRoomId = latestRoomId
        }
    }
    val activeRoom = state.chatRooms.firstOrNull { it.id == activeRoomId } ?: state.chatRooms.firstOrNull()

    Column(modifier = Modifier.fillMaxSize().background(hc.bg)) {
        // Header with clean + New Chat CTA
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Messages", style = MaterialTheme.typography.titleLarge, color = hc.text, fontWeight = FontWeight.Bold)
            Button(
                onClick = { showNewChat = true },
                colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                shape = RoundedCornerShape(999.dp)
            ) {
                Text("+ New Chat", color = Color.White, fontWeight = FontWeight.Bold)
            }
        }

        // Segmented Tabs (Groups | Direct Chats)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(hc.surface2)
                .padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            listOf("groups" to "Groups", "direct" to "Direct Chats").forEach { (id, label) ->
                val sel = activeTab == id
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(8.dp))
                        .background(if (sel) hc.surface else Color.Transparent)
                        .clickable { activeTab = id }
                        .padding(vertical = 8.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(label, color = if (sel) hc.text else hc.muted, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        LazyColumn(
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (activeTab == "groups") {
                item {
                    HorizonCard {
                        Text("End-to-end encrypted on your device.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                        if (state.chatRooms.isEmpty()) {
                            Text("Tap + New Chat to create a private group.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                        } else {
                            Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                state.chatRooms.forEach { r ->
                                    FilterChip(selected = r.id == activeRoom?.id, onClick = { activeRoomId = r.id }, label = { Text("${r.name} (${r.members.size})") })
                                }
                            }
                        }
                        if (activeRoom != null) {
                            activeRoom.messages.forEach { m ->
                                Text("${m.sender}: ${m.text}", style = MaterialTheme.typography.bodyMedium, color = hc.text)
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = msgDraft,
                                    onValueChange = { msgDraft = it },
                                    modifier = Modifier.weight(1f),
                                    placeholder = { Text("Write a private message...") },
                                    singleLine = true,
                                    shape = RoundedCornerShape(999.dp)
                                )
                                Button(
                                    onClick = { onSendRoomMsg(activeRoom.id, msgDraft); msgDraft = "" },
                                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                                    shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                                ) { Text("Send", color = Color.White) }
                            }
                        }
                    }
                }
            } else {
                item {
                    HorizonCard {
                        Text("Direct Messages (End-to-End Encrypted)", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                        if (state.directMessages.isEmpty()) {
                            Text("Tap + New Chat → @Handle to start a direct chat.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                        }
                        state.directMessages.forEach { m ->
                            Text("${m.sender}: ${m.text}", style = MaterialTheme.typography.bodySmall, color = hc.text)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(
                                value = dmDraft,
                                onValueChange = { dmDraft = it },
                                modifier = Modifier.weight(1f),
                                placeholder = { Text("Write a direct message...") },
                                singleLine = true,
                                shape = RoundedCornerShape(999.dp)
                            )
                            Button(
                                onClick = { if (dmPeer.isNotBlank() && dmDraft.isNotBlank()) { onSendDm(dmPeer, dmDraft); dmDraft = "" } },
                                colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                                shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                            ) { Text("Send", color = Color.White) }
                        }
                    }
                }
            }
        }
    }

    if (showNewChat) {
        AlertDialog(
            onDismissRequest = { showNewChat = false },
            containerColor = hc.surface,
            title = { Text("Start a Private Chat", color = hc.text, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("group" to "Group", "handle" to "@Handle", "invite" to "Invite").forEach { (id, lbl) ->
                            FilterChip(selected = newChatTab == id, onClick = { newChatTab = id }, label = { Text(lbl) })
                        }
                    }
                    when (newChatTab) {
                        "group" -> {
                            OutlinedTextField(
                                value = roomName,
                                onValueChange = { roomName = it },
                                modifier = Modifier.fillMaxWidth(),
                                placeholder = { Text("Group name (e.g. Ward Safety)") },
                                singleLine = true
                            )
                        }
                        "handle" -> {
                            OutlinedTextField(
                                value = dmPeer,
                                onValueChange = { dmPeer = it },
                                modifier = Modifier.fillMaxWidth(),
                                placeholder = { Text("@friend or public ID") },
                                singleLine = true
                            )
                        }
                        "invite" -> {
                            if (activeRoom == null) {
                                Text(
                                    "Create or select a group first before inviting someone.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = hc.danger
                                )
                            }
                            OutlinedButton(onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                cm?.setPrimaryClip(ClipData.newPlainText("SiON Invite", state.chatInviteCode))
                            }) {
                                Text("Copy 1-Tap Invite Code")
                            }
                            OutlinedTextField(
                                value = inviteCode,
                                onValueChange = { inviteCode = it },
                                modifier = Modifier.fillMaxWidth(),
                                placeholder = { Text("Paste friend's invite code") },
                                singleLine = true
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        when (newChatTab) {
                            "group" -> if (roomName.isNotBlank()) { onCreateRoom(roomName); roomName = ""; activeTab = "groups"; showNewChat = false }
                            "handle" -> if (dmPeer.isNotBlank()) { activeTab = "direct"; showNewChat = false }
                            "invite" -> {
                                if (activeRoom == null) return@Button
                                if (inviteCode.isNotBlank()) {
                                    onInviteMember(activeRoom.id, inviteCode)
                                    inviteCode = ""
                                    showNewChat = false
                                }
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(if (newChatTab == "group") "Create" else "Start", color = Color.White)
                }
            },
            dismissButton = {
                TextButton(onClick = { showNewChat = false }) { Text("Close", color = hc.muted) }
            }
        )
    }
}
