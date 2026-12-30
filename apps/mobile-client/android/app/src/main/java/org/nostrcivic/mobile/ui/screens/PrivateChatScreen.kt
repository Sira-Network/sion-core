package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                OutlinedButton(onClick = onBack) { Text("Back to Feed") }
                Text(t("chatAppName", "Private Chat"), style = MaterialTheme.typography.titleLarge, color = hc.text)
            }
        }
        item {
            HorizonCard {
                Text("Messages are locked on your device before sending.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Invite: ${state.chatInviteCode}", style = MaterialTheme.typography.titleMedium, color = hc.accent)
                    OutlinedButton(onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        cm?.setPrimaryClip(ClipData.newPlainText("SiON Invite", state.chatInviteCode))
                    }) {
                        Text("Copy")
                    }
                }
            }
        }
        item {
            HorizonCard {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = roomName, onValueChange = { roomName = it }, modifier = Modifier.weight(1f), placeholder = { Text("New group name") }, singleLine = true)
                    Button(
                        onClick = { onCreateRoom(roomName); roomName = "" },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) { Text("Create", color = Color.White) }
                }
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    state.chatRooms.forEach { r ->
                        FilterChip(selected = r.id == activeRoom?.id, onClick = { activeRoomId = r.id }, label = { Text("${r.name} (${r.members.size})") })
                    }
                }
                if (activeRoom != null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(value = inviteCode, onValueChange = { inviteCode = it }, modifier = Modifier.weight(1f), placeholder = { Text("Friend's invite code") }, singleLine = true)
                        OutlinedButton(onClick = { onInviteMember(activeRoom.id, inviteCode); inviteCode = "" }) { Text("Invite") }
                    }
                    activeRoom.messages.forEach { m ->
                        Text("${m.sender}: ${m.text}", style = MaterialTheme.typography.bodyMedium, color = hc.text)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(value = msgDraft, onValueChange = { msgDraft = it }, modifier = Modifier.weight(1f), placeholder = { Text("Write a private message...") }, singleLine = true)
                        Button(
                            onClick = { onSendRoomMsg(activeRoom.id, msgDraft); msgDraft = "" },
                            colors = ButtonDefaults.buttonColors(containerColor = hc.accent),
                            shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                        ) { Text("Send", color = Color.White) }
                    }
                }
            }
        }
        item {
            HorizonCard {
                Text("1-ON-1 ENCRYPTED DIRECT MESSAGE", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                OutlinedTextField(value = dmPeer, onValueChange = { dmPeer = it }, modifier = Modifier.fillMaxWidth(), placeholder = { Text("Friend's 64-hex public ID") }, singleLine = true)
                state.directMessages.forEach { m ->
                    Text("${m.sender}: ${m.text}", style = MaterialTheme.typography.bodySmall, color = hc.text)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = dmDraft, onValueChange = { dmDraft = it }, modifier = Modifier.weight(1f), placeholder = { Text("Write a direct message...") }, singleLine = true)
                    Button(
                        onClick = { onSendDm(dmPeer, dmDraft); dmDraft = "" },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) { Text("Send DM", color = Color.White) }
                }
            }
        }
    }
}
