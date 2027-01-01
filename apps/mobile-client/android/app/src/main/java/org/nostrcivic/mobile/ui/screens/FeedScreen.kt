package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.state.CivicReactionType
import org.nostrcivic.mobile.state.FeedFilter
import org.nostrcivic.mobile.state.FeedSort
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.state.PhotoAttachment
import org.nostrcivic.mobile.state.SocialPost
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun FeedScreen(
    state: HorizonUiState,
    posts: List<SocialPost>,
    t: (String, String?) -> String,
    onSetFilter: (FeedFilter) -> Unit,
    onSetSort: (FeedSort) -> Unit,
    onPublish: (String, Boolean, String?) -> Unit,
    onLike: (String) -> Unit,
    onReact: (String, CivicReactionType) -> Unit = { id, r -> if (r == CivicReactionType.SUPPORT) onLike(id) },
    onRepost: (String) -> Unit,
    onReply: (String, String) -> Unit,
    onFollow: (String) -> Unit,
    onShare: (SocialPost) -> Unit = {},
    onTakeCameraPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onPickGalleryPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onToggleVoiceRecord: (Boolean, (String) -> Unit) -> Unit
) {
    val hc = LocalHorizonColors.current
    var showCompose by remember { mutableStateOf(false) }
    var draft by remember { mutableStateOf("") }
    var aiFlag by remember { mutableStateOf(false) }
    var attachNote by remember { mutableStateOf<String?>(null) }
    var recording by remember { mutableStateOf(false) }
    val replyDrafts = remember { mutableStateMapOf<String, String>() }
    val expandedReplies = remember { mutableStateMapOf<String, Boolean>() }
    var storiesExpanded by remember { mutableStateOf(false) }

    Box(modifier = Modifier.fillMaxSize().background(hc.bg)) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Sticky X.com Underline Tabs (For You | Following | Nearby) + compact Sort chip
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(hc.bg),
                verticalAlignment = Alignment.CenterVertically
            ) {
                listOf(
                    FeedFilter.FOR_YOU to "For You",
                    FeedFilter.FOLLOWING to t("tabFollowing", "Following"),
                    FeedFilter.NEARBY to t("tabArea", "Nearby")
                ).forEach { (filter, label) ->
                    val selected = state.feedFilter == filter
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .clickable { onSetFilter(filter) }
                            .padding(top = 12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text(
                            label,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (selected) hc.text else hc.muted,
                            fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold
                        )
                        Spacer(Modifier.height(10.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth(0.55f)
                                .height(3.dp)
                                .background(if (selected) hc.accent else Color.Transparent, RoundedCornerShape(999.dp))
                        )
                    }
                }
                TextButton(
                    onClick = {
                        val next = if (state.feedSort == org.nostrcivic.mobile.state.FeedSort.LATEST) {
                            org.nostrcivic.mobile.state.FeedSort.POPULAR
                        } else {
                            org.nostrcivic.mobile.state.FeedSort.LATEST
                        }
                        onSetSort(next)
                    }
                ) {
                    Text(
                        if (state.feedSort == org.nostrcivic.mobile.state.FeedSort.POPULAR) "Top" else "Latest",
                        style = MaterialTheme.typography.bodySmall,
                        color = hc.accent,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
            HorizontalDivider(color = hc.border)

            LazyColumn(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                contentPadding = PaddingValues(bottom = 84.dp)
            ) {
                if (posts.isEmpty()) {
                    item {
                        Text(
                            t("emptyFeed", "No posts here yet. Share the first update for your street!"),
                            color = hc.muted,
                            modifier = Modifier.padding(20.dp)
                        )
                    }
                } else {
                    items(posts, key = { it.id }, contentType = { "feed_post" }) { post ->
                        val isFollowing = post.authorPubkey in state.followingPubkeys
                        val replyDraft = replyDrafts[post.id] ?: ""
                        val repliesOpen = expandedReplies[post.id] == true
                        PostCard(
                            post = post,
                            isFollowing = isFollowing,
                            repliesOpen = repliesOpen,
                            replyDraft = replyDraft,
                            t = t,
                            onToggleReplies = { expandedReplies[post.id] = !repliesOpen },
                            onReplyDraftChange = { replyDrafts[post.id] = it },
                            onReact = { reaction -> onReact(post.id, reaction) },
                            onRepost = { onRepost(post.id) },
                            onFollow = { onFollow(post.authorPubkey) },
                            onShare = { onShare(post) },
                            onSendReply = {
                                if (replyDraft.isNotBlank()) {
                                    onReply(post.id, replyDraft)
                                    replyDrafts[post.id] = ""
                                }
                            }
                        )
                        HorizontalDivider(color = hc.border)
                    }
                }
                if (!state.airMode) {
                    item(key = "stories_collapse") {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { storiesExpanded = !storiesExpanded }
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                if (storiesExpanded) "Hide Local Moments ▾" else "Local Moments (Stories) ▸",
                                style = MaterialTheme.typography.bodySmall,
                                color = hc.accent,
                                fontWeight = FontWeight.SemiBold
                            )
                            if (storiesExpanded) {
                                Text(
                                    "Tap + to share a quick note, photo, or 15s voice moment with your neighborhood.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = hc.muted
                                )
                            }
                        }
                    }
                }
            }
        }

        // Floating '+' compose button (matches Web PWA v38 mobile FAB!)
        FloatingActionButton(
            onClick = { showCompose = true },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(16.dp),
            containerColor = hc.accent2,
            contentColor = Color.White,
            shape = CircleShape
        ) {
            Text("+", style = MaterialTheme.typography.titleLarge, color = Color.White)
        }
    }

    if (showCompose) {
        AlertDialog(
            onDismissRequest = { showCompose = false },
            containerColor = hc.surface,
            title = { Text("New Post", color = hc.text, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = draft,
                        onValueChange = { if (it.length <= 500) draft = it },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text(t("postPlaceholder", "What's happening nearby?")) },
                        shape = RoundedCornerShape(HorizonShapeTokens.inputDp.dp),
                        minLines = 3
                    )
                    if (attachNote != null) {
                        Text(attachNote!!, style = MaterialTheme.typography.bodySmall, color = hc.green)
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = aiFlag, onCheckedChange = { aiFlag = it })
                        Text("Mark as AI-generated / edited", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedButton(onClick = { onTakeCameraPhoto { att -> attachNote = att.note } }) {
                            Text(t("btnCamera", "Camera"))
                        }
                        OutlinedButton(onClick = { onPickGalleryPhoto { att -> attachNote = att.note } }) {
                            Text(t("btnPhoto", "Photo"))
                        }
                        OutlinedButton(onClick = {
                            val nextRec = !recording
                            recording = nextRec
                            onToggleVoiceRecord(nextRec) { note ->
                                recording = false
                                attachNote = note
                            }
                        }) {
                            Text(if (recording) t("btnStopVoice", "Stop") else t("btnVoice", "Voice"))
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        if (draft.isNotBlank()) {
                            onPublish(draft, aiFlag, attachNote)
                            draft = ""
                            aiFlag = false
                            attachNote = null
                            showCompose = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(t("btnPost", "Post"), color = Color.White, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showCompose = false }) { Text("Cancel", color = hc.muted) }
            }
        )
    }
}

@Composable
private fun PostCard(
    post: SocialPost,
    isFollowing: Boolean,
    repliesOpen: Boolean,
    replyDraft: String,
    t: (String, String?) -> String,
    onToggleReplies: () -> Unit,
    onReplyDraftChange: (String) -> Unit,
    onReact: (CivicReactionType) -> Unit,
    onRepost: () -> Unit,
    onFollow: () -> Unit,
    onShare: () -> Unit,
    onSendReply: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var reactionMenuOpen by remember { mutableStateOf(false) }
    val totalReactions = CivicReactionType.entries.sumOf { r ->
        post.reactionCounts[r] ?: if (r == CivicReactionType.SUPPORT) post.likes else 0
    }
    val activeReaction = post.myReactions.firstOrNull()
        ?: if (post.likedByMe) CivicReactionType.SUPPORT else null

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(hc.accentSoft)
                        .border(1.dp, hc.border, CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    Text(post.author.take(1).uppercase(), color = hc.accent, fontWeight = FontWeight.Bold)
                }
                Column {
                    Text(post.author, style = MaterialTheme.typography.titleMedium, color = hc.text, fontWeight = FontWeight.Bold)
                    Text(
                        "${post.wardId}${if (post.fromRelay) " · Live" else ""}",
                        style = MaterialTheme.typography.bodySmall,
                        color = hc.muted
                    )
                }
            }
            if (post.authorPubkey != "self") {
                TextButton(onClick = onFollow) {
                    Text(if (isFollowing) t("followingBtn", "Following") else t("followBtn", "Follow"), color = hc.accent)
                }
            }
        }
        Text(post.text, style = MaterialTheme.typography.bodyMedium, color = hc.text)
        if (post.aiEdited) {
            Text("AI-generated / edited", style = MaterialTheme.typography.bodySmall, color = hc.amber)
        }
        if (post.attachmentNote != null) {
            Text(post.attachmentNote, style = MaterialTheme.typography.bodySmall, color = hc.green)
        }

        // Single clean X.com 4-action row (Reply · Repost · Expandable 7-Reaction Picker · Share)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            TextButton(onClick = onToggleReplies) {
                Text("💬 ${post.replies.size}", color = hc.muted, style = MaterialTheme.typography.bodySmall)
            }
            TextButton(onClick = onRepost) {
                Text(
                    "↻ ${post.reposts}",
                    color = if (post.repostedByMe) hc.green else hc.muted,
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Box {
                TextButton(
                    onClick = { reactionMenuOpen = true },
                    modifier = Modifier.semantics { contentDescription = "Choose reaction" }
                ) {
                    val emoji = activeReaction?.emoji ?: "♡"
                    Text(
                        "$emoji $totalReactions",
                        color = if (activeReaction != null) hc.accent else hc.muted,
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = if (activeReaction != null) FontWeight.Bold else FontWeight.Normal
                    )
                }
                DropdownMenu(expanded = reactionMenuOpen, onDismissRequest = { reactionMenuOpen = false }) {
                    CivicReactionType.entries.forEach { reaction ->
                        val count = post.reactionCounts[reaction]
                            ?: if (reaction == CivicReactionType.SUPPORT) post.likes else 0
                        val label = t(reaction.labelKey, reaction.defaultLabel)
                        DropdownMenuItem(
                            text = { Text("${reaction.emoji}  $label${if (count > 0) " ($count)" else ""}") },
                            onClick = {
                                reactionMenuOpen = false
                                onReact(reaction)
                            }
                        )
                    }
                }
            }
            TextButton(onClick = onShare) {
                Text("↗", color = hc.muted, style = MaterialTheme.typography.bodySmall)
            }
        }

        if (repliesOpen) {
            post.replies.forEach { r ->
                Text("${r.author}: ${r.text}", style = MaterialTheme.typography.bodySmall, color = hc.muted)
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = replyDraft,
                    onValueChange = onReplyDraftChange,
                    modifier = Modifier.weight(1f),
                    placeholder = { Text(t("replyPlaceholder", "Write a reply...")) },
                    singleLine = true,
                    shape = RoundedCornerShape(999.dp)
                )
                Button(
                    onClick = onSendReply,
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(t("sendReply", "Send"), color = Color.White)
                }
            }
        }
    }
}
