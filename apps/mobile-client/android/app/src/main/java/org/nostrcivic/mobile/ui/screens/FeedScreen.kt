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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.state.CivicReactionType
import org.nostrcivic.mobile.state.FeedFilter
import org.nostrcivic.mobile.state.FeedSort
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.state.PhotoAttachment
import org.nostrcivic.mobile.state.SocialPost
import org.nostrcivic.mobile.ui.components.HorizonCard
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
    onTakeCameraPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onPickGalleryPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onToggleVoiceRecord: (Boolean, (String) -> Unit) -> Unit
) {
    val hc = LocalHorizonColors.current
    var draft by remember { mutableStateOf("") }
    var aiFlag by remember { mutableStateOf(false) }
    var attachNote by remember { mutableStateOf<String?>(null) }
    var recording by remember { mutableStateOf(false) }
    val replyDrafts = remember { mutableStateMapOf<String, String>() }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Stories Strip
        item {
            HorizonCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(t("storiesHeading", "Voice & Photo Stories").uppercase(), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = hc.muted)
                    Text("15s Voice · Photos", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    listOf("+" to t("addStory", "Add Story"), "A" to "Ananya", "R" to "Rohan", "L" to "Lakshmi").forEach { (glyph, name) ->
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Box(
                                modifier = Modifier
                                    .size(54.dp)
                                    .clip(CircleShape)
                                    .background(Brush.linearGradient(listOf(hc.accent, hc.accent2)))
                                    .padding(2.dp)
                                    .clip(CircleShape)
                                    .background(hc.surface2)
                                    .clickable {
                                        if (glyph == "+") onTakeCameraPhoto { att -> attachNote = att.note }
                                    },
                                contentAlignment = Alignment.Center
                            ) {
                                Text(glyph, color = hc.text, fontWeight = FontWeight.Bold)
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(name, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                        }
                    }
                }
            }
        }

        // Composer Card
        item {
            HorizonCard {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { if (it.length <= 500) draft = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text(t("postPlaceholder", "What's happening nearby?")) },
                    shape = RoundedCornerShape(HorizonShapeTokens.inputDp.dp),
                    minLines = 2
                )
                if (attachNote != null) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(hc.accentSoft)
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(attachNote!!, style = MaterialTheme.typography.bodySmall, color = hc.text, modifier = Modifier.weight(1f))
                        TextButton(onClick = { attachNote = null }) { Text("Remove") }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = aiFlag, onCheckedChange = { aiFlag = it })
                    Text("Mark as AI-generated / edited", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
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
                        Text(
                            if (recording) t("btnStopVoice", "Stop") else t("btnVoice", "Voice 15s"),
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End
                ) {
                    Button(
                        onClick = {
                            if (draft.isNotBlank()) {
                                onPublish(draft, aiFlag, attachNote)
                                draft = ""
                                aiFlag = false
                                attachNote = null
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) {
                        Text(t("btnPost", "Post"), color = Color.White, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // Filter & Sort Rows (two clean rows so zero chips clip on narrow phones!)
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = state.feedFilter == FeedFilter.FOR_YOU,
                        onClick = { onSetFilter(FeedFilter.FOR_YOU) },
                        label = { Text("For You") }
                    )
                    FilterChip(
                        selected = state.feedFilter == FeedFilter.FOLLOWING,
                        onClick = { onSetFilter(FeedFilter.FOLLOWING) },
                        label = { Text(t("tabFollowing", "Following")) }
                    )
                    FilterChip(
                        selected = state.feedFilter == FeedFilter.NEARBY,
                        onClick = { onSetFilter(FeedFilter.NEARBY) },
                        label = { Text(t("tabArea", "Nearby")) }
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FeedSort.entries.forEach { sort ->
                        FilterChip(
                            selected = state.feedSort == sort,
                            onClick = { onSetSort(sort) },
                            label = {
                                Text(
                                    when (sort) {
                                        FeedSort.LATEST -> "Latest"
                                        FeedSort.LIKES -> "Likes"
                                        FeedSort.NEARBY -> "Area"
                                        FeedSort.POPULAR -> "Popular"
                                    }
                                )
                            }
                        )
                    }
                }
            }
        }

        // Stream Cards
        if (posts.isEmpty()) {
            item {
                HorizonCard {
                    Text(t("emptyFeed", "No posts here yet. Share the first update for your street!"), color = hc.muted)
                }
            }
        } else {
            items(posts, key = { it.id }, contentType = { "feed_post" }) { post ->
                val isFollowing = post.authorPubkey in state.followingPubkeys
                val replyDraft = replyDrafts[post.id] ?: ""
                PostCard(
                    post = post,
                    isFollowing = isFollowing,
                    replyDraft = replyDraft,
                    t = t,
                    onReplyDraftChange = { replyDrafts[post.id] = it },
                    onLike = { onLike(post.id) },
                    onReact = { reaction -> onReact(post.id, reaction) },
                    onRepost = { onRepost(post.id) },
                    onFollow = { onFollow(post.authorPubkey) },
                    onSendReply = {
                        if (replyDraft.isNotBlank()) {
                            onReply(post.id, replyDraft)
                            replyDrafts[post.id] = ""
                        }
                    }
                )
            }
        }
    }
}

@Composable
private fun PostCard(
    post: SocialPost,
    isFollowing: Boolean,
    replyDraft: String,
    t: (String, String?) -> String,
    onReplyDraftChange: (String) -> Unit,
    onLike: () -> Unit,
    onReact: (CivicReactionType) -> Unit,
    onRepost: () -> Unit,
    onFollow: () -> Unit,
    onSendReply: () -> Unit
) {
    val hc = LocalHorizonColors.current
    HorizonCard {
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
                    Text(post.author, style = MaterialTheme.typography.titleMedium, color = hc.text)
                    Text(
                        "${post.wardId} · ${if (post.reporterRole == "visitor") "Visitor" else "Resident"}${if (post.fromRelay) " · Live" else ""}",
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
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            CivicReactionType.entries.forEach { reaction ->
                val isActive = reaction in post.myReactions || (reaction == CivicReactionType.SUPPORT && post.likedByMe)
                val count = post.reactionCounts[reaction]
                    ?: if (reaction == CivicReactionType.SUPPORT) post.likes else 0
                val reactionLabel = t(reaction.labelKey, reaction.defaultLabel)
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(if (isActive) hc.accentSoft else hc.surface2)
                        .border(1.dp, if (isActive) hc.accent else hc.border, RoundedCornerShape(999.dp))
                        .semantics {
                            contentDescription = if (count > 0) "$reactionLabel ($count)" else reactionLabel
                        }
                        .clickable { onReact(reaction) }
                        .padding(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = if (count > 0) "${reaction.emoji} $count" else reaction.emoji,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (isActive) hc.accent else hc.text
                    )
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = onRepost) {
                val label = if (post.repostedByMe) t("undoRepostBtn", "Undo Repost") else t("repostBtn", "Repost")
                Text("$label (${post.reposts})", color = if (post.repostedByMe) hc.accent else hc.muted)
            }
        }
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
                shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
            )
            Button(
                onClick = onSendReply,
                colors = ButtonDefaults.buttonColors(containerColor = hc.accent),
                shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
            ) {
                Text(t("sendReply", "Send"), color = Color.White)
            }
        }
    }
}
