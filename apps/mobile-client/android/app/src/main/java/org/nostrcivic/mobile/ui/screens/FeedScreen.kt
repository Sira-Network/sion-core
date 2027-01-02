package org.nostrcivic.mobile.ui.screens

import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Create
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Email
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Notifications
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.security.MediaAttachment
import org.nostrcivic.mobile.security.MediaImetaParser
import org.nostrcivic.mobile.security.MediaKind
import org.nostrcivic.mobile.state.CivicReactionType
import org.nostrcivic.mobile.state.FeedFilter
import org.nostrcivic.mobile.state.FeedSort
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.state.MAX_REPLY_CHARS
import org.nostrcivic.mobile.state.PhotoAttachment
import org.nostrcivic.mobile.state.PostInteractionEvaluator
import org.nostrcivic.mobile.state.PostInteractionGate
import org.nostrcivic.mobile.state.SocialPost
import org.nostrcivic.mobile.state.orderThreadReplies
import org.nostrcivic.mobile.state.matchesMutedRule
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

internal object BlossomBitmapCache {
    private const val MAX_BYTES = 16 * 1024 * 1024
    val lru = object : LruCache<String, ImageBitmap>(MAX_BYTES) {
        override fun sizeOf(key: String, value: ImageBitmap): Int =
            (value.width * value.height * 4).coerceAtLeast(1024)
    }
    fun clear() = lru.evictAll()
}

@Composable
fun FeedScreen(
    state: HorizonUiState,
    posts: List<SocialPost>,
    t: (String, String?) -> String,
    onSetFilter: (FeedFilter) -> Unit,
    onSetSort: (FeedSort) -> Unit,
    onPublish: (String, Boolean, String?) -> Unit,
    onPublishWithAttachment: ((String, Boolean, String?, PhotoAttachment?) -> Unit)? = null,
    onLike: (String) -> Unit,
    onReact: (String, CivicReactionType) -> Unit = { id, r -> if (r == CivicReactionType.SUPPORT) onLike(id) },
    onRepost: (String) -> Unit,
    onReply: (String, String, String?) -> Unit,
    onFollow: (String) -> Unit,
    onShare: (SocialPost) -> Unit = {},
    onCopyLink: (SocialPost) -> Unit = {},
    onCopyText: (SocialPost) -> Unit = {},
    onSendViaChat: (SocialPost, String?, String?) -> Unit = { _, _, _ -> },
    onToggleBookmark: (String) -> Unit = {},
    onTogglePin: (String) -> Unit = {},
    onTranslate: (SocialPost) -> Unit = {},
    onToggleMuteThread: (String) -> Unit = {},
    onOpenMutedWords: () -> Unit = {},
    onSaveInteractionGate: (String, PostInteractionGate) -> Unit = { _, _ -> },
    onSetComposerGate: (PostInteractionGate) -> Unit = {},
    onStartQuotePost: (SocialPost) -> Unit = {},
    onClearQuotePost: () -> Unit = {},
    onDeletePost: (String) -> Unit = {},
    onOpenProfile: (String) -> Unit = {},
    onConfirmFollowToReply: (String) -> Unit = {},
    onQuickCreateList: () -> Unit = {},
    onRevealMutedPost: (String) -> Unit = {},
    myPubkeyHex: String = "",
    signedIn: Boolean = false,
    onOpenSignIn: () -> Unit = {},
    onClearFocusedPost: () -> Unit = {},
    onLoadMediaBytes: suspend (String) -> ByteArray? = { null },
    onOpenVerifiedMediaUrl: (String) -> Unit = {},
    onTakeCameraPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onPickGalleryPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onToggleVoiceRecord: (Boolean, (String) -> Unit) -> Unit
) {
    val hc = LocalHorizonColors.current
    var showCompose by remember { mutableStateOf(false) }
    var draft by remember { mutableStateOf("") }
    var aiFlag by remember { mutableStateOf(false) }
    var attachNote by remember { mutableStateOf<String?>(null) }
    var photoAttachment by remember { mutableStateOf<PhotoAttachment?>(null) }
    var recording by remember { mutableStateOf(false) }
    val replyDrafts = remember { mutableStateMapOf<String, String>() }
    val expandedReplies = remember { mutableStateMapOf<String, Boolean>() }
    var storiesExpanded by remember { mutableStateOf(false) }
    var activePdfPreview by remember { mutableStateOf<MediaAttachment?>(null) }
    var editingGatePostId by remember { mutableStateOf<String?>(null) }
    var editingComposerGate by remember { mutableStateOf(false) }
    var pendingDeletePostId by remember { mutableStateOf<String?>(null) }
    var pendingChatSharePost by remember { mutableStateOf<SocialPost?>(null) }
    var activeReplyModalPost by remember { mutableStateOf<Pair<SocialPost, org.nostrcivic.mobile.state.SocialReply?>?>(null) }
    val replyTargets = remember { mutableStateMapOf<String, Pair<String, String>>() } // postId -> (parentId, author)

    LaunchedEffect(state.composerQuotePost) {
        if (state.composerQuotePost != null) showCompose = true
    }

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
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            softWrap = false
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
                if (state.focusedPostId != null || state.focusedPostStatus != null) {
                    item(key = "focused_post_banner") {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(hc.accentSoft)
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    "Shared Post",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = hc.accent,
                                    fontWeight = FontWeight.Bold
                                )
                                TextButton(onClick = onClearFocusedPost) {
                                    Text("Back to all posts", color = hc.accent, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                            if (state.focusedPostStatus != null) {
                                Text(state.focusedPostStatus, color = hc.text, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        HorizontalDivider(color = hc.border)
                    }
                }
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
                        val repliesOpen = expandedReplies[post.id] == true || state.focusedPostId == post.id
                        val gate = state.postGates[post.id.lowercase()]
                        val isOwn = post.authorPubkey == "self" || (myPubkeyHex.isNotBlank() && post.authorPubkey.equals(myPubkeyHex, ignoreCase = true))
                        val isMuted = !isOwn && (post.id.lowercase() !in state.revealedMutedPostIds) &&
                            (post.id.lowercase() in state.mutedThreadIds || matchesMutedRule(post.text, state.mutedWords))
                        val gateEval = PostInteractionEvaluator.evaluate(
                            post = post,
                            gate = gate,
                            viewerPubkey = myPubkeyHex,
                            signedIn = signedIn,
                            viewerFollowsAuthor = isFollowing,
                            isPublicFollower = post.authorPubkey.lowercase() in state.myPublicFollows,
                            hasScopedFollowAttestation = post.authorPubkey.lowercase() in state.myScopedFollowAttestations
                        )
                        val quotedPost = post.quotedPostId?.let { qid ->
                            state.posts.firstOrNull { it.id.equals(qid, ignoreCase = true) }
                        }
                        PostCard(
                            post = post,
                            isOwnPost = isOwn,
                            isFollowing = isFollowing,
                            isBookmarked = post.id.lowercase() in state.bookmarkedPostIds,
                            isPinned = state.pinnedPostByPubkey[post.authorPubkey.lowercase()] == post.id.lowercase(),
                            isThreadMuted = post.id.lowercase() in state.mutedThreadIds,
                            isMutedPost = isMuted && state.focusedPostId == post.id,
                            gate = gate,
                            gateEval = gateEval,
                            quotedPost = quotedPost,
                            translationState = state.translatedPosts[post.id],
                            isTranslating = post.id in state.translatingPostIds,
                            replyTarget = replyTargets[post.id],
                            repliesOpen = repliesOpen,
                            replyDraft = replyDraft,
                            t = t,
                            onToggleReplies = { expandedReplies[post.id] = !repliesOpen },
                            onOpenReplyModal = { parentReply -> activeReplyModalPost = post to parentReply },
                            onReplyDraftChange = { if (it.length <= MAX_REPLY_CHARS) replyDrafts[post.id] = it },
                            onSelectReplyTarget = { pid, author ->
                                replyTargets[post.id] = pid to author
                                expandedReplies[post.id] = true
                            },
                            onClearReplyTarget = { replyTargets.remove(post.id) },
                            onReact = { reaction -> onReact(post.id, reaction) },
                            onRepost = { onRepost(post.id) },
                            onQuotePost = { onStartQuotePost(post) },
                            onBookmark = { onToggleBookmark(post.id) },
                            onFollow = { onFollow(post.authorPubkey) },
                            onOpenProfile = { onOpenProfile(post.authorPubkey) },
                            onShareSystem = { onShare(post) },
                            onCopyLink = { onCopyLink(post) },
                            onCopyText = { onCopyText(post) },
                            onSendViaChat = { pendingChatSharePost = post },
                            onTranslate = { onTranslate(post) },
                            onTogglePin = { onTogglePin(post.id) },
                            onToggleMuteThread = { onToggleMuteThread(post.id) },
                            onOpenMutedWords = onOpenMutedWords,
                            onEditInteraction = { editingGatePostId = post.id.lowercase() },
                            onRequestDelete = { pendingDeletePostId = post.id },
                            onConfirmFollowToReply = { onConfirmFollowToReply(post.authorPubkey) },
                            onRevealMuted = { onRevealMutedPost(post.id) },
                            onOpenSignIn = onOpenSignIn,
                            onLoadMediaBytes = onLoadMediaBytes,
                            onOpenVerifiedMediaUrl = onOpenVerifiedMediaUrl,
                            onPreviewPdf = { att -> activePdfPreview = att },
                            onSendReply = {
                                if (replyDraft.isNotBlank()) {
                                    onReply(post.id, replyDraft, replyTargets[post.id]?.first)
                                    replyDrafts[post.id] = ""
                                    replyTargets.remove(post.id)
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
                    state.composerQuotePost?.let { qp ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(hc.surface2)
                                .border(1.dp, hc.border, RoundedCornerShape(10.dp))
                                .padding(8.dp)
                        ) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text("Quoting ${qp.author}", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, color = hc.text)
                                TextButton(onClick = onClearQuotePost) { Text("×", color = hc.muted) }
                            }
                            Text(qp.text.take(120), style = MaterialTheme.typography.bodySmall, color = hc.muted)
                        }
                    }
                    OutlinedButton(onClick = { editingComposerGate = true }) {
                        val lbl = when (state.composerGate.replyMode) {
                            "nobody" -> "Nobody can reply"
                            "restricted" -> "Replies restricted"
                            else -> "Anyone can reply"
                        }
                        Text("$lbl ▾", color = hc.accent, style = MaterialTheme.typography.bodySmall)
                    }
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
                        OutlinedButton(onClick = { onTakeCameraPhoto { att -> attachNote = att.note; photoAttachment = att } }) {
                            Text(t("btnCamera", "Camera"))
                        }
                        OutlinedButton(onClick = { onPickGalleryPhoto { att -> attachNote = att.note; photoAttachment = att } }) {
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
                            if (onPublishWithAttachment != null) {
                                onPublishWithAttachment(draft, aiFlag, attachNote, photoAttachment)
                            } else {
                                onPublish(draft, aiFlag, attachNote)
                            }
                            draft = ""
                            aiFlag = false
                            attachNote = null
                            photoAttachment = null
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

    activePdfPreview?.let { pdf ->
        AlertDialog(
            onDismissRequest = { activePdfPreview = null },
            containerColor = hc.surface,
            title = { Text("PDF · ${pdf.filename}", color = hc.text, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "Type: ${pdf.mimeType}${MediaImetaParser.formatAttachmentBytes(pdf.sizeBytes).takeIf { it.isNotEmpty() }?.let { " · $it" } ?: ""}",
                        style = MaterialTheme.typography.bodySmall,
                        color = hc.text
                    )
                    if (pdf.alt.isNotBlank()) {
                        Text(pdf.alt, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                    if (pdf.sha256.isNotBlank()) {
                        Text(
                            "SHA-256: ${pdf.sha256}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = hc.muted
                        )
                    }
                    Text(
                        "Opens safely in your device's PDF viewer over verified HTTPS.",
                        style = MaterialTheme.typography.bodySmall,
                        color = hc.muted
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onOpenVerifiedMediaUrl(pdf.url)
                        activePdfPreview = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                ) {
                    Text("Open in PDF Viewer", color = Color.White)
                }
            },
            dismissButton = {
                TextButton(onClick = { activePdfPreview = null }) {
                    Text("Close", color = hc.muted)
                }
            }
        )
    }

    if (editingComposerGate) {
        PostInteractionSettingsDialog(
            initialGate = state.composerGate,
            userLists = state.userLists,
            onQuickCreateList = {
                editingComposerGate = false
                showCompose = false
                onQuickCreateList()
            },
            onSave = { updated ->
                onSetComposerGate(updated)
                editingComposerGate = false
            },
            onDismiss = { editingComposerGate = false }
        )
    }

    editingGatePostId?.let { pid ->
        val cur = state.postGates[pid] ?: PostInteractionGate(postId = pid)
        PostInteractionSettingsDialog(
            initialGate = cur,
            userLists = state.userLists,
            onQuickCreateList = {
                editingGatePostId = null
                onQuickCreateList()
            },
            onSave = { updated ->
                onSaveInteractionGate(pid, updated)
                editingGatePostId = null
            },
            onDismiss = { editingGatePostId = null }
        )
    }

    pendingDeletePostId?.let { delId ->
        DeletePostConfirmDialog(
            onConfirm = {
                onDeletePost(delId)
                pendingDeletePostId = null
            },
            onDismiss = { pendingDeletePostId = null }
        )
    }

    activeReplyModalPost?.let { (post, parentReply) ->
        val gate = state.postGates[post.id.lowercase()]
        val isFollowing = post.authorPubkey in state.followingPubkeys
        val gateEval = PostInteractionEvaluator.evaluate(
            post = post,
            gate = gate,
            viewerPubkey = myPubkeyHex,
            signedIn = signedIn,
            viewerFollowsAuthor = isFollowing,
            isPublicFollower = post.authorPubkey.lowercase() in state.myPublicFollows,
            hasScopedFollowAttestation = post.authorPubkey.lowercase() in state.myScopedFollowAttestations
        )
        val pName = parentReply?.author?.ifBlank { "Neighbor" } ?: post.author
        val pHandle = if (parentReply != null) "@${parentReply.pubkey.take(8)}" else post.authorHandle.ifBlank { "@${post.authorPubkey.take(8)}" }
        val pText = parentReply?.text ?: post.text
        ReplyComposerModal(
            parentName = pName,
            parentHandle = pHandle,
            parentText = pText,
            myInitials = state.displayName.take(2).ifBlank { "S" },
            canReply = gateEval.canReply,
            replyReason = gateEval.replyReason,
            needsFollowProof = gateEval.needsFollowProof,
            onConfirmFollowToReply = { onConfirmFollowToReply(post.authorPubkey) },
            onSubmitReply = { txt ->
                onReply(post.id, txt, parentReply?.id)
                expandedReplies[post.id] = true
            },
            onDismiss = { activeReplyModalPost = null }
        )
    }

    pendingChatSharePost?.let { target ->
        SendViaChatDialog(
            post = target,
            chatRooms = state.chatRooms,
            onSendToRoom = { roomId ->
                onSendViaChat(target, roomId, null)
                pendingChatSharePost = null
            },
            onSendToPubkey = { pk ->
                onSendViaChat(target, null, pk)
                pendingChatSharePost = null
            },
            onDismiss = { pendingChatSharePost = null }
        )
    }
}

@Composable
private fun PostCard(
    post: SocialPost,
    isOwnPost: Boolean,
    isFollowing: Boolean,
    isBookmarked: Boolean,
    isPinned: Boolean,
    isThreadMuted: Boolean,
    isMutedPost: Boolean,
    gate: PostInteractionGate?,
    gateEval: org.nostrcivic.mobile.state.PostInteractionEvaluation,
    quotedPost: SocialPost?,
    translationState: org.nostrcivic.mobile.state.PostTranslationState?,
    isTranslating: Boolean,
    replyTarget: Pair<String, String>?,
    repliesOpen: Boolean,
    replyDraft: String,
    t: (String, String?) -> String,
    onToggleReplies: () -> Unit,
    onOpenReplyModal: (org.nostrcivic.mobile.state.SocialReply?) -> Unit,
    onReplyDraftChange: (String) -> Unit,
    onSelectReplyTarget: (String, String) -> Unit,
    onClearReplyTarget: () -> Unit,
    onReact: (CivicReactionType) -> Unit,
    onRepost: () -> Unit,
    onQuotePost: () -> Unit,
    onBookmark: () -> Unit,
    onFollow: () -> Unit,
    onOpenProfile: () -> Unit,
    onShareSystem: () -> Unit,
    onCopyLink: () -> Unit,
    onCopyText: () -> Unit,
    onSendViaChat: () -> Unit,
    onTranslate: () -> Unit,
    onTogglePin: () -> Unit,
    onToggleMuteThread: () -> Unit,
    onOpenMutedWords: () -> Unit,
    onEditInteraction: () -> Unit,
    onRequestDelete: () -> Unit,
    onConfirmFollowToReply: () -> Unit,
    onRevealMuted: () -> Unit,
    onOpenSignIn: () -> Unit,
    onLoadMediaBytes: suspend (String) -> ByteArray? = { null },
    onOpenVerifiedMediaUrl: (String) -> Unit = {},
    onPreviewPdf: (MediaAttachment) -> Unit = {},
    onSendReply: () -> Unit
) {
    val hc = LocalHorizonColors.current
    var reactionMenuOpen by remember { mutableStateOf(false) }
    var repostMenuOpen by remember { mutableStateOf(false) }
    var shareMenuOpen by remember { mutableStateOf(false) }
    var moreMenuOpen by remember { mutableStateOf(false) }
    val totalReactions = CivicReactionType.entries.sumOf { r ->
        post.reactionCounts[r] ?: if (r == CivicReactionType.SUPPORT) post.likes else 0
    }
    val activeReaction = post.myReactions.firstOrNull()
        ?: if (post.likedByMe) CivicReactionType.SUPPORT else null

    if (!gateEval.visibleToViewer && !isOwnPost) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("This post is only visible to signed-in SiON members.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
            Button(onClick = onOpenSignIn, colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)) {
                Text("Sign In to View", color = Color.White)
            }
        }
        return
    }
    if (isMutedPost) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("This post matches a muted word or thread.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
            OutlinedButton(onClick = onRevealMuted) { Text("Show anyway", color = hc.accent) }
        }
        return
    }

    val orderedReplies = remember(post.id, post.replies) { orderThreadReplies(post, post.replies) }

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
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.clickable { onOpenProfile() }
            ) {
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
                        listOf(post.authorHandle, post.wardId, if (post.fromRelay) "Live" else "")
                            .filter { it.isNotBlank() }
                            .joinToString(" · "),
                        style = MaterialTheme.typography.bodySmall,
                        color = hc.muted
                    )
                }
            }
            if (!isOwnPost && post.authorPubkey != "self") {
                TextButton(onClick = onFollow) {
                    Text(if (isFollowing) t("followingBtn", "Following") else t("followBtn", "Follow"), color = hc.accent)
                }
            }
        }
        Text(post.text, style = MaterialTheme.typography.bodyMedium, color = hc.text)
        if (isTranslating) {
            Text("Translating...", style = MaterialTheme.typography.bodySmall, color = hc.muted)
        } else if (translationState != null && !translationState.showOriginal) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(hc.surface2)
                    .border(1.dp, hc.border, RoundedCornerShape(10.dp))
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Translated from ${translationState.sourceLang}", style = MaterialTheme.typography.labelSmall, color = hc.muted)
                    TextButton(onClick = onTranslate) { Text("Show original", color = hc.accent, style = MaterialTheme.typography.labelSmall) }
                }
                Text(translationState.text, style = MaterialTheme.typography.bodyMedium, color = hc.text)
            }
        }
        if (post.quotedPostId != null) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(hc.surface2)
                    .border(1.dp, hc.border, RoundedCornerShape(12.dp))
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (quotedPost != null) {
                    Text("${quotedPost.author} ${quotedPost.authorHandle}", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, color = hc.text)
                    Text(quotedPost.text.take(280), style = MaterialTheme.typography.bodySmall, color = hc.text)
                } else {
                    Text("Quoted post (${post.quotedPostId.take(10)}…)", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
            }
        }
        if (post.aiEdited) {
            Text("AI-generated / edited", style = MaterialTheme.typography.bodySmall, color = hc.amber)
        }
        if (post.attachmentNote != null) {
            Text(post.attachmentNote, style = MaterialTheme.typography.bodySmall, color = hc.green)
        }
        for (att in post.mediaAttachments) {
            MediaAttachmentCard(
                att = att,
                onLoadMediaBytes = onLoadMediaBytes,
                onOpenVerifiedMediaUrl = onOpenVerifiedMediaUrl,
                onPreviewPdf = onPreviewPdf
            )
        }
        for (qm in post.quarantinedMedia) {
            Text(
                "Queued for safety review: ${qm.filename}",
                style = MaterialTheme.typography.bodySmall,
                color = hc.muted
            )
        }

        // Bluesky-parity action bar (Reply · Repost/Quote · React · Bookmark · Share Menu · More ••• Menu)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            TextButton(onClick = { onOpenReplyModal(null) }) {
                Text("💬 ${orderedReplies.size}", color = hc.muted, style = MaterialTheme.typography.bodySmall)
            }
            Box {
                TextButton(onClick = { repostMenuOpen = true }) {
                    Text(
                        "↻ ${post.reposts}",
                        color = if (post.repostedByMe) hc.green else hc.muted,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                DropdownMenu(expanded = repostMenuOpen, onDismissRequest = { repostMenuOpen = false }) {
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text(if (post.repostedByMe) t("undoRepostBtn", "Undo Repost") else t("repostBtn", "Repost")) },
                        onClick = { repostMenuOpen = false; onRepost() }
                    )
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Create, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text(if (gateEval.canQuote) "Quote post" else "Quote posts disabled") },
                        enabled = gateEval.canQuote,
                        onClick = { repostMenuOpen = false; onQuotePost() }
                    )
                }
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
            TextButton(onClick = onBookmark) {
                Text(
                    if (isBookmarked) "🔖" else "📑",
                    color = if (isBookmarked) hc.accent else hc.muted,
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Box {
                TextButton(onClick = { shareMenuOpen = true }) {
                    Text("↗", color = hc.muted, style = MaterialTheme.typography.bodySmall)
                }
                DropdownMenu(expanded = shareMenuOpen, onDismissRequest = { shareMenuOpen = false }) {
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Email, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text("Send via chat") },
                        onClick = { shareMenuOpen = false; onSendViaChat() }
                    )
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text("Share via...") },
                        onClick = { shareMenuOpen = false; onShareSystem() }
                    )
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Info, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text("Copy link to post") },
                        onClick = { shareMenuOpen = false; onCopyLink() }
                    )
                    if (gate?.loggedInOnly == true) {
                        HorizontalDivider(color = hc.border)
                        DropdownMenuItem(
                            leadingIcon = { Icon(Icons.Outlined.Lock, contentDescription = null, modifier = Modifier.size(16.dp), tint = hc.muted) },
                            text = { Text("Note: This post is only visible to logged-in users.", style = MaterialTheme.typography.labelSmall, color = hc.muted) },
                            enabled = false,
                            onClick = {}
                        )
                    }
                }
            }
            Box {
                TextButton(onClick = { moreMenuOpen = true }) {
                    Text("•••", color = hc.muted, style = MaterialTheme.typography.bodySmall)
                }
                DropdownMenu(expanded = moreMenuOpen, onDismissRequest = { moreMenuOpen = false }) {
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Edit, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text(if (translationState != null && !translationState.showOriginal) "Show original" else "Translate") },
                        onClick = { moreMenuOpen = false; onTranslate() }
                    )
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Info, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text("Copy post text") },
                        onClick = { moreMenuOpen = false; onCopyText() }
                    )
                    if (isOwnPost) {
                        HorizontalDivider(color = hc.border)
                        DropdownMenuItem(
                            leadingIcon = { Icon(Icons.Outlined.Star, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                            text = { Text(if (isPinned) "Unpin from your profile" else "Pin to your profile") },
                            onClick = { moreMenuOpen = false; onTogglePin() }
                        )
                        DropdownMenuItem(
                            leadingIcon = { Icon(Icons.Outlined.Settings, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                            text = { Text("Edit interaction settings") },
                            onClick = { moreMenuOpen = false; onEditInteraction() }
                        )
                    }
                    HorizontalDivider(color = hc.border)
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Notifications, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text(if (isThreadMuted) "Unmute thread" else "Mute thread") },
                        onClick = { moreMenuOpen = false; onToggleMuteThread() }
                    )
                    DropdownMenuItem(
                        leadingIcon = { Icon(Icons.Outlined.Settings, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.muted) },
                        text = { Text("Mute words & tags") },
                        onClick = { moreMenuOpen = false; onOpenMutedWords() }
                    )
                    if (isOwnPost) {
                        HorizontalDivider(color = hc.border)
                        DropdownMenuItem(
                            leadingIcon = { Icon(Icons.Outlined.Delete, contentDescription = null, modifier = Modifier.size(18.dp), tint = hc.danger) },
                            text = { Text("Delete post", color = hc.danger) },
                            onClick = { moreMenuOpen = false; onRequestDelete() }
                        )
                    }
                }
            }
        }

        if (gate != null && gate.replyMode != "anyone") {
            Text(
                gateEval.label,
                style = MaterialTheme.typography.labelSmall,
                color = hc.muted,
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .background(hc.surface2)
                    .padding(horizontal = 10.dp, vertical = 3.dp)
                    .let { if (isOwnPost) it.clickable { onEditInteraction() } else it }
            )
        }

        if (orderedReplies.isNotEmpty() && !repliesOpen) {
            TextButton(onClick = onToggleReplies) {
                Text(
                    "View ${orderedReplies.size} ${if (orderedReplies.size == 1) "reply" else "replies"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = hc.accent
                )
            }
        }
        if (repliesOpen && orderedReplies.isNotEmpty()) {
            // Issue #120: NIP-10 Chained Thread Rail + 1-level Branch Indent
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                TextButton(onClick = onToggleReplies) {
                    Text("Hide replies", style = MaterialTheme.typography.labelSmall, color = hc.muted)
                }
                orderedReplies.forEach { node ->
                    val r = node.reply
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = if (node.nested) 20.dp else 0.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.width(24.dp)) {
                            Box(
                                modifier = Modifier
                                    .size(22.dp)
                                    .clip(CircleShape)
                                    .background(hc.surface2)
                                    .border(1.dp, hc.border, CircleShape),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(r.author.take(1).uppercase(), style = MaterialTheme.typography.labelSmall, color = hc.text)
                            }
                            if (node.hasRailBelow) {
                                Box(
                                    modifier = Modifier
                                        .width(2.dp)
                                        .height(26.dp)
                                        .background(hc.border)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(r.author, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold, color = hc.text)
                                TextButton(
                                    onClick = { onOpenReplyModal(r) },
                                    enabled = gateEval.canReply || gateEval.needsFollowProof
                                ) {
                                    Text("Reply", style = MaterialTheme.typography.labelSmall, color = hc.accent)
                                }
                            }
                            Text(r.text, style = MaterialTheme.typography.bodySmall, color = hc.text)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MediaAttachmentCard(
    att: MediaAttachment,
    onLoadMediaBytes: suspend (String) -> ByteArray?,
    onOpenVerifiedMediaUrl: (String) -> Unit,
    onPreviewPdf: (MediaAttachment) -> Unit
) {
    val hc = LocalHorizonColors.current
    val sizeLabel = MediaImetaParser.formatAttachmentBytes(att.sizeBytes)
    val shaShort = if (att.sha256.length >= 12) "SHA-256: ${att.sha256.take(12)}…" else ""

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(hc.surface2)
            .border(1.dp, hc.border, RoundedCornerShape(12.dp))
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        when (att.kind) {
            MediaKind.IMAGE -> {
                var imgBitmap by remember(att.url) { mutableStateOf<ImageBitmap?>(BlossomBitmapCache.lru.get(att.url)) }
                var failed by remember(att.url) { mutableStateOf(false) }
                LaunchedEffect(att.url) {
                    if (imgBitmap != null) return@LaunchedEffect
                    val bytes = onLoadMediaBytes(att.url)
                    if (bytes != null && bytes.isNotEmpty()) {
                        val decoded = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                            runCatching {
                                val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                                BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
                                var sample = 1
                                while (opts.outWidth / sample > 1280 || opts.outHeight / sample > 1280) {
                                    sample *= 2
                                }
                                val bmp = BitmapFactory.decodeByteArray(
                                    bytes,
                                    0,
                                    bytes.size,
                                    BitmapFactory.Options().apply { inSampleSize = sample }
                                )
                                bmp?.asImageBitmap()?.also { BlossomBitmapCache.lru.put(att.url, it) }
                            }.getOrNull()
                        }
                        if (decoded != null) imgBitmap = decoded else failed = true
                    } else {
                        failed = true
                    }
                }
                val bmp = imgBitmap
                var showLightbox by remember(att.url) { mutableStateOf(false) }
                if (bmp != null) {
                    Image(
                        bitmap = bmp,
                        contentDescription = att.alt.ifBlank { att.filename },
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 320.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { showLightbox = true }
                    )
                    if (showLightbox) {
                        Dialog(
                            onDismissRequest = { showLightbox = false },
                            properties = DialogProperties(usePlatformDefaultWidth = false)
                        ) {
                            var scale by remember { mutableFloatStateOf(1f) }
                            var offsetX by remember { mutableFloatStateOf(0f) }
                            var offsetY by remember { mutableFloatStateOf(0f) }
                            BoxWithConstraints(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .background(Color.Black.copy(alpha = 0.96f))
                            ) {
                                val vw = constraints.maxWidth.toFloat()
                                val vh = constraints.maxHeight.toFloat()
                                Image(
                                    bitmap = bmp,
                                    contentDescription = att.alt.ifBlank { att.filename },
                                    contentScale = ContentScale.Fit,
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .pointerInput(Unit) {
                                            detectTapGestures(
                                                onDoubleTap = {
                                                    if (scale > 1.05f) {
                                                        scale = 1f
                                                        offsetX = 0f
                                                        offsetY = 0f
                                                    } else {
                                                        scale = 2.5f
                                                    }
                                                }
                                            )
                                        }
                                        .pointerInput(vw, vh) {
                                            detectTransformGestures { _, pan, zoom, _ ->
                                                val next = org.nostrcivic.mobile.state.clampLightboxTransform(
                                                    scale = scale * zoom,
                                                    offsetX = offsetX + pan.x,
                                                    offsetY = offsetY + pan.y,
                                                    viewportWidth = vw,
                                                    viewportHeight = vh
                                                )
                                                scale = next.scale
                                                offsetX = next.offsetX
                                                offsetY = next.offsetY
                                            }
                                        }
                                        .graphicsLayer(
                                            scaleX = scale,
                                            scaleY = scale,
                                            translationX = offsetX,
                                            translationY = offsetY
                                        )
                                )
                                IconButton(
                                    onClick = { showLightbox = false },
                                    modifier = Modifier
                                        .align(Alignment.TopEnd)
                                        .padding(12.dp)
                                        .size(48.dp)
                                        .clip(CircleShape)
                                        .background(Color.Black.copy(alpha = 0.65f))
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Close,
                                        contentDescription = "Close image preview",
                                        tint = Color.White
                                    )
                                }
                                if (att.alt.isNotBlank()) {
                                    Text(
                                        text = att.alt.take(280),
                                        color = Color.White,
                                        style = MaterialTheme.typography.bodySmall,
                                        modifier = Modifier
                                            .align(Alignment.BottomCenter)
                                            .padding(16.dp)
                                            .clip(RoundedCornerShape(10.dp))
                                            .background(Color.Black.copy(alpha = 0.72f))
                                            .padding(horizontal = 14.dp, vertical = 8.dp)
                                    )
                                }
                            }
                        }
                    }
                } else {
                    Text(
                        if (failed) "Image unavailable (${att.filename})" else "Loading image…",
                        style = MaterialTheme.typography.bodySmall,
                        color = hc.muted
                    )
                }
                if (att.alt.isNotBlank()) {
                    Text(att.alt, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                }
            }

            MediaKind.AUDIO -> {
                Text("Audio · ${att.filename}", style = MaterialTheme.typography.bodyMedium, color = hc.text, fontWeight = FontWeight.SemiBold)
                Text(
                    listOf(att.mimeType, sizeLabel, shaShort).filter { it.isNotBlank() }.joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = hc.muted
                )
                OutlinedButton(onClick = { onOpenVerifiedMediaUrl(att.url) }) {
                    Text("Play Audio", color = hc.accent)
                }
            }

            MediaKind.VIDEO -> {
                val dimLabel = if (att.width != null && att.height != null) "${att.width}×${att.height}" else ""
                Text("Video · ${att.filename}", style = MaterialTheme.typography.bodyMedium, color = hc.text, fontWeight = FontWeight.SemiBold)
                Text(
                    listOf(dimLabel, sizeLabel, if (att.hlsUrl != null) "Adaptive HLS" else att.mimeType)
                        .filter { it.isNotBlank() }
                        .joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = hc.muted
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { onOpenVerifiedMediaUrl(att.hlsUrl ?: att.url) },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                    ) {
                        Text(if (att.hlsUrl != null) "Play Video (HLS)" else "Play Video", color = Color.White)
                    }
                    if (att.hlsUrl != null) {
                        OutlinedButton(onClick = { onOpenVerifiedMediaUrl(att.url) }) {
                            Text("Open File", color = hc.accent)
                        }
                    }
                }
            }

            MediaKind.PDF -> {
                Text("PDF · ${att.filename}", style = MaterialTheme.typography.bodyMedium, color = hc.text, fontWeight = FontWeight.SemiBold)
                Text(
                    listOf(sizeLabel.ifBlank { "Document" }, att.alt, shaShort).filter { it.isNotBlank() }.joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = hc.muted
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onPreviewPdf(att) }) {
                        Text("Preview PDF", color = hc.accent)
                    }
                    Button(
                        onClick = { onOpenVerifiedMediaUrl(att.url) },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2)
                    ) {
                        Text("Open PDF", color = Color.White)
                    }
                }
            }
        }
    }
}
