package org.nostrcivic.mobile.state

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

const val MAX_REPLY_CHARS = 1000
const val MAX_REPLIES_PER_THREAD = 100
const val MAX_PENDING_REPLY_ROOTS = 200
const val MAX_PENDING_REPLIES_PER_ROOT = 50
const val MAX_BOOKMARKS = 500
const val MAX_MUTED_THREADS = 200
const val MAX_MUTED_WORDS = 100
const val MAX_MUTED_WORD_LEN = 64
const val MAX_USER_LISTS = 50
const val MAX_MEMBERS_PER_LIST = 200
const val MAX_ALLOWED_LIST_D_TAGS = 20
const val MAX_ALLOWED_PUBKEY_HASHES = 500

private val HEX64_REGEX = Regex("^[0-9a-fA-F]{64}$")

fun isHex64(value: String?): Boolean = !value.isNullOrBlank() && HEX64_REGEX.matches(value)

/**
 * Shared NIP-10 thread reference parser (1:1 parity with Web PWA `parseNip10ThreadRefs` and Rust relay).
 * Returns `(rootId, parentId)` in lowercase 64-hex, or `(null, null)` if no valid `e` tags exist.
 */
fun parseNip10ThreadRefs(tags: List<List<String>>): Pair<String?, String?> {
    val eTags = tags.filter { it.size >= 2 && it[0] == "e" && isHex64(it[1]) }
    if (eTags.isEmpty()) return null to null
    val rootTag = eTags.firstOrNull { it.getOrNull(3) == "root" }
    val replyTag = eTags.firstOrNull { it.getOrNull(3) == "reply" }
    if (rootTag != null || replyTag != null) {
        val rootId = (rootTag ?: replyTag)!![1].lowercase()
        val parentId = (replyTag ?: rootTag)!![1].lowercase()
        return rootId to parentId
    }
    val first = eTags.first()[1].lowercase()
    val last = eTags.last()[1].lowercase()
    return first to last
}

data class OrderedReplyNode(
    val reply: SocialReply,
    val nested: Boolean,
    val selfThread: Boolean,
    val hasRailBelow: Boolean
)

/**
 * Cycle-safe NIP-10 thread ordering for display matching Web PWA `orderThreadReplies`.
 */
fun orderThreadReplies(rootPost: SocialPost, replies: List<SocialReply>): List<OrderedReplyNode> {
    val rootId = rootPost.id.lowercase()
    val rootPk = rootPost.authorPubkey.lowercase()
    val sorted = replies.sortedWith(compareBy<SocialReply>({ it.createdAt }, { it.id.lowercase() }))
    val seen = HashSet<String>()
    val childrenByParent = LinkedHashMap<String, MutableList<SocialReply>>()

    for (r in sorted) {
        val rid = r.id.lowercase()
        if (rid.isBlank() || rid == rootId || !seen.add(rid)) continue
        if (r.parentId?.lowercase() == rid) continue
        val parent = r.parentId?.takeIf { isHex64(it) }?.lowercase() ?: rootId
        childrenByParent.getOrPut(parent) { mutableListOf() }.add(r)
    }

    val visited = HashSet<String>().apply { add(rootId) }
    val ordered = mutableListOf<OrderedReplyNode>()

    fun walk(parentId: String, depth: Int, inSelfChain: Boolean) {
        val kids = childrenByParent[parentId] ?: return
        for (child in kids) {
            val cid = child.id.lowercase()
            if (!visited.add(cid)) continue
            val isSelf = rootPk.isNotBlank() && child.pubkey.lowercase() == rootPk
            val selfNode = isSelf && inSelfChain
            val nested = !selfNode
            ordered.add(OrderedReplyNode(child, nested = nested, selfThread = selfNode, hasRailBelow = false))
            walk(cid, if (selfNode) 0 else (depth + 1).coerceAtMost(2), selfNode)
        }
    }

    walk(rootId, 0, true)

    for (r in sorted) {
        val rid = r.id.lowercase()
        if (rid.isBlank() || rid == rootId || rid in visited) continue
        if (r.parentId?.lowercase() == rid) continue
        visited.add(rid)
        val isSelf = rootPk.isNotBlank() && r.pubkey.lowercase() == rootPk
        ordered.add(OrderedReplyNode(r, nested = !isSelf, selfThread = isSelf, hasRailBelow = false))
    }

    return ordered.mapIndexed { idx, node ->
        val next = ordered.getOrNull(idx + 1)
        val hasRail = next != null && node.selfThread && next.selfThread &&
            next.reply.parentId?.equals(node.reply.id, ignoreCase = true) == true
        if (hasRail) node.copy(hasRailBelow = true) else node
    }
}

data class PostInteractionGate(
    val postId: String,
    val authorPubkey: String = "",
    val updatedAt: Long = 0L,
    val replyMode: String = "anyone", // "anyone" | "nobody" | "restricted"
    val allowFollowers: Boolean = false,
    val allowFollowing: Boolean = false,
    val allowMentioned: Boolean = false,
    val allowLists: Boolean = false,
    val gateSalt: String = "",
    val allowedListDTags: List<String> = emptyList(), // local-only draft/UI memory; never serialized publicly
    val allowedPubkeyHashes: List<String> = emptyList(),
    val allowQuotes: Boolean = true,
    val loggedInOnly: Boolean = false
) {
    val isDefault: Boolean
        get() = replyMode == "anyone" && allowQuotes && !loggedInOnly

    fun toJsonString(): String {
        val hashesArr = JSONArray().apply { allowedPubkeyHashes.take(MAX_ALLOWED_PUBKEY_HASHES).forEach { put(it) } }
        return JSONObject()
            .put("v", 1)
            .put("post_id", postId.lowercase())
            .put("reply_mode", replyMode)
            .put("allow_followers", allowFollowers)
            .put("allow_following", allowFollowing)
            .put("allow_mentioned", allowMentioned)
            .put("allow_lists", allowLists || allowedListDTags.isNotEmpty())
            .put("gate_salt", gateSalt.lowercase())
            .put("allowed_pubkey_hashes", hashesArr)
            .put("allow_quotes", allowQuotes)
            .put("logged_in_only", loggedInOnly)
            .toString()
    }

    companion object {
        private val SALT_HEX_RE = Regex("^[0-9a-fA-F]{0,64}$")

        fun parseAndValidate(dTag: String, rawJson: String, authorPubkey: String = "", updatedAt: Long = 0L): PostInteractionGate? {
            if (!isHex64(dTag) || rawJson.length > 16_384) return null
            val postId = dTag.lowercase()
            return runCatching {
                val obj = JSONObject(rawJson)
                if (obj.optInt("v", 0) != 1) return null
                if (!obj.optString("post_id").equals(postId, ignoreCase = true)) return null
                val mode = obj.optString("reply_mode")
                if (mode !in setOf("anyone", "nobody", "restricted")) return null
                val rawSalt = obj.optString("gate_salt", "")
                val salt = if (SALT_HEX_RE.matches(rawSalt)) rawSalt.lowercase() else ""
                val legacyLists = obj.optJSONArray("allowed_list_d_tags")
                val allowListsFlag = obj.optBoolean("allow_lists", false) || (legacyLists != null && legacyLists.length() > 0)
                val hashesJson = obj.optJSONArray("allowed_pubkey_hashes")
                val hashes = mutableListOf<String>()
                if (hashesJson != null) {
                    for (i in 0 until hashesJson.length().coerceAtMost(MAX_ALLOWED_PUBKEY_HASHES)) {
                        val h = hashesJson.optString(i).trim()
                        if (isHex64(h)) hashes.add(h.lowercase())
                    }
                }
                PostInteractionGate(
                    postId = postId,
                    authorPubkey = authorPubkey.lowercase(),
                    updatedAt = updatedAt,
                    replyMode = mode,
                    allowFollowers = obj.optBoolean("allow_followers", false),
                    allowFollowing = obj.optBoolean("allow_following", false),
                    allowMentioned = obj.optBoolean("allow_mentioned", false),
                    allowLists = allowListsFlag,
                    gateSalt = salt,
                    allowedListDTags = emptyList(),
                    allowedPubkeyHashes = hashes,
                    allowQuotes = obj.optBoolean("allow_quotes", true),
                    loggedInOnly = obj.optBoolean("logged_in_only", false)
                )
            }.getOrNull()
        }
    }
}

data class UserPeopleList(
    val dTag: String,
    val name: String,
    val members: List<String> = emptyList(),
    val updatedAt: Long = 0L,
    val memberHandles: Map<String, String> = emptyMap()
)

fun sanitizeListMemberHandle(raw: String): String? {
    val local = raw.trim().trimStart('@').substringBefore('@')
        .lowercase()
        .filter { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '_' || it == '-' }
        .take(64)
    return if (local.isNotEmpty() && Regex("^[a-z0-9._-]{1,64}$").matches(local)) "@$local" else null
}

data class LightboxTransform(
    val scale: Float,
    val offsetX: Float,
    val offsetY: Float
)

fun clampLightboxTransform(
    scale: Float,
    offsetX: Float,
    offsetY: Float,
    viewportWidth: Float,
    viewportHeight: Float
): LightboxTransform {
    val clampedScale = scale.coerceIn(1f, 4f)
    if (clampedScale <= 1.01f || viewportWidth <= 0f || viewportHeight <= 0f) {
        return LightboxTransform(clampedScale, 0f, 0f)
    }
    val maxX = viewportWidth * (clampedScale - 1f) / 2f
    val maxY = viewportHeight * (clampedScale - 1f) / 2f
    return LightboxTransform(
        scale = clampedScale,
        offsetX = offsetX.coerceIn(-maxX, maxX),
        offsetY = offsetY.coerceIn(-maxY, maxY)
    )
}

data class PostTranslationState(
    val text: String,
    val sourceLang: String,
    val targetLang: String,
    val showOriginal: Boolean = false
)

data class PostInteractionEvaluation(
    val canReply: Boolean,
    val replyReason: String = "",
    val canQuote: Boolean = true,
    val quoteReason: String = "",
    val needsFollowProof: Boolean = false,
    val visibleToViewer: Boolean = true,
    val label: String = "Anyone can reply"
)

fun sha256PostActorHash(postId: String, actorPubkey: String, gateSalt: String = ""): String {
    val salt = gateSalt.trim().lowercase()
    val base = "${postId.trim().lowercase()}:${actorPubkey.trim().lowercase()}"
    val input = if (salt.isNotEmpty()) "$salt:$base" else base
    val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
}

object PostInteractionEvaluator {
    fun evaluate(
        post: SocialPost,
        gate: PostInteractionGate?,
        viewerPubkey: String,
        signedIn: Boolean,
        viewerFollowsAuthor: Boolean = false,
        isPublicFollower: Boolean = false,
        hasScopedFollowAttestation: Boolean = false
    ): PostInteractionEvaluation {
        val authorPk = post.authorPubkey.lowercase()
        val viewerPk = viewerPubkey.lowercase()
        val isAuthor = viewerPk.isNotBlank() && authorPk.isNotBlank() && (viewerPk == authorPk || authorPk == "self")
        val loggedInOnly = (gate?.loggedInOnly == true) || post.loggedInOnly
        val visible = !loggedInOnly || signedIn || isAuthor

        if (gate == null || isAuthor) {
            val lbl = when (gate?.replyMode) {
                "nobody" -> "Replies disabled"
                "restricted" -> "Replies restricted"
                else -> "Anyone can reply"
            }
            return PostInteractionEvaluation(
                canReply = true,
                canQuote = true,
                visibleToViewer = visible,
                label = lbl
            )
        }

        val canQuote = gate.allowQuotes
        val quoteReason = if (canQuote) "" else "Quote posts are turned off by the author."

        return when (gate.replyMode) {
            "anyone" -> PostInteractionEvaluation(
                canReply = true,
                canQuote = canQuote,
                quoteReason = quoteReason,
                visibleToViewer = visible,
                label = "Anyone can reply"
            )
            "nobody" -> PostInteractionEvaluation(
                canReply = false,
                replyReason = "Replies are turned off by the author.",
                canQuote = canQuote,
                quoteReason = quoteReason,
                visibleToViewer = visible,
                label = "Replies disabled"
            )
            else -> {
                val actorHash = if (viewerPk.isNotBlank()) sha256PostActorHash(post.id, viewerPk, gate.gateSalt) else ""
                val hashAllowed = actorHash.isNotBlank() && actorHash in gate.allowedPubkeyHashes
                val mentionedOk = gate.allowMentioned && viewerPk.isNotBlank() &&
                    post.mentionedPubkeys.any { it.equals(viewerPk, ignoreCase = true) }
                val listOrFollowingOk = (gate.allowFollowing || gate.allowLists) && hashAllowed
                val hasProof = isPublicFollower || hasScopedFollowAttestation
                val followersOk = gate.allowFollowers && (hashAllowed || hasProof)
                val canReply = mentionedOk || listOrFollowingOk || followersOk
                val needsProof = !canReply && gate.allowFollowers && viewerFollowsAuthor && !hasProof
                PostInteractionEvaluation(
                    canReply = canReply,
                    replyReason = when {
                        canReply -> ""
                        needsProof -> "Confirm you follow this author to reply."
                        else -> "Only selected people can reply to this post."
                    },
                    canQuote = canQuote,
                    quoteReason = quoteReason,
                    needsFollowProof = needsProof,
                    visibleToViewer = visible,
                    label = "Replies restricted"
                )
            }
        }
    }
}

fun normalizeMuteWord(raw: String): String =
    raw.trim().lowercase().take(MAX_MUTED_WORD_LEN)

fun matchesMutedRule(text: String, mutedWords: List<String>): Boolean {
    if (mutedWords.isEmpty() || text.isBlank()) return false
    val hay = text.lowercase()
    return mutedWords.any { rule ->
        val r = normalizeMuteWord(rule)
        r.isNotEmpty() && hay.contains(r)
    }
}

fun slugifyListId(name: String): String {
    val slug = name.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-').take(40)
    return "sion-list:${slug.ifEmpty { "list" }}"
}

enum class HorizonThemePalette(val id: String, val label: String) {
    HORIZON("horizon", "Horizon"),
    SKYLINE("skyline", "Skyline"),
    AMETHYST("amethyst", "Amethyst");

    companion object {
        fun fromId(raw: String?): HorizonThemePalette =
            entries.firstOrNull { it.id.equals(raw?.trim(), ignoreCase = true) } ?: HORIZON
    }
}

enum class HorizonColorSchemeMode(val id: String, val label: String) {
    SYSTEM("system", "System"),
    LIGHT("light", "Light"),
    DARK("dark", "Dark");

    companion object {
        fun fromId(raw: String?): HorizonColorSchemeMode =
            entries.firstOrNull { it.id.equals(raw?.trim(), ignoreCase = true) } ?: SYSTEM
    }
}

object InactivitySessionGuard {
    const val DEFAULT_TIMEOUT_MS: Long = 900_000L // 15 minutes
    const val MAX_CLOCK_ROLLBACK_SKEW_MS: Long = 60_000L
    const val MAX_ABSOLUTE_SESSION_AGE_MS: Long = 86_400_000L // 24 hours
    val ALLOWED_TIMEOUTS_MS: List<Long> = listOf(300_000L, 900_000L, 1_800_000L, 3_600_000L)

    fun normalizeTimeoutMs(rawMs: Long): Long =
        if (rawMs in ALLOWED_TIMEOUTS_MS) rawMs else DEFAULT_TIMEOUT_MS

    /**
     * Fail-closed inactivity window check.
     * Rejects missing timestamps, backward clock jumps (>60s), wall elapsed > timeout,
     * and monotonic elapsed > timeout (when same boot).
     */
    fun isWithinWindow(
        lastWallMs: Long,
        lastMonoMs: Long,
        nowWallMs: Long,
        nowMonoMs: Long,
        timeoutMs: Long
    ): Boolean {
        val norm = normalizeTimeoutMs(timeoutMs)
        if (lastWallMs <= 0L || nowWallMs <= 0L) return false
        if (nowWallMs < lastWallMs - MAX_CLOCK_ROLLBACK_SKEW_MS) return false
        if (nowWallMs - lastWallMs > norm) return false
        if (lastMonoMs > 0L && nowMonoMs >= lastMonoMs && (nowMonoMs - lastMonoMs) > norm) return false
        return true
    }

    /**
     * Fail-closed envelope validator enforcing BOTH the inactivity timeout AND a hard 24h absolute
     * session age cap on the sealed envelope creation timestamps.
     */
    fun isEnvelopeWithinWindow(
        sealedAtWallMs: Long,
        sealedAtMonoMs: Long,
        lastWallMs: Long,
        lastMonoMs: Long,
        nowWallMs: Long,
        nowMonoMs: Long,
        timeoutMs: Long
    ): Boolean {
        if (sealedAtWallMs <= 0L || nowWallMs <= 0L) return false
        if (nowWallMs < sealedAtWallMs - MAX_CLOCK_ROLLBACK_SKEW_MS) return false
        if (nowWallMs - sealedAtWallMs > MAX_ABSOLUTE_SESSION_AGE_MS) return false
        if (sealedAtMonoMs > 0L && nowMonoMs >= sealedAtMonoMs && (nowMonoMs - sealedAtMonoMs) > MAX_ABSOLUTE_SESSION_AGE_MS) {
            return false
        }
        return isWithinWindow(lastWallMs, lastMonoMs, nowWallMs, nowMonoMs, timeoutMs)
    }
}
