package org.nostrcivic.mobile.security

import org.json.JSONArray
import java.net.URI

enum class MediaKind {
    IMAGE, AUDIO, VIDEO, PDF
}

data class MediaAttachment(
    val kind: MediaKind,
    val url: String,
    val mimeType: String,
    val sha256: String,
    val width: Int? = null,
    val height: Int? = null,
    val sizeBytes: Long? = null,
    val filename: String,
    val alt: String = "",
    val hlsUrl: String? = null,
    val fromLegacyX: Boolean = false
)

data class QuarantinedMediaItem(
    val sha256: String,
    val mimeType: String,
    val filename: String
)

data class ParsedPostDeepLink(
    val present: Boolean,
    val valid: Boolean,
    val postId: String?,
    val source: String?
)

/**
 * Strict 1:1 mirror of Web PWA (`nostr_crypto.js`) and RN (`mediaImeta.ts`)
 * for NIP-92 `imeta` Blossom media parsing, `quarantined-media` tags, and post deep links.
 */
object MediaImetaParser {
    const val DEFAULT_ORIGIN = "https://sionhub.com"
    const val MAX_IMETA_ATTACHMENTS = 4
    const val MAX_ATTACHMENT_BYTES = 12L * 1024L * 1024L

    val SAFE_BLOSSOM_MIMES: Set<String> = setOf(
        "image/webp",
        "image/png",
        "image/jpeg",
        "image/avif",
        "image/jxl",
        "audio/ogg",
        "audio/mp4",
        "audio/webm",
        "audio/mpeg",
        "video/mp4",
        "video/webm",
        "application/pdf"
    )

    private val HEX64_RE = Regex("^[0-9a-f]{64}$")
    private val BLOSSOM_PATH_RE = Regex("^/api/cdn/blossom/([0-9a-f]{64})$")
    private val HLS_PATH_RE = Regex("^/api/cdn/hls/([a-zA-Z0-9._-]{1,64})/master\\.m3u8$")
    private val DIM_RE = Regex("^(\\d{1,5})x(\\d{1,5})$")
    private val SRC_RE = Regex("^[a-z0-9_-]{1,24}$", RegexOption.IGNORE_CASE)
    private val CTRL_CHARS_RE = Regex("[\\u0000-\\u001f\\u007f]+")
    private val UNSAFE_FNAME_RE = Regex("[/\\\\<>:\"|?*]+")

    fun isValidNostrEventId(raw: String?): Boolean =
        raw != null && HEX64_RE.matches(raw)

    fun sanitizeAttachmentFilename(raw: String?, fallback: String = "attachment"): String {
        val cleaned = (raw ?: "")
            .replace(CTRL_CHARS_RE, "")
            .replace(UNSAFE_FNAME_RE, "")
            .replace("..", "")
            .trim()
            .take(80)
        return cleaned.ifEmpty { fallback }
    }

    fun formatAttachmentBytes(bytes: Long?): String {
        if (bytes == null || bytes <= 0L) return ""
        return when {
            bytes >= 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f MB", bytes.toDouble() / (1024.0 * 1024.0))
            bytes >= 1024L -> "${Math.round(bytes.toDouble() / 1024.0)} KB"
            else -> "$bytes B"
        }
    }

    /**
     * Validates that a media URL is strictly same-origin `/api/cdn/blossom/<64-hex>`
     * or `/api/cdn/hls/<id>/master.m3u8` with zero query/fragment/traversal.
     */
    fun isSafeSameOriginBlossomUrl(
        rawUrl: String?,
        origin: String = DEFAULT_ORIGIN
    ): Pair<String, String>? {
        val trimmed = rawUrl?.trim() ?: return null
        if (trimmed.isEmpty() || trimmed.length > 512) return null
        if (CTRL_CHARS_RE.containsMatchIn(trimmed) || trimmed.contains('\\') || trimmed.contains("..")) return null
        val pathOnly = when {
            trimmed.startsWith("/api/cdn/") -> {
                if (trimmed.contains('?') || trimmed.contains('#')) return null
                trimmed
            }
            trimmed.startsWith("https://") || trimmed.startsWith("http://") -> {
                val u = runCatching { URI(trimmed) }.getOrNull() ?: return null
                val base = runCatching { URI(origin) }.getOrNull() ?: return null
                if (!u.scheme.equals(base.scheme, ignoreCase = true) ||
                    !u.host.equals(base.host, ignoreCase = true) ||
                    effectivePort(u) != effectivePort(base)
                ) return null
                if (u.userInfo != null || u.rawQuery != null || u.rawFragment != null) return null
                u.rawPath ?: return null
            }
            else -> return null
        }
        val bMatch = BLOSSOM_PATH_RE.matchEntire(pathOnly)
        if (bMatch != null) {
            return pathOnly to bMatch.groupValues[1]
        }
        if (HLS_PATH_RE.matches(pathOnly)) {
            return pathOnly to ""
        }
        return null
    }

    private fun effectivePort(uri: URI): Int = when {
        uri.port != -1 -> uri.port
        uri.scheme.equals("https", ignoreCase = true) -> 443
        uri.scheme.equals("http", ignoreCase = true) -> 80
        else -> -1
    }

    fun parseImetaTags(
        tags: JSONArray?,
        origin: String = DEFAULT_ORIGIN
    ): List<MediaAttachment> {
        if (tags == null || tags.length() == 0) return emptyList()
        val results = ArrayList<MediaAttachment>(MAX_IMETA_ATTACHMENTS)
        val seenUrls = HashSet<String>()
        for (i in 0 until tags.length()) {
            if (results.size >= MAX_IMETA_ATTACHMENTS) break
            val tg = tags.optJSONArray(i) ?: continue
            if (tg.length() < 2 || tg.optString(0) != "imeta") continue
            val fields = HashMap<String, String>()
            for (j in 1 until tg.length()) {
                val entry = tg.optString(j, "").trim()
                val sp = entry.indexOf(' ')
                if (sp <= 0) continue
                val key = entry.substring(0, sp).trim().lowercase()
                val value = entry.substring(sp + 1).trim()
                if (key.isNotEmpty() && value.isNotEmpty() && key !in fields) {
                    fields[key] = value
                }
            }
            val mime = (fields["m"] ?: "").lowercase()
            if (mime !in SAFE_BLOSSOM_MIMES) continue
            val kind = when {
                mime == "application/pdf" -> MediaKind.PDF
                mime.startsWith("video/") -> MediaKind.VIDEO
                mime.startsWith("audio/") -> MediaKind.AUDIO
                else -> MediaKind.IMAGE
            }
            val safe = isSafeSameOriginBlossomUrl(fields["url"], origin) ?: continue
            val urlPath = safe.first
            val urlSha = safe.second
            if (HLS_PATH_RE.matches(urlPath) && kind != MediaKind.VIDEO) continue
            val declaredSha = (fields["x"] ?: "").lowercase()
            if (declaredSha.isNotEmpty() && (!HEX64_RE.matches(declaredSha) || (urlSha.isNotEmpty() && declaredSha != urlSha))) {
                continue
            }
            val sha256 = urlSha.ifEmpty { declaredSha }
            val dimMatch = fields["dim"]?.let { DIM_RE.matchEntire(it) }
            val width = dimMatch?.groupValues?.get(1)?.toIntOrNull()?.takeIf { it in 1..16_384 }
            val height = dimMatch?.groupValues?.get(2)?.toIntOrNull()?.takeIf { it in 1..16_384 }
            val sizeBytes = fields["size"]?.toLongOrNull()?.takeIf { it in 1..MAX_ATTACHMENT_BYTES }
            val hlsRaw = fields["hls"]
            val hlsUrl = if (kind == MediaKind.VIDEO && hlsRaw != null) {
                val safeHls = isSafeSameOriginBlossomUrl(hlsRaw, origin)
                if (safeHls != null && HLS_PATH_RE.matches(safeHls.first)) safeHls.first else null
            } else {
                null
            }
            val defaultName = when (kind) {
                MediaKind.PDF -> "document.pdf"
                MediaKind.VIDEO -> "video.mp4"
                MediaKind.AUDIO -> "audio.ogg"
                MediaKind.IMAGE -> "image.webp"
            }
            val filename = sanitizeAttachmentFilename(fields["filename"], defaultName)
            val alt = (fields["alt"] ?: "").replace(CTRL_CHARS_RE, " ").trim().take(280)
            if (!seenUrls.add(urlPath)) continue
            results.add(
                MediaAttachment(
                    kind = kind,
                    url = urlPath,
                    mimeType = mime,
                    sha256 = sha256,
                    width = width,
                    height = height,
                    sizeBytes = sizeBytes,
                    filename = filename,
                    alt = alt,
                    hlsUrl = hlsUrl
                )
            )
        }
        if (results.isEmpty()) {
            for (i in 0 until tags.length()) {
                if (results.size >= MAX_IMETA_ATTACHMENTS) break
                val tg = tags.optJSONArray(i) ?: continue
                if (tg.length() < 2 || tg.optString(0) != "x") continue
                val sha = tg.optString(1, "").trim()
                if (!HEX64_RE.matches(sha)) continue
                val url = "/api/cdn/blossom/$sha"
                if (!seenUrls.add(url)) continue
                results.add(
                    MediaAttachment(
                        kind = MediaKind.IMAGE,
                        url = url,
                        mimeType = "image/webp",
                        sha256 = sha,
                        filename = "image.webp",
                        alt = "Attached media",
                        fromLegacyX = true
                    )
                )
            }
        }
        return results
    }

    fun parseQuarantinedMediaTags(tags: JSONArray?): List<QuarantinedMediaItem> {
        if (tags == null || tags.length() == 0) return emptyList()
        val out = ArrayList<QuarantinedMediaItem>(MAX_IMETA_ATTACHMENTS)
        val seen = HashSet<String>()
        for (i in 0 until tags.length()) {
            if (out.size >= MAX_IMETA_ATTACHMENTS) break
            val tg = tags.optJSONArray(i) ?: continue
            if (tg.length() < 2 || tg.optString(0) != "quarantined-media") continue
            val sha = tg.optString(1, "").trim()
            if (!HEX64_RE.matches(sha) || !seen.add(sha)) continue
            val mime = tg.optString(2, "").trim().lowercase().take(64)
            val fname = sanitizeAttachmentFilename(tg.optString(3, "attachment"), "attachment")
            out.add(QuarantinedMediaItem(sha256 = sha, mimeType = mime, filename = fname))
        }
        return out
    }

    fun parsePostDeepLink(rawUri: String?): ParsedPostDeepLink {
        val text = rawUri?.trim() ?: return ParsedPostDeepLink(false, false, null, null)
        if (text.isEmpty() || text.length > 512) return ParsedPostDeepLink(false, false, null, null)
        val u = runCatching { URI(text) }.getOrNull() ?: return ParsedPostDeepLink(false, false, null, null)
        val queryParams = HashMap<String, String>()
        u.rawQuery?.split('&')?.forEach { pair ->
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val k = pair.substring(0, idx)
                val v = pair.substring(idx + 1)
                queryParams.putIfAbsent(k, v)
            }
        }
        val rawSrc = queryParams["src"]
        val source = if (rawSrc != null && SRC_RE.matches(rawSrc)) rawSrc else null
        if ("post" in queryParams) {
            val rawPost = queryParams["post"] ?: ""
            val valid = isValidNostrEventId(rawPost)
            return ParsedPostDeepLink(true, valid, if (valid) rawPost else null, source)
        }
        val frag = u.rawFragment ?: ""
        if (frag.startsWith("post-")) {
            val rawPost = frag.removePrefix("post-")
            val valid = isValidNostrEventId(rawPost)
            return ParsedPostDeepLink(true, valid, if (valid) rawPost else null, source)
        }
        val path = u.rawPath ?: ""
        if (path.startsWith("/p/")) {
            val rawPost = path.removePrefix("/p/").trimEnd('/')
            val valid = isValidNostrEventId(rawPost)
            return ParsedPostDeepLink(true, valid, if (valid) rawPost else null, source)
        }
        return ParsedPostDeepLink(false, false, null, null)
    }

    /**
     * Parses `https://sionhub.com/auth/google/callback#id_token=...&state=...&error=...`.
     * Returns `Triple(idToken, state, error)` or `null` if URI does not match the exact callback path/host.
     */
    fun parseGoogleOidcCallbackUri(rawUri: String?): Triple<String?, String?, String?>? {
        val text = rawUri?.trim() ?: return null
        if (text.isEmpty() || text.length > 10_240) return null
        val u = runCatching { URI(text) }.getOrNull() ?: return null
        if (!u.scheme.equals("https", ignoreCase = true) ||
            !u.host.equals("sionhub.com", ignoreCase = true) ||
            u.userInfo != null ||
            u.rawQuery != null ||
            (u.port != -1 && u.port != 443) ||
            u.rawPath != "/auth/google/callback"
        ) {
            return null
        }
        val frag = u.rawFragment ?: return null
        val params = HashMap<String, String>()
        frag.split('&').forEach { pair ->
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val k = pair.substring(0, idx)
                val v = runCatching { java.net.URLDecoder.decode(pair.substring(idx + 1), "UTF-8") }
                    .getOrDefault(pair.substring(idx + 1))
                params.putIfAbsent(k, v)
            }
        }
        return Triple(
            params["id_token"]?.takeIf { it.isNotBlank() },
            params["state"]?.takeIf { it.isNotBlank() },
            params["error"]?.takeIf { it.isNotBlank() }
        )
    }
}
