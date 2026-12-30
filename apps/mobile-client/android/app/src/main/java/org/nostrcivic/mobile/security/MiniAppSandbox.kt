package org.nostrcivic.mobile.security

import org.json.JSONArray
import org.json.JSONObject

/**
 * Fail-closed sandbox bridge for third-party SiON Mini-Apps (`kind:33888`).
 * Enforces strict UTF-8 64 KiB cap, monotonic 60 req/min rate limit, and allowlisted ops only.
 */
class MiniAppSandbox(
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L }
) {
    companion object {
        const val MAX_UTF8_BYTES = 65_536
        const val MAX_CALLS_PER_WINDOW = 60
        const val WINDOW_MS = 60_000L
        val ALLOWED_OPS = setOf("get_ward_context", "get_recent_civic_reports", "show_toast")
    }

    private var windowStartMs: Long = Long.MIN_VALUE
    private var windowCount: Int = 0

    @Synchronized
    fun dispatch(
        requestJson: String,
        wardId: String,
        recentReportTitles: List<String>
    ): JSONObject {
        val byteLen = requestJson.toByteArray(Charsets.UTF_8).size
        if (byteLen == 0 || byteLen > MAX_UTF8_BYTES) {
            return errorResponse("Request exceeds 64 KiB UTF-8 sandbox limit.")
        }
        val now = clockMs()
        if (windowStartMs == Long.MIN_VALUE || now < windowStartMs || (now - windowStartMs) >= WINDOW_MS) {
            windowStartMs = now
            windowCount = 0
        }
        if (windowCount >= MAX_CALLS_PER_WINDOW) {
            return errorResponse("Rate limit exceeded (max 60 requests per minute).")
        }
        windowCount += 1

        val req = try {
            JSONObject(requestJson)
        } catch (_: Exception) {
            return errorResponse("Invalid JSON envelope.")
        }
        val op = req.optString("op", "")
        if (op !in ALLOWED_OPS) {
            return errorResponse("Blocked: Mini-Apps may only invoke allowlisted neighborhood read ops.")
        }
        return when (op) {
            "get_ward_context" -> JSONObject()
                .put("ok", true)
                .put("ward_id", wardId)
            "get_recent_civic_reports" -> {
                val capped = recentReportTitles.take(10)
                val titlesArr = JSONArray()
                capped.forEach { titlesArr.put(it) }
                JSONObject()
                    .put("ok", true)
                    .put("count", capped.size)
                    .put("titles", titlesArr)
            }
            "show_toast" -> {
                val msg = req.optString("message", "").take(120)
                JSONObject().put("ok", true).put("message", msg)
            }
            else -> errorResponse("Denied.")
        }
    }

    private fun errorResponse(reason: String): JSONObject =
        JSONObject().put("ok", false).put("error", reason)
}
