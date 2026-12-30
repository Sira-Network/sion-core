package org.nostrcivic.mobile

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.security.MiniAppSandbox

class MiniAppSandboxTest {
    @Test
    fun allowsWardContextAndBlocksSecretExport() {
        val sandbox = MiniAppSandbox(clockMs = { 1000L })
        val ok = sandbox.dispatch("""{"op":"get_ward_context"}""", "IN-KA-BLR-W148", listOf("Drain"))
        assertTrue(ok.getBoolean("ok"))

        val denied = sandbox.dispatch("""{"op":"export_secret_key"}""", "IN-KA-BLR-W148", emptyList())
        assertFalse(denied.getBoolean("ok"))
    }

    @Test
    fun recentReportsReturnsTrueJsonArray() {
        val sandbox = MiniAppSandbox(clockMs = { 1000L })
        val out = sandbox.dispatch("""{"op":"get_recent_civic_reports"}""", "W1", listOf("Drain", "Pothole"))
        assertTrue(out.getBoolean("ok"))
        val arr = out.get("titles")
        assertTrue("Expected JSONArray, got ${arr::class.java}", arr is JSONArray)
        assertEquals(2, (arr as JSONArray).length())
        assertEquals("Drain", arr.getString(0))
    }

    @Test
    fun rejectsOversizedUtf8Payload() {
        val sandbox = MiniAppSandbox(clockMs = { 1000L })
        val huge = """{"op":"show_toast","message":"${"a".repeat(70_000)}"}"""
        assertFalse(sandbox.dispatch(huge, "W1", emptyList()).getBoolean("ok"))
    }

    @Test
    fun enforces60CallsPerMonotonicMinute() {
        var now = 10_000L
        val sandbox = MiniAppSandbox(clockMs = { now })
        repeat(60) {
            assertTrue(sandbox.dispatch("""{"op":"get_ward_context"}""", "W1", emptyList()).getBoolean("ok"))
        }
        assertFalse(sandbox.dispatch("""{"op":"get_ward_context"}""", "W1", emptyList()).getBoolean("ok"))
        now += 61_000L
        assertTrue(sandbox.dispatch("""{"op":"get_ward_context"}""", "W1", emptyList()).getBoolean("ok"))
    }
}
