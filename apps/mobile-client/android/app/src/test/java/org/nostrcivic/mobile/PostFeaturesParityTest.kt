package org.nostrcivic.mobile

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nostrcivic.mobile.net.SionNetworkClient
import org.nostrcivic.mobile.state.MAX_REPLY_CHARS
import org.nostrcivic.mobile.state.PostInteractionEvaluator
import org.nostrcivic.mobile.state.PostInteractionGate
import org.nostrcivic.mobile.state.SocialPost
import org.nostrcivic.mobile.state.SocialReply
import org.nostrcivic.mobile.state.matchesMutedRule
import org.nostrcivic.mobile.state.orderThreadReplies
import org.nostrcivic.mobile.state.parseNip10ThreadRefs
import org.nostrcivic.mobile.state.sha256PostActorHash
import org.nostrcivic.mobile.state.slugifyListId

class PostFeaturesParityTest {
    private fun h(n: Int): String = n.toString(16).padStart(64, '0')

    @Test
    fun nip10ParserHandlesMarkedPositionalAndInvalidTags() {
        assertEquals(
            h(1) to h(2),
            parseNip10ThreadRefs(listOf(listOf("e", h(1), "", "root"), listOf("e", h(2), "", "reply")))
        )
        assertEquals(
            h(1) to h(1),
            parseNip10ThreadRefs(listOf(listOf("e", h(1).uppercase(), "", "root")))
        )
        assertEquals(
            h(9) to h(9),
            parseNip10ThreadRefs(listOf(listOf("e", h(9), "", "reply")))
        )
        assertEquals(
            h(10) to h(12),
            parseNip10ThreadRefs(listOf(listOf("e", h(10)), listOf("e", h(11)), listOf("e", h(12))))
        )
        assertEquals(
            null to null,
            parseNip10ThreadRefs(listOf(listOf("e", "bad-hex")))
        )
    }

    @Test
    fun reverseArrivalNineReplyChainRendersChronologicallyWithRails() {
        val root = SocialPost(
            id = h(100),
            author = "Sira",
            authorPubkey = h(200),
            wardId = "W1",
            reporterRole = "resident",
            text = "Root",
            createdAtSec = 1000L
        )
        val replies = (1..9).map { i ->
            SocialReply(
                id = h(100 + i),
                author = "Sira",
                text = "Reply $i",
                pubkey = h(200),
                createdAt = 1000L + i,
                parentId = if (i == 1) h(100) else h(100 + i - 1),
                rootId = h(100)
            )
        }.reversed()

        val ordered = orderThreadReplies(root, replies)
        assertEquals(9, ordered.size)
        for (i in 0 until 9) {
            assertEquals(h(101 + i), ordered[i].reply.id)
            assertFalse(ordered[i].nested)
            assertTrue(ordered[i].selfThread)
            assertEquals(i < 8, ordered[i].hasRailBelow)
        }
        assertEquals(1000, MAX_REPLY_CHARS)
    }

    @Test
    fun cycleSelfParentAndOrphanHandledSafely() {
        val root = SocialPost(h(1), "A", h(10), "W1", "resident", "Root", 10L)
        val replies = listOf(
            SocialReply(h(1), "A", "dup", h(10), 1L, h(1), h(1)),
            SocialReply(h(2), "A", "self", h(10), 2L, h(2), h(1)),
            SocialReply(h(3), "B", "cycA", h(11), 3L, h(4), h(1)),
            SocialReply(h(4), "C", "cycB", h(12), 4L, h(3), h(1)),
            SocialReply(h(5), "B", "branch", h(11), 5L, h(1), h(1)),
            SocialReply(h(6), "D", "orphan", h(13), 6L, h(999), h(1))
        )
        val ordered = orderThreadReplies(root, replies)
        val ids = ordered.map { it.reply.id }
        assertFalse(h(1) in ids)
        assertFalse(h(2) in ids)
        assertTrue(h(3) in ids)
        assertTrue(h(4) in ids)
        assertTrue(h(5) in ids)
        assertTrue(h(6) in ids)
        assertTrue(ordered.first { it.reply.id == h(5) }.nested)
    }

    @Test
    fun interactionGateEvaluationHashUnlinkabilityMuteAndListSlug() {
        val postId = h(50)
        val authorPk = h(60)
        val viewerPk = h(61)
        val salt = "0123456789abcdef0123456789abcdef"
        val h1 = sha256PostActorHash(postId, viewerPk, salt)
        val h2 = sha256PostActorHash(h(51), viewerPk, salt)
        val hUnsalted = sha256PostActorHash(postId, viewerPk)
        assertEquals(64, h1.length)
        assertNotEquals(h1, h2)
        assertNotEquals(h1, hUnsalted)

        val post = SocialPost(
            id = postId,
            author = "A",
            authorPubkey = authorPk,
            wardId = "W1",
            reporterRole = "resident",
            text = "Hello",
            createdAtSec = 100L,
            mentionedPubkeys = listOf(h(62))
        )
        val nobodyJson = JSONObject()
            .put("v", 1)
            .put("post_id", postId)
            .put("reply_mode", "nobody")
            .put("allow_quotes", false)
            .put("logged_in_only", true)
            .toString()
        val gateNobody = PostInteractionGate.parseAndValidate(postId, nobodyJson, authorPk, 101L)
        assertNotNull(gateNobody)

        val authorEval = PostInteractionEvaluator.evaluate(post, gateNobody, authorPk, signedIn = true)
        assertTrue(authorEval.canReply)
        assertTrue(authorEval.canQuote)
        assertTrue(authorEval.visibleToViewer)

        val guestEval = PostInteractionEvaluator.evaluate(post, gateNobody, "", signedIn = false)
        assertFalse(guestEval.visibleToViewer)
        assertFalse(guestEval.canReply)
        assertFalse(guestEval.canQuote)

        val restJson = JSONObject()
            .put("v", 1)
            .put("post_id", postId)
            .put("reply_mode", "restricted")
            .put("allow_followers", true)
            .put("allow_mentioned", true)
            .put("allow_lists", true)
            .put("gate_salt", salt)
            .put("allowed_pubkey_hashes", JSONArray().put(h1))
            .put("allow_quotes", true)
            .toString()
        val gateRest = PostInteractionGate.parseAndValidate(postId, restJson, authorPk, 102L)
        assertNotNull(gateRest)
        assertTrue(gateRest!!.allowLists)
        assertEquals(salt, gateRest.gateSalt)
        assertFalse(gateRest.toJsonString().contains("allowed_list_d_tags"))
        assertTrue(PostInteractionEvaluator.evaluate(post, gateRest, viewerPk, signedIn = true).canReply)
        assertTrue(PostInteractionEvaluator.evaluate(post, gateRest, h(62), signedIn = true).canReply)
        val privEval = PostInteractionEvaluator.evaluate(post, gateRest, h(63), signedIn = true, viewerFollowsAuthor = true)
        assertFalse(privEval.canReply)
        assertTrue(privEval.needsFollowProof)
        assertTrue(PostInteractionEvaluator.evaluate(post, gateRest, h(63), signedIn = true, hasScopedFollowAttestation = true).canReply)

        assertNull(PostInteractionGate.parseAndValidate(postId, JSONObject().put("v", 1).put("post_id", h(99)).put("reply_mode", "anyone").toString()))
        assertTrue(matchesMutedRule("Big #Traffic near MG road", listOf("#traffic")))
        assertFalse(matchesMutedRule("Evening park walk", listOf("traffic")))
        assertEquals("sion-list:close-friends", slugifyListId("Close Friends!"))
    }

    @Test
    fun networkClientParsesFullNip10TagsAndQuoteAndVisibility() {
        val client = SionNetworkClient(eventVerifier = { true })
        val evJson = JSONObject()
            .put("id", h(500))
            .put("pubkey", h(501))
            .put("created_at", 1700000000L)
            .put("kind", 1)
            .put("content", "chained reply")
            .put(
                "tags",
                JSONArray()
                    .put(JSONArray().put("e").put(h(1)).put("").put("root"))
                    .put(JSONArray().put("e").put(h(2)).put("").put("reply"))
                    .put(JSONArray().put("q").put(h(3)))
                    .put(JSONArray().put("p").put(h(4)))
                    .put(JSONArray().put("sion-visibility").put("logged_in"))
            )
        val frame = JSONArray().put("EVENT").put("sub1").put(evJson).toString()
        val parsed = client.parseVerifiedRelayMessage(frame)
        assertNotNull(parsed)
        assertEquals(h(1), parsed!!.rootEventId)
        assertEquals(h(2), parsed.replyEventId)
        assertEquals(h(2), parsed.eTag)
        assertEquals(h(3), parsed.qTag)
        assertEquals(listOf(h(4)), parsed.pTags)
        assertEquals("logged_in", parsed.visibilityTag)
        assertEquals(2, parsed.eTags.size)
    }

    @Test
    fun inactivitySessionGuardAndThemeAllowlistsFailClosed() {
        assertEquals(
            org.nostrcivic.mobile.state.HorizonThemePalette.HORIZON,
            org.nostrcivic.mobile.state.HorizonThemePalette.fromId("bluesky")
        )
        assertEquals(
            org.nostrcivic.mobile.state.HorizonThemePalette.SKYLINE,
            org.nostrcivic.mobile.state.HorizonThemePalette.fromId("skyline")
        )
        assertEquals(
            org.nostrcivic.mobile.state.HorizonThemePalette.AMETHYST,
            org.nostrcivic.mobile.state.HorizonThemePalette.fromId("amethyst")
        )
        assertEquals(
            org.nostrcivic.mobile.state.HorizonColorSchemeMode.SYSTEM,
            org.nostrcivic.mobile.state.HorizonColorSchemeMode.fromId("bogus")
        )
        val nowW = 1_800_000_000_000L
        val nowM = 500_000L
        // Valid within 15m
        assertTrue(
            org.nostrcivic.mobile.state.InactivitySessionGuard.isWithinWindow(
                lastWallMs = nowW - 60_000L, lastMonoMs = nowM - 60_000L,
                nowWallMs = nowW, nowMonoMs = nowM, timeoutMs = 900_000L
            )
        )
        // Expired wall clock
        assertFalse(
            org.nostrcivic.mobile.state.InactivitySessionGuard.isWithinWindow(
                lastWallMs = nowW - 901_000L, lastMonoMs = nowM - 60_000L,
                nowWallMs = nowW, nowMonoMs = nowM, timeoutMs = 900_000L
            )
        )
        // Clock rollback > 60s fails closed
        assertFalse(
            org.nostrcivic.mobile.state.InactivitySessionGuard.isWithinWindow(
                lastWallMs = nowW + 120_000L, lastMonoMs = nowM - 10_000L,
                nowWallMs = nowW, nowMonoMs = nowM, timeoutMs = 900_000L
            )
        )
        // Expired monotonic clock fails closed
        assertFalse(
            org.nostrcivic.mobile.state.InactivitySessionGuard.isWithinWindow(
                lastWallMs = nowW - 10_000L, lastMonoMs = 1_000L,
                nowWallMs = nowW, nowMonoMs = 905_000L, timeoutMs = 900_000L
            )
        )
        // Envelope within both idle and 24h absolute cap
        assertTrue(
            org.nostrcivic.mobile.state.InactivitySessionGuard.isEnvelopeWithinWindow(
                sealedAtWallMs = nowW - 3_600_000L, sealedAtMonoMs = nowM - 3_600_000L,
                lastWallMs = nowW - 60_000L, lastMonoMs = nowM - 60_000L,
                nowWallMs = nowW, nowMonoMs = nowM, timeoutMs = 900_000L
            )
        )
        // Envelope older than 24h fails closed even with fresh lastWallMs
        assertFalse(
            org.nostrcivic.mobile.state.InactivitySessionGuard.isEnvelopeWithinWindow(
                sealedAtWallMs = nowW - 86_401_000L, sealedAtMonoMs = 0L,
                lastWallMs = nowW - 1_000L, lastMonoMs = nowM - 1_000L,
                nowWallMs = nowW, nowMonoMs = nowM, timeoutMs = 900_000L
            )
        )
        // Clock rollback on sealedAtWallMs fails closed
        assertFalse(
            org.nostrcivic.mobile.state.InactivitySessionGuard.isEnvelopeWithinWindow(
                sealedAtWallMs = nowW + 120_000L, sealedAtMonoMs = 0L,
                lastWallMs = nowW - 1_000L, lastMonoMs = nowM - 1_000L,
                nowWallMs = nowW, nowMonoMs = nowM, timeoutMs = 900_000L
            )
        )
    }

    @Test
    fun listHandleSanitizationAndLightboxBounds() {
        assertEquals("@siranetwork", org.nostrcivic.mobile.state.sanitizeListMemberHandle("@SiraNetwork"))
        assertEquals("@alice", org.nostrcivic.mobile.state.sanitizeListMemberHandle("alice@sionhub.com"))
        assertEquals("@imgonerroralert1", org.nostrcivic.mobile.state.sanitizeListMemberHandle("<img onerror=alert(1)>"))
        assertNull(org.nostrcivic.mobile.state.sanitizeListMemberHandle("!!!"))

        val unzoomed = org.nostrcivic.mobile.state.clampLightboxTransform(0.5f, 200f, -200f, 1000f, 2000f)
        assertEquals(1f, unzoomed.scale)
        assertEquals(0f, unzoomed.offsetX)
        assertEquals(0f, unzoomed.offsetY)

        val zoomed = org.nostrcivic.mobile.state.clampLightboxTransform(6f, 9999f, -9999f, 1000f, 2000f)
        assertEquals(4f, zoomed.scale)
        assertEquals(1500f, zoomed.offsetX)
        assertEquals(-3000f, zoomed.offsetY)
    }
}
