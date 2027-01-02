import assert from "node:assert/strict";
import {
  MAX_REPLY_CHARS,
  computePostActorHashHex,
  defaultInteractionGate,
  evaluatePostInteractionGate,
  extractQuotedPostId,
  matchesMutedRule,
  normalizeReplyRecord,
  orderThreadReplies,
  parseNip10ThreadRefs,
  slugifyListId,
  sortRepliesAscending,
  validateAndNormalizeGate,
} from "./public/post_features.js";

const H = (n) => n.toString(16).padStart(64, "0");

// 1. parseNip10ThreadRefs: marked root+reply, single root, legacy single reply, positional unmarked, invalid ignored
{
  const r1 = parseNip10ThreadRefs([
    ["e", H(1), "", "root"],
    ["e", H(2), "", "reply"],
  ]);
  assert.deepEqual(r1, { rootId: H(1), parentId: H(2) });

  const r2 = parseNip10ThreadRefs([["e", H(1).toUpperCase(), "", "root"]]);
  assert.deepEqual(r2, { rootId: H(1), parentId: H(1) });

  const r3 = parseNip10ThreadRefs([["e", H(9), "", "reply"]]);
  assert.deepEqual(r3, { rootId: H(9), parentId: H(9) });

  const r4 = parseNip10ThreadRefs([["e", H(10)], ["e", H(11)], ["e", H(12)]]);
  assert.deepEqual(r4, { rootId: H(10), parentId: H(12) });

  const r5 = parseNip10ThreadRefs([["e", "not-hex"], ["e", "abc"]]);
  assert.deepEqual(r5, { rootId: "", parentId: "" });
}

// 2. Reverse-arrival 9-reply self-thread chain -> ascending order R1..R9 with vertical connector rail
{
  const rootPost = { id: H(100), pubkey: H(200) };
  const chain = [];
  for (let i = 1; i <= 9; i += 1) {
    chain.push({
      id: H(100 + i),
      pubkey: H(200),
      author: "Sira",
      text: `Reply ${i}`,
      createdAt: 1000 + i,
      parentId: i === 1 ? H(100) : H(100 + i - 1),
    });
  }
  const reversed = [...chain].reverse();
  const ordered = orderThreadReplies(rootPost, reversed);
  assert.equal(ordered.length, 9);
  for (let i = 0; i < 9; i += 1) {
    assert.equal(ordered[i].reply.id, H(101 + i));
    assert.equal(ordered[i].nested, false);
    assert.equal(ordered[i].selfThread, true);
    assert.equal(ordered[i].hasRailBelow, i < 8);
  }
}

// 3. Length cap: 500-char reply preserved in full, capped at MAX_REPLY_CHARS (1000)
{
  const r500 = normalizeReplyRecord({ id: H(5), text: "x".repeat(500), createdAt: 10 }, H(1));
  assert.equal(r500.text.length, 500);
  const r1200 = normalizeReplyRecord({ id: H(6), text: "y".repeat(1200), createdAt: 11 }, H(1));
  assert.equal(r1200.text.length, MAX_REPLY_CHARS);
  assert.equal(MAX_REPLY_CHARS, 1000);
}

// 4. Cycle / self-parent safety + third-party 1-level indent + orphan fallback
{
  const rootPost = { id: H(1), pubkey: H(10) };
  const replies = [
    { id: H(1), pubkey: H(10), author: "A", text: "dup root", createdAt: 1, parentId: H(1) },
    { id: H(2), pubkey: H(10), author: "A", text: "self parent", createdAt: 2, parentId: H(2) },
    { id: H(3), pubkey: H(11), author: "B", text: "cycle A", createdAt: 3, parentId: H(4) },
    { id: H(4), pubkey: H(12), author: "C", text: "cycle B", createdAt: 4, parentId: H(3) },
    { id: H(5), pubkey: H(11), author: "B", text: "branch", createdAt: 5, parentId: H(1) },
    { id: H(6), pubkey: H(13), author: "D", text: "orphan", createdAt: 6, parentId: H(999) },
  ];
  const ordered = orderThreadReplies(rootPost, replies);
  const ids = ordered.map((x) => x.reply.id);
  assert.ok(!ids.includes(H(1)));
  assert.ok(!ids.includes(H(2)));
  assert.ok(ids.includes(H(3)));
  assert.ok(ids.includes(H(4)));
  assert.ok(ids.includes(H(5)));
  assert.ok(ids.includes(H(6)));
  assert.equal(ordered.find((x) => x.reply.id === H(5)).nested, true);
}

// 5. Interaction gate evaluation + salted cross-post hash unlinkability
{
  const postId = H(50);
  const authorPk = H(60);
  const viewerPk = H(61);
  const salt = "0123456789abcdef0123456789abcdef";
  const hash1 = await computePostActorHashHex(postId, viewerPk, salt);
  const hash2 = await computePostActorHashHex(H(51), viewerPk, salt);
  const hashUnsalted = await computePostActorHashHex(postId, viewerPk);
  assert.match(hash1, /^[0-9a-f]{64}$/);
  assert.notEqual(hash1, hash2);
  assert.notEqual(hash1, hashUnsalted);

  const post = { id: postId, pubkey: authorPk, mentionedPubkeys: [H(62)] };
  const gateNobody = validateAndNormalizeGate(postId, {
    v: 1,
    post_id: postId,
    reply_mode: "nobody",
    allow_quotes: false,
    logged_in_only: true,
  });
  assert.ok(gateNobody);

  // Author always allowed & visible
  const evAuthor = evaluatePostInteractionGate(post, gateNobody, authorPk, { signedIn: true });
  assert.equal(evAuthor.canReply, true);
  assert.equal(evAuthor.canQuote, true);
  assert.equal(evAuthor.visibleToViewer, true);

  // Guest blocked from logged_in_only post
  const evGuest = evaluatePostInteractionGate(post, gateNobody, "", { signedIn: false });
  assert.equal(evGuest.visibleToViewer, false);
  assert.equal(evGuest.canReply, false);
  assert.equal(evGuest.canQuote, false);

  // Restricted: followers + mentioned + hashed list (no plaintext allowed_list_d_tags leaked!)
  const gateRest = validateAndNormalizeGate(postId, {
    v: 1,
    post_id: postId,
    reply_mode: "restricted",
    allow_followers: true,
    allow_mentioned: true,
    allow_lists: true,
    gate_salt: salt,
    allowed_pubkey_hashes: [hash1],
    allow_quotes: true,
  });
  assert.equal(gateRest.allow_lists, true);
  assert.equal(gateRest.gate_salt, salt);
  assert.equal("allowed_list_d_tags" in gateRest, false);
  assert.equal(evaluatePostInteractionGate(post, gateRest, viewerPk, { signedIn: true, actorHash: hash1 }).canReply, true);
  assert.equal(evaluatePostInteractionGate(post, gateRest, H(62), { signedIn: true }).canReply, true);
  const evPrivFollow = evaluatePostInteractionGate(post, gateRest, H(63), { signedIn: true, viewerFollowsAuthor: true });
  assert.equal(evPrivFollow.canReply, false);
  assert.equal(evPrivFollow.needsFollowProof, true);
  assert.equal(evaluatePostInteractionGate(post, gateRest, H(63), { signedIn: true, hasScopedFollowAttestation: true }).canReply, true);

  // Invalid gate rejected
  assert.equal(validateAndNormalizeGate(postId, { v: 1, post_id: H(99), reply_mode: "anyone" }), null);
  assert.equal(validateAndNormalizeGate(postId, { v: 1, post_id: postId, reply_mode: "bogus" }), null);
  assert.equal(defaultInteractionGate(postId).allow_quotes, true);
}

// 6. Quote tag extraction, mute matching, list slugification, ascending sort
{
  assert.equal(extractQuotedPostId([["q", H(77).toUpperCase()]]), H(77));
  assert.equal(extractQuotedPostId([["q", "bad"]]), "");
  assert.equal(matchesMutedRule("Breaking #Traffic alert near MG Road", ["#traffic"]), true);
  assert.equal(matchesMutedRule("Quiet morning walk", ["traffic"]), false);
  assert.equal(slugifyListId("Close Friends!"), "sion-list:close-friends");
  const sorted = sortRepliesAscending([
    { id: H(2), createdAt: 10 },
    { id: H(1), createdAt: 10 },
    { id: H(3), createdAt: 5 },
  ]);
  assert.deepEqual(sorted.map((x) => x.id), [H(3), H(1), H(2)]);
}

// 7. Inactivity session TTL + appearance normalizers (self-attack probes)
{
  const {
    DEFAULT_IDLE_TIMEOUT_MS,
    isSessionStillValid,
    normalizeColorScheme,
    normalizeIdleTimeoutMs,
    normalizeThemePalette,
  } = await import("./public/session_lock.js");

  assert.equal(normalizeIdleTimeoutMs(300_000), 300_000);
  assert.equal(normalizeIdleTimeoutMs(999), DEFAULT_IDLE_TIMEOUT_MS);
  assert.equal(normalizeColorScheme("dark"), "dark");
  assert.equal(normalizeColorScheme("light"), "light");
  assert.equal(normalizeColorScheme("neon-bogus"), "light dark");
  assert.equal(normalizeThemePalette("skyline"), "skyline");
  assert.equal(normalizeThemePalette("amethyst"), "amethyst");
  assert.equal(normalizeThemePalette("bluesky"), "horizon");

  const pk = H(42);
  const now = 1_800_000_000_000;
  // Valid inside 15m window
  assert.equal(
    isSessionStillValid({ lastActiveMs: now - 60_000, expiresAtMs: now + 840_000, timeoutMs: 900_000, nowMs: now, pubkeyHex: pk, expectedPubkeyHex: pk }),
    true
  );
  // Expired after idle window
  assert.equal(
    isSessionStillValid({ lastActiveMs: now - 901_000, expiresAtMs: now + 10_000, timeoutMs: 900_000, nowMs: now, pubkeyHex: pk, expectedPubkeyHex: pk }),
    false
  );
  // Clock rollback > 60s fails closed
  assert.equal(
    isSessionStillValid({ lastActiveMs: now + 120_000, expiresAtMs: now + 900_000, timeoutMs: 900_000, nowMs: now, pubkeyHex: pk, expectedPubkeyHex: pk }),
    false
  );
  // Pubkey mismatch fails closed
  assert.equal(
    isSessionStillValid({ lastActiveMs: now - 10_000, expiresAtMs: now + 890_000, timeoutMs: 900_000, nowMs: now, pubkeyHex: pk, expectedPubkeyHex: H(43) }),
    false
  );
  // 24h absolute cap enforced via expiresAtMs even if lastActiveMs is fresh
  assert.equal(
    isSessionStillValid({ lastActiveMs: now - 1_000, expiresAtMs: now - 1, timeoutMs: 900_000, nowMs: now, pubkeyHex: pk, expectedPubkeyHex: pk }),
    false
  );
  // Zero / missing timestamp fails closed
  assert.equal(
    isSessionStillValid({ lastActiveMs: 0, expiresAtMs: now + 900_000, timeoutMs: 900_000, nowMs: now, pubkeyHex: pk, expectedPubkeyHex: pk }),
    false
  );
}

console.log("test_post_features_and_threads.mjs: ALL CHECKS PASSED");
