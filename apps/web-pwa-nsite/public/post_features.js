// Pure helpers for NIP-10 chained threads (Issue #120) and Bluesky post-level features
// (interaction gates, salted actor hashing, mute matching, quote tags, and custom lists).

export const MAX_REPLY_CHARS = 1000;
export const MAX_REPLIES_PER_THREAD = 100;
export const MAX_BOOKMARKS = 500;
export const MAX_MUTED_THREADS = 200;
export const MAX_MUTED_WORDS = 100;
export const MAX_MUTED_WORD_LEN = 64;
export const MAX_USER_LISTS = 50;
export const MAX_MEMBERS_PER_LIST = 200;
export const MAX_ALLOWED_PUBKEY_HASHES = 500;
export const MAX_ALLOWED_LIST_D_TAGS = 20;

const HEX64_RE = /^[0-9a-f]{64}$/i;

export function isHex64(val) {
  return typeof val === "string" && HEX64_RE.test(val);
}

/**
 * Shared NIP-10 thread reference parser (matches Issue #120 + Rust + Android).
 * - Validates every "e" tag ID against /^[0-9a-f]{64}$/i and lowercases it.
 * - Prefers explicit "root" / "reply" markers; falls back to positional unmarked tags.
 */
export function parseNip10ThreadRefs(tags) {
  const eTags = (Array.isArray(tags) ? tags : []).filter(
    (tg) => Array.isArray(tg) && tg[0] === "e" && isHex64(tg[1] || "")
  );
  if (eTags.length === 0) return { rootId: "", parentId: "" };
  const rootTag = eTags.find((tg) => tg[3] === "root");
  const replyTag = eTags.find((tg) => tg[3] === "reply");
  if (rootTag || replyTag) {
    const rootId = String((rootTag || replyTag)[1]).toLowerCase();
    const parentId = String((replyTag || rootTag)[1]).toLowerCase();
    return { rootId, parentId };
  }
  const first = String(eTags[0][1]).toLowerCase();
  const last = String(eTags[eTags.length - 1][1]).toLowerCase();
  return { rootId: first, parentId: last };
}

/**
 * Normalizes cached replies from localStorage and sorts chronologically ascending.
 */
export function normalizeReplyRecord(raw, rootId) {
  if (!raw || typeof raw !== "object") return null;
  const rid = String(rootId || "").toLowerCase();
  const id = typeof raw.id === "string" ? raw.id.toLowerCase() : "";
  const parentId = isHex64(raw.parentId) ? raw.parentId.toLowerCase() : rid;
  return {
    id,
    pubkey: typeof raw.pubkey === "string" ? raw.pubkey.toLowerCase() : "",
    author: typeof raw.author === "string" && raw.author.trim() ? raw.author.trim().slice(0, 80) : "Neighbor",
    text: String(raw.text || "").slice(0, MAX_REPLY_CHARS),
    createdAt: Number(raw.createdAt) || 0,
    parentId,
  };
}

export function sortRepliesAscending(replies) {
  return [...(Array.isArray(replies) ? replies : [])].sort(
    (a, b) => (Number(a.createdAt) || 0) - (Number(b.createdAt) || 0) || String(a.id || "").localeCompare(String(b.id || ""))
  );
}

/**
 * Cycle-safe NIP-10 thread ordering for display.
 * - Author self-thread chains render linearly with a vertical rail (`nested: false`, `hasRail: true`).
 * - Third-party branch replies indent at most 1 level (`nested: true`).
 * - Orphans (missing parent) still appear sorted chronologically so nothing is silently dropped.
 */
export function orderThreadReplies(rootPost, replies) {
  const rootId = String(rootPost?.id || "").toLowerCase();
  const rootPubkey = String(rootPost?.pubkey || "").toLowerCase();
  const sorted = sortRepliesAscending(replies);
  const byId = new Map();
  const childrenByParent = new Map();

  for (const r of sorted) {
    const rid = String(r.id || "").toLowerCase();
    if (!rid || rid === rootId) continue;
    if (r.parentId && r.parentId.toLowerCase() === rid) continue;
    if (byId.has(rid)) continue;
    byId.set(rid, r);
    const parent = isHex64(r.parentId) ? r.parentId.toLowerCase() : rootId;
    if (!childrenByParent.has(parent)) childrenByParent.set(parent, []);
    childrenByParent.get(parent).push(r);
  }

  const visited = new Set([rootId]);
  const ordered = [];

  function walk(parentId, depth, inSelfChain) {
    const kids = childrenByParent.get(parentId) || [];
    for (const child of kids) {
      const cid = String(child.id || "").toLowerCase();
      if (visited.has(cid)) continue;
      visited.add(cid);
      const isAuthorSelf = Boolean(rootPubkey) && String(child.pubkey || "").toLowerCase() === rootPubkey;
      const selfThreadNode = isAuthorSelf && inSelfChain;
      const nested = !selfThreadNode;
      ordered.push({
        reply: child,
        nested,
        selfThread: selfThreadNode,
        hasRailBelow: false,
      });
      walk(cid, selfThreadNode ? 0 : Math.min(depth + 1, 2), selfThreadNode);
    }
  }

  walk(rootId, 0, true);

  // Orphan / broken-chain fallback: ensure every valid reply renders cleanly without hanging.
  for (const r of sorted) {
    const rid = String(r.id || "").toLowerCase();
    if (!rid || visited.has(rid) || rid === rootId) continue;
    if (r.parentId && r.parentId.toLowerCase() === rid) continue;
    visited.add(rid);
    const isAuthorSelf = Boolean(rootPubkey) && String(r.pubkey || "").toLowerCase() === rootPubkey;
    ordered.push({
      reply: r,
      nested: !isAuthorSelf,
      selfThread: isAuthorSelf,
      hasRailBelow: false,
    });
  }

  for (let i = 0; i < ordered.length - 1; i += 1) {
    const cur = ordered[i];
    const next = ordered[i + 1];
    if (
      cur.selfThread &&
      next.selfThread &&
      String(next.reply?.parentId || "").toLowerCase() === String(cur.reply?.id || "").toLowerCase()
    ) {
      cur.hasRailBelow = true;
    }
  }
  return ordered;
}

/**
 * Computes per-post salted actor hash:
 * - with `gateSalt`: `SHA-256(salt_lower + ":" + postId_lower + ":" + pubkey_lower)`
 * - without `gateSalt`: `SHA-256(postId_lower + ":" + pubkey_lower)`
 */
export async function computePostActorHashHex(postId, actorPubkey, gateSalt = "") {
  const salt = String(gateSalt || "").trim().toLowerCase();
  const base = `${String(postId || "").trim().toLowerCase()}:${String(actorPubkey || "").trim().toLowerCase()}`;
  const input = salt ? `${salt}:${base}` : base;
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function defaultInteractionGate(postId = "") {
  return {
    v: 1,
    post_id: String(postId || "").toLowerCase(),
    reply_mode: "anyone",
    allow_followers: false,
    allow_following: false,
    allow_mentioned: false,
    allow_lists: false,
    gate_salt: "",
    allowed_pubkey_hashes: [],
    allow_quotes: true,
    logged_in_only: false,
  };
}

export function validateAndNormalizeGate(dTag, raw) {
  if (!isHex64(dTag)) return null;
  const postId = dTag.toLowerCase();
  if (!raw || typeof raw !== "object") return null;
  if (raw.v !== 1 || String(raw.post_id || "").toLowerCase() !== postId) return null;
  const mode = String(raw.reply_mode || "");
  if (!["anyone", "nobody", "restricted"].includes(mode)) return null;
  const salt = typeof raw.gate_salt === "string" && /^[0-9a-f]{0,64}$/i.test(raw.gate_salt)
    ? raw.gate_salt.toLowerCase()
    : "";
  const hashes = Array.isArray(raw.allowed_pubkey_hashes)
    ? raw.allowed_pubkey_hashes.filter((x) => isHex64(x)).map((x) => x.toLowerCase()).slice(0, MAX_ALLOWED_PUBKEY_HASHES)
    : [];
  return {
    v: 1,
    post_id: postId,
    reply_mode: mode,
    allow_followers: Boolean(raw.allow_followers),
    allow_following: Boolean(raw.allow_following),
    allow_mentioned: Boolean(raw.allow_mentioned),
    allow_lists: Boolean(raw.allow_lists) || (Array.isArray(raw.allowed_list_d_tags) && raw.allowed_list_d_tags.length > 0),
    gate_salt: salt,
    allowed_pubkey_hashes: hashes,
    allow_quotes: raw.allow_quotes !== false,
    logged_in_only: Boolean(raw.logged_in_only),
  };
}

/**
 * Pure post interaction evaluator mirroring Rust `strfry-civic-policy` and Android.
 */
export function evaluatePostInteractionGate(post, gate, viewerPubkey, ctx = {}) {
  const authorPk = String(post?.pubkey || "").toLowerCase();
  const viewerPk = String(viewerPubkey || "").toLowerCase();
  const isAuthor = Boolean(viewerPk && authorPk && viewerPk === authorPk);
  const signedIn = Boolean(ctx.signedIn);
  const loggedInOnly = Boolean(gate?.logged_in_only || post?.loggedInOnly);

  const visibleToViewer = !loggedInOnly || signedIn;
  if (!gate || isAuthor) {
    return {
      canReply: true,
      replyReason: "",
      canQuote: true,
      quoteReason: "",
      needsFollowProof: false,
      visibleToViewer,
      label: !gate || gate.reply_mode === "anyone"
        ? "Anyone can reply"
        : gate.reply_mode === "nobody"
          ? "Replies disabled"
          : "Replies restricted",
    };
  }

  const canQuote = gate.allow_quotes !== false;
  const quoteReason = canQuote ? "" : "Quote posts are turned off by the author.";

  if (gate.reply_mode === "anyone") {
    return { canReply: true, replyReason: "", canQuote, quoteReason, needsFollowProof: false, visibleToViewer, label: "Anyone can reply" };
  }
  if (gate.reply_mode === "nobody") {
    return {
      canReply: false,
      replyReason: "Replies are turned off by the author.",
      canQuote,
      quoteReason,
      needsFollowProof: false,
      visibleToViewer,
      label: "Replies disabled",
    };
  }

  const actorHash = String(ctx.actorHash || "").toLowerCase();
  const hashAllowed = Boolean(actorHash) && (gate.allowed_pubkey_hashes || []).includes(actorHash);
  const mentions = Array.isArray(post?.mentionedPubkeys)
    ? post.mentionedPubkeys.map((p) => String(p).toLowerCase())
    : [];
  const mentionedOk = Boolean(gate.allow_mentioned) && Boolean(viewerPk) && mentions.includes(viewerPk);
  const listOrFollowingOk = (Boolean(gate.allow_following) || Boolean(gate.allow_lists)) && hashAllowed;
  const viewerFollowsPrivately = Boolean(ctx.viewerFollowsAuthor);
  const hasAttestation = Boolean(ctx.hasScopedFollowAttestation || ctx.isPublicFollower);
  const followersOk = Boolean(gate.allow_followers) && (hashAllowed || hasAttestation);

  const canReply = mentionedOk || listOrFollowingOk || followersOk;
  const needsFollowProof = !canReply && Boolean(gate.allow_followers) && viewerFollowsPrivately && !hasAttestation;

  return {
    canReply,
    replyReason: canReply
      ? ""
      : needsFollowProof
        ? "Confirm you follow this author to reply."
        : "Only selected people can reply to this post.",
    canQuote,
    quoteReason,
    needsFollowProof,
    visibleToViewer,
    label: "Replies restricted",
  };
}

export function extractQuotedPostId(tags) {
  for (const tg of Array.isArray(tags) ? tags : []) {
    if (Array.isArray(tg) && tg[0] === "q" && isHex64(tg[1] || "")) {
      return String(tg[1]).toLowerCase();
    }
  }
  return "";
}

export function normalizeMuteWord(raw) {
  const clean = String(raw || "").trim().toLowerCase().slice(0, MAX_MUTED_WORD_LEN);
  return clean;
}

export function matchesMutedRule(text, mutedWords) {
  if (!Array.isArray(mutedWords) || mutedWords.length === 0) return false;
  const hay = String(text || "").toLowerCase();
  if (!hay) return false;
  for (const rule of mutedWords) {
    const r = normalizeMuteWord(rule);
    if (!r) continue;
    if (r.startsWith("#")) {
      if (hay.includes(r)) return true;
    } else if (hay.includes(r)) {
      return true;
    }
  }
  return false;
}

export function slugifyListId(name) {
  const slug = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return `sion-list:${slug || "list"}`;
}
