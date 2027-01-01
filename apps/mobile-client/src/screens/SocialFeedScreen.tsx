import React, { useState } from "react";
import { FlatList, Image, Modal, Pressable, StyleSheet, Text, TextInput, View } from "react-native";
import { FeedSortMode, MediaAttachmentDto, ReporterRole, SocialPostDto } from "../bridge/NativeCivicCoreSpec";
import { getMobileLanguageMeta, tMobile } from "../i18n/languages";
import {
  formatAttachmentBytes,
  isSafeSameOriginBlossomUrl,
  isValidNostrEventId,
  SAFE_BLOSSOM_MIMES,
} from "../utils/mediaImeta";

export interface SocialFeedScreenProps {
  language: string;
  wardId: string;
  reporterRole: ReporterRole;
  sortMode: FeedSortMode;
  posts: SocialPostDto[];
  followingPubkeys: string[];
  originUrl?: string;
  focusedPostId?: string | null;
  isSignedIn?: boolean;
  onRequireSignIn?: (reason: string) => void;
  onClearFocus?: () => void;
  onAttachMedia?: (kind: "image" | "audio" | "video" | "pdf") => void;
  onPlayMedia?: (attachment: MediaAttachmentDto) => void;
  onOpenPdfInline?: (attachment: MediaAttachmentDto) => void;
  onDownloadMedia?: (attachment: MediaAttachmentDto) => void;
  onChangeRole: (role: ReporterRole) => void;
  onChangeSort: (mode: FeedSortMode) => void;
  onPublishPost: (text: string) => void;
  onToggleLike: (postId: string) => void;
  onAddReply: (postId: string, text: string) => void;
  onToggleFollow: (pubkeyHex: string) => void;
}

export const SocialFeedScreen: React.FC<SocialFeedScreenProps> = ({
  language,
  wardId,
  reporterRole,
  sortMode,
  posts,
  followingPubkeys,
  originUrl = "",
  focusedPostId = null,
  isSignedIn = true,
  onRequireSignIn,
  onClearFocus,
  onAttachMedia,
  onPlayMedia,
  onOpenPdfInline,
  onDownloadMedia,
  onChangeRole,
  onChangeSort,
  onPublishPost,
  onToggleLike,
  onAddReply,
  onToggleFollow,
}) => {
  const [draft, setDraft] = useState("");
  const [replyDrafts, setReplyDrafts] = useState<Record<string, string>>({});
  const [guestBannerDismissed, setGuestBannerDismissed] = useState(false);
  const [previewPdf, setPreviewPdf] = useState<MediaAttachmentDto | null>(null);
  const isRtl = getMobileLanguageMeta(language).dir === "rtl";

  const ensureSignedIn = (reason: string): boolean => {
    if (isSignedIn) return true;
    onRequireSignIn?.(reason);
    return false;
  };

  const renderMediaAttachment = (att: MediaAttachmentDto, idx: number) => {
    const safe = isSafeSameOriginBlossomUrl(att.url, originUrl);
    if (!safe || !SAFE_BLOSSOM_MIMES.has(att.mimeType.toLowerCase())) return null;
    const resolvedUri = originUrl ? `${originUrl.replace(/\/+$/, "")}${safe.url}` : safe.url;
    const sizeLabel = formatAttachmentBytes(att.sizeBytes);
    const shaShort = att.sha256 ? att.sha256.slice(0, 12) : safe.sha256.slice(0, 12);

    if (att.kind === "image") {
      const aspect = att.width && att.height ? att.width / att.height : 1200 / 628;
      return (
        <View key={`${safe.url}-${idx}`} style={styles.mediaBox}>
          <Image
            source={{ uri: resolvedUri }}
            accessibilityLabel={att.alt || att.filename || "Attached image"}
            style={[styles.mediaImage, { aspectRatio: aspect }]}
            resizeMode="contain"
          />
          {att.alt ? <Text style={styles.mediaMeta}>{att.alt}</Text> : null}
        </View>
      );
    }

    if (att.kind === "audio") {
      return (
        <View key={`${safe.url}-${idx}`} style={styles.mediaBox}>
          <Text style={styles.mediaTitle}>Audio · {att.filename || "voice-note.ogg"}</Text>
          <Text style={styles.mediaMeta}>
            {[att.mimeType, sizeLabel, shaShort ? `SHA-256 ${shaShort}…` : ""].filter(Boolean).join(" · ")}
          </Text>
          <View style={styles.actionRow}>
            <Pressable style={styles.smallBtn} onPress={() => onPlayMedia?.({ ...att, url: resolvedUri })}>
              <Text style={styles.smallBtnText}>Play Audio</Text>
            </Pressable>
            <Pressable style={styles.smallBtn} onPress={() => onDownloadMedia?.({ ...att, url: resolvedUri })}>
              <Text style={styles.smallBtnText}>Download</Text>
            </Pressable>
          </View>
        </View>
      );
    }

    if (att.kind === "video") {
      const hlsSafe = att.hlsUrl ? isSafeSameOriginBlossomUrl(att.hlsUrl, originUrl) : null;
      const playUri = hlsSafe ? (originUrl ? `${originUrl.replace(/\/+$/, "")}${hlsSafe.url}` : hlsSafe.url) : resolvedUri;
      return (
        <View key={`${safe.url}-${idx}`} style={styles.mediaBox}>
          <Text style={styles.mediaTitle}>Video · {att.filename || "video.mp4"}</Text>
          <Text style={styles.mediaMeta}>
            {[att.width && att.height ? `${att.width}×${att.height}` : "", hlsSafe ? "HLS Adaptive" : att.mimeType, sizeLabel]
              .filter(Boolean)
              .join(" · ")}
          </Text>
          <View style={styles.actionRow}>
            <Pressable style={styles.smallBtn} onPress={() => onPlayMedia?.({ ...att, url: playUri, hlsUrl: hlsSafe ? playUri : null })}>
              <Text style={styles.smallBtnText}>Play Video</Text>
            </Pressable>
            <Pressable style={styles.smallBtn} onPress={() => onDownloadMedia?.({ ...att, url: resolvedUri })}>
              <Text style={styles.smallBtnText}>Open Video</Text>
            </Pressable>
          </View>
        </View>
      );
    }

    return (
      <View key={`${safe.url}-${idx}`} style={styles.mediaBox}>
        <Text style={styles.mediaTitle}>PDF · {att.filename || "document.pdf"}</Text>
        <Text style={styles.mediaMeta}>
          {[sizeLabel || "Document", shaShort ? `SHA-256 ${shaShort}…` : ""].filter(Boolean).join(" · ")}
        </Text>
        <View style={styles.actionRow}>
          <Pressable
            style={styles.smallBtn}
            onPress={() => {
              const target = { ...att, url: resolvedUri };
              setPreviewPdf(target);
              onOpenPdfInline?.(target);
            }}
          >
            <Text style={styles.smallBtnText}>Preview PDF Inline</Text>
          </Pressable>
          <Pressable style={styles.smallBtn} onPress={() => onDownloadMedia?.({ ...att, url: resolvedUri })}>
            <Text style={styles.smallBtnText}>Open / Download PDF</Text>
          </Pressable>
        </View>
      </View>
    );
  };

  const sorts: Array<{ key: FeedSortMode; label: string }> = [
    { key: "chronological", label: tMobile(language, "sortLatest") },
    { key: "likes", label: tMobile(language, "sortLikes") },
    { key: "location", label: tMobile(language, "sortNearby") },
    { key: "popularity", label: tMobile(language, "sortPopular") },
  ];

  const validFocusId = focusedPostId && isValidNostrEventId(focusedPostId) ? focusedPostId : null;
  const displayPosts = validFocusId ? posts.filter((p) => p.post_id === validFocusId) : posts;

  return (
    <View style={[styles.container, isRtl && styles.rtl]}>
      {!isSignedIn && validFocusId && !guestBannerDismissed ? (
        <View style={styles.guestBanner}>
          <Text style={styles.guestBannerText}>
            You're viewing a shared post. Sign in to like, comment, or post.
          </Text>
          <View style={styles.actionRow}>
            <Pressable style={styles.sendSmallBtn} onPress={() => onRequireSignIn?.("Sign in to like, comment, or post.")}>
              <Text style={styles.primaryText}>Sign In</Text>
            </Pressable>
            <Pressable style={styles.smallBtn} onPress={() => setGuestBannerDismissed(true)}>
              <Text style={styles.smallBtnText}>×</Text>
            </Pressable>
          </View>
        </View>
      ) : null}

      {validFocusId ? (
        <View style={styles.focusHeader}>
          <Text style={styles.mediaTitle}>Shared Post</Text>
          <Pressable style={styles.smallBtn} onPress={() => onClearFocus?.()}>
            <Text style={styles.smallBtnText}>← All Posts</Text>
          </Pressable>
        </View>
      ) : null}

      <View style={styles.composer}>
        <View style={styles.roleRow}>
          <Pressable
            style={[styles.chip, reporterRole === "resident" && styles.chipActive]}
            onPress={() => onChangeRole("resident")}
          >
            <Text style={styles.chipText}>{tMobile(language, "roleResident")}</Text>
          </Pressable>
          <Pressable
            style={[styles.chip, reporterRole === "visitor" && styles.chipActive]}
            onPress={() => onChangeRole("visitor")}
          >
            <Text style={styles.chipText}>{tMobile(language, "roleVisitor")}</Text>
          </Pressable>
          <Text style={styles.wardMeta}>{wardId}</Text>
        </View>
        <TextInput
          style={[styles.input, isRtl && styles.rtlInput]}
          value={draft}
          onChangeText={setDraft}
          placeholder={tMobile(language, "socialPlaceholder")}
          placeholderTextColor="#64748B"
          multiline
        />
        <View style={styles.actionRow}>
          {(["image", "audio", "video", "pdf"] as const).map((mk) => (
            <Pressable
              key={mk}
              style={styles.smallBtn}
              onPress={() => {
                if (!ensureSignedIn("Sign in to attach media.")) return;
                onAttachMedia?.(mk);
              }}
            >
              <Text style={styles.smallBtnText}>{mk === "pdf" ? "PDF" : mk[0].toUpperCase() + mk.slice(1)}</Text>
            </Pressable>
          ))}
        </View>
        <Pressable
          style={styles.primaryBtn}
          onPress={() => {
            if (!ensureSignedIn("Sign in to publish a post.")) return;
            if (!draft.trim()) return;
            onPublishPost(draft);
            setDraft("");
          }}
        >
          <Text style={styles.primaryText}>{tMobile(language, "postBtn")}</Text>
        </Pressable>
      </View>

      <View style={styles.sortRow}>
        {sorts.map((s) => (
          <Pressable
            key={s.key}
            style={[styles.chip, sortMode === s.key && styles.chipActive]}
            onPress={() => onChangeSort(s.key)}
          >
            <Text style={styles.chipText}>{s.label}</Text>
          </Pressable>
        ))}
      </View>

      <FlatList
        data={displayPosts}
        keyExtractor={(item) => item.post_id}
        contentContainerStyle={styles.listPad}
        ListEmptyComponent={<Text style={styles.empty}>No posts yet. Share your first neighborhood update.</Text>}
        renderItem={({ item }) => {
          const isFollowing = followingPubkeys.includes(item.author_pubkey_hex);
          const replyText = replyDrafts[item.post_id] ?? "";
          const attachments = Array.isArray(item.mediaAttachments) ? item.mediaAttachments : [];
          return (
            <View style={styles.card}>
              <View style={styles.cardHead}>
                <Text style={styles.author}>{item.author_name}</Text>
                <Text style={styles.meta}>
                  {item.ward_id} · {item.reporter_role === "visitor" ? "Visitor" : "Resident"}
                </Text>
              </View>
              <Text style={styles.body}>{item.text}</Text>
              {attachments.map((att, idx) => renderMediaAttachment(att, idx))}
              <View style={styles.actionRow}>
                <Pressable
                  style={styles.smallBtn}
                  onPress={() => {
                    if (!ensureSignedIn("Sign in to like posts.")) return;
                    onToggleLike(item.post_id);
                  }}
                >
                  <Text style={styles.smallBtnText}>
                    {tMobile(language, "like")} ({item.likes})
                  </Text>
                </Pressable>
                <Pressable
                  style={styles.smallBtn}
                  onPress={() => {
                    if (!ensureSignedIn("Sign in to follow neighbors.")) return;
                    onToggleFollow(item.author_pubkey_hex);
                  }}
                >
                  <Text style={styles.smallBtnText}>
                    {isFollowing ? tMobile(language, "following") : tMobile(language, "follow")}
                  </Text>
                </Pressable>
              </View>
              {item.replies.map((r) => (
                <Text key={r.reply_id} style={styles.replyLine}>
                  {r.author_name}: {r.text}
                </Text>
              ))}
              <View style={styles.replyRow}>
                <TextInput
                  style={styles.replyInput}
                  value={replyText}
                  onChangeText={(txt) => setReplyDrafts((prev) => ({ ...prev, [item.post_id]: txt }))}
                  placeholder={tMobile(language, "reply")}
                  placeholderTextColor="#64748B"
                />
                <Pressable
                  style={styles.sendSmallBtn}
                  onPress={() => {
                    if (!ensureSignedIn("Sign in to comment or reply.")) return;
                    if (!replyText.trim()) return;
                    onAddReply(item.post_id, replyText);
                    setReplyDrafts((prev) => ({ ...prev, [item.post_id]: "" }));
                  }}
                >
                  <Text style={styles.primaryText}>{tMobile(language, "send")}</Text>
                </Pressable>
              </View>
            </View>
          );
        }}
      />

      <Modal visible={previewPdf !== null} transparent animationType="slide" onRequestClose={() => setPreviewPdf(null)}>
        <View style={styles.modalBackdrop}>
          <View style={styles.modalCard}>
            <Text style={styles.mediaTitle}>PDF Preview · {previewPdf?.filename || "document.pdf"}</Text>
            <Text style={styles.mediaMeta}>
              {[
                previewPdf?.mimeType || "application/pdf",
                formatAttachmentBytes(previewPdf?.sizeBytes) || "",
                previewPdf?.sha256 ? `SHA-256: ${previewPdf.sha256.slice(0, 16)}…` : "",
              ]
                .filter(Boolean)
                .join(" · ")}
            </Text>
            <Text style={styles.mediaMeta} numberOfLines={2}>
              {previewPdf?.url || ""}
            </Text>
            <Text style={styles.body}>
              {previewPdf?.alt || "Verified Blossom PDF document ready for inline viewing or download."}
            </Text>
            <View style={styles.actionRow}>
              <Pressable
                style={styles.sendSmallBtn}
                onPress={() => {
                  if (previewPdf) onDownloadMedia?.(previewPdf);
                }}
              >
                <Text style={styles.primaryText}>Open in PDF Viewer</Text>
              </Pressable>
              <Pressable style={styles.smallBtn} onPress={() => setPreviewPdf(null)}>
                <Text style={styles.smallBtnText}>Close</Text>
              </Pressable>
            </View>
          </View>
        </View>
      </Modal>
    </View>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#F1F5F9" },
  rtl: { direction: "rtl" },
  rtlInput: { textAlign: "right", writingDirection: "rtl" },
  guestBanner: { backgroundColor: "#EFF6FF", padding: 10, borderBottomWidth: 1, borderColor: "#93C5FD", flexDirection: "row", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" },
  guestBannerText: { flex: 1, fontSize: 12, fontWeight: "600", color: "#1E3A8A" },
  focusHeader: { backgroundColor: "#FFFFFF", paddingHorizontal: 12, paddingVertical: 8, borderBottomWidth: 1, borderColor: "#CBD5E1", flexDirection: "row", justifyContent: "space-between", alignItems: "center" },
  composer: { backgroundColor: "#FFFFFF", padding: 12, borderBottomWidth: 1, borderColor: "#CBD5E1", gap: 8 },
  roleRow: { flexDirection: "row", alignItems: "center", gap: 8, flexWrap: "wrap" },
  wardMeta: { marginStart: "auto", fontSize: 12, color: "#475569", fontWeight: "600" },
  input: { borderWidth: 1, borderColor: "#CBD5E1", borderRadius: 8, padding: 10, color: "#0F172A", minHeight: 56 },
  primaryBtn: { backgroundColor: "#1D4ED8", borderRadius: 8, paddingVertical: 10, alignItems: "center" },
  primaryText: { color: "#FFFFFF", fontSize: 13, fontWeight: "700" },
  sortRow: { flexDirection: "row", gap: 6, padding: 10, backgroundColor: "#E2E8F0" },
  chip: { paddingHorizontal: 10, paddingVertical: 6, borderRadius: 16, backgroundColor: "#CBD5E1" },
  chipActive: { backgroundColor: "#1E3A8A" },
  chipText: { fontSize: 12, fontWeight: "600", color: "#0F172A" },
  listPad: { padding: 12, gap: 10 },
  empty: { textAlign: "center", color: "#64748B", marginTop: 24 },
  card: { backgroundColor: "#FFFFFF", borderRadius: 10, padding: 12, borderWidth: 1, borderColor: "#CBD5E1", gap: 6 },
  cardHead: { flexDirection: "row", justifyContent: "space-between", alignItems: "center" },
  author: { fontSize: 14, fontWeight: "700", color: "#0F172A" },
  meta: { fontSize: 11, color: "#64748B" },
  body: { fontSize: 14, color: "#1E293B", lineHeight: 20 },
  mediaBox: { borderWidth: 1, borderColor: "#CBD5E1", backgroundColor: "#F8FAFC", borderRadius: 8, padding: 8, gap: 6 },
  mediaImage: { width: "100%", borderRadius: 6, backgroundColor: "#E2E8F0" },
  mediaTitle: { fontSize: 13, fontWeight: "700", color: "#0F172A" },
  mediaMeta: { fontSize: 11, color: "#475569" },
  actionRow: { flexDirection: "row", gap: 8, flexWrap: "wrap" },
  smallBtn: { backgroundColor: "#E2E8F0", paddingHorizontal: 10, paddingVertical: 6, borderRadius: 6 },
  smallBtnText: { fontSize: 12, fontWeight: "600", color: "#0F172A" },
  replyLine: { fontSize: 12, color: "#334155", backgroundColor: "#F8FAFC", padding: 6, borderRadius: 6 },
  replyRow: { flexDirection: "row", gap: 6, marginTop: 4 },
  replyInput: { flex: 1, borderWidth: 1, borderColor: "#CBD5E1", borderRadius: 6, paddingHorizontal: 8, color: "#0F172A" },
  sendSmallBtn: { backgroundColor: "#2563EB", borderRadius: 6, paddingHorizontal: 12, paddingVertical: 6, justifyContent: "center" },
  modalBackdrop: { flex: 1, backgroundColor: "rgba(15, 23, 42, 0.55)", justifyContent: "center", padding: 20 },
  modalCard: { backgroundColor: "#FFFFFF", borderRadius: 12, padding: 16, gap: 10 },
});
