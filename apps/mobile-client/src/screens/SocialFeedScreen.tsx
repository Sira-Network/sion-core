import React, { useState } from "react";
import { FlatList, Pressable, StyleSheet, Text, TextInput, View } from "react-native";
import { FeedSortMode, ReporterRole, SocialPostDto } from "../bridge/NativeCivicCoreSpec";
import { getMobileLanguageMeta, tMobile } from "../i18n/languages";

export interface SocialFeedScreenProps {
  language: string;
  wardId: string;
  reporterRole: ReporterRole;
  sortMode: FeedSortMode;
  posts: SocialPostDto[];
  followingPubkeys: string[];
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
  onChangeRole,
  onChangeSort,
  onPublishPost,
  onToggleLike,
  onAddReply,
  onToggleFollow,
}) => {
  const [draft, setDraft] = useState("");
  const [replyDrafts, setReplyDrafts] = useState<Record<string, string>>({});
  const isRtl = getMobileLanguageMeta(language).dir === "rtl";

  const sorts: Array<{ key: FeedSortMode; label: string }> = [
    { key: "chronological", label: tMobile(language, "sortLatest") },
    { key: "likes", label: tMobile(language, "sortLikes") },
    { key: "location", label: tMobile(language, "sortNearby") },
    { key: "popularity", label: tMobile(language, "sortPopular") },
  ];

  return (
    <View style={[styles.container, isRtl && styles.rtl]}>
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
        <Pressable
          style={styles.primaryBtn}
          onPress={() => {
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
        data={posts}
        keyExtractor={(item) => item.post_id}
        contentContainerStyle={styles.listPad}
        ListEmptyComponent={<Text style={styles.empty}>No posts yet. Share your first neighborhood update.</Text>}
        renderItem={({ item }) => {
          const isFollowing = followingPubkeys.includes(item.author_pubkey_hex);
          const replyText = replyDrafts[item.post_id] ?? "";
          return (
            <View style={styles.card}>
              <View style={styles.cardHead}>
                <Text style={styles.author}>{item.author_name}</Text>
                <Text style={styles.meta}>
                  {item.ward_id} · {item.reporter_role === "visitor" ? "Visitor" : "Resident"}
                </Text>
              </View>
              <Text style={styles.body}>{item.text}</Text>
              <View style={styles.actionRow}>
                <Pressable style={styles.smallBtn} onPress={() => onToggleLike(item.post_id)}>
                  <Text style={styles.smallBtnText}>
                    {tMobile(language, "like")} ({item.likes})
                  </Text>
                </Pressable>
                <Pressable style={styles.smallBtn} onPress={() => onToggleFollow(item.author_pubkey_hex)}>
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
    </View>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#F1F5F9" },
  rtl: { direction: "rtl" },
  rtlInput: { textAlign: "right", writingDirection: "rtl" },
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
  actionRow: { flexDirection: "row", gap: 8 },
  smallBtn: { backgroundColor: "#E2E8F0", paddingHorizontal: 10, paddingVertical: 6, borderRadius: 6 },
  smallBtnText: { fontSize: 12, fontWeight: "600", color: "#0F172A" },
  replyLine: { fontSize: 12, color: "#334155", backgroundColor: "#F8FAFC", padding: 6, borderRadius: 6 },
  replyRow: { flexDirection: "row", gap: 6, marginTop: 4 },
  replyInput: { flex: 1, borderWidth: 1, borderColor: "#CBD5E1", borderRadius: 6, paddingHorizontal: 8, color: "#0F172A" },
  sendSmallBtn: { backgroundColor: "#2563EB", borderRadius: 6, paddingHorizontal: 12, justifyContent: "center" },
});
