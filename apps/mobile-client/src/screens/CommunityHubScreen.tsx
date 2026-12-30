import React, { useState } from "react";
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";
import {
  AgeTier,
  GazetteEntryDto,
  LiveAudioRoomDto,
  TransparencySummaryDto,
} from "../bridge/NativeCivicCoreSpec";
import { getMobileLanguageMeta, tMobile } from "../i18n/languages";

export interface CommunityHubScreenProps {
  language: string;
  ageTier: AgeTier;
  audioRooms: LiveAudioRoomDto[];
  gazetteResults: GazetteEntryDto[];
  transparency: TransparencySummaryDto | null;
  customRelays: string[];
  onCreateAudioRoom: (title: string) => void;
  onSearchGazette: (query: string) => void;
  onRefreshTransparency: () => void;
  onAddRelay: (url: string) => void;
  onRemoveRelay: (url: string) => void;
}

export const CommunityHubScreen: React.FC<CommunityHubScreenProps> = ({
  language,
  ageTier,
  audioRooms,
  gazetteResults,
  transparency,
  customRelays,
  onCreateAudioRoom,
  onSearchGazette,
  onRefreshTransparency,
  onAddRelay,
  onRemoveRelay,
}) => {
  const [audioTitle, setAudioTitle] = useState("");
  const [gazQuery, setGazQuery] = useState("DPDP");
  const [relayInput, setRelayInput] = useState("");
  const [relayError, setRelayError] = useState<string | null>(null);
  const isMinor = ageTier === "minor_under18";
  const isRtl = getMobileLanguageMeta(language).dir === "rtl";

  return (
    <ScrollView style={[styles.container, isRtl && styles.rtl]} contentContainerStyle={styles.content}>
      <View style={styles.card}>
        <Text style={styles.title}>{tMobile(language, "audioTitle")}</Text>
        <View style={styles.row}>
          <TextInput
            style={styles.input}
            value={audioTitle}
            onChangeText={setAudioTitle}
            placeholder="Room topic (e.g. Park Cleanup)"
            placeholderTextColor="#64748B"
          />
          <Pressable
            style={styles.primaryBtn}
            onPress={() => {
              if (!audioTitle.trim()) return;
              onCreateAudioRoom(audioTitle);
              setAudioTitle("");
            }}
          >
            <Text style={styles.btnText}>Start</Text>
          </Pressable>
        </View>
        {audioRooms.map((r) => (
          <Text key={r.room_id} style={styles.itemLine}>
            {r.title} · {r.speaker_count} speaking
          </Text>
        ))}
      </View>

      <View style={styles.card}>
        <Text style={styles.title}>{tMobile(language, "gazetteTitle")}</Text>
        <View style={styles.row}>
          <TextInput
            style={styles.input}
            value={gazQuery}
            onChangeText={setGazQuery}
            placeholder="Search DPDP, RTI, IT Rules..."
            placeholderTextColor="#64748B"
          />
          <Pressable style={styles.primaryBtn} onPress={() => onSearchGazette(gazQuery)}>
            <Text style={styles.btnText}>Search</Text>
          </Pressable>
        </View>
        {gazetteResults.map((g) => (
          <View key={g.doc_key} style={styles.resultBox}>
            <Text style={styles.resultTitle}>{g.title}</Text>
            <Text style={styles.meta}>{g.ministry} · {g.summary}</Text>
          </View>
        ))}
      </View>

      <View style={styles.card}>
        <Text style={styles.title}>{tMobile(language, "transparencyTitle")}</Text>
        <Pressable style={styles.secondaryBtn} onPress={onRefreshTransparency}>
          <Text style={styles.secondaryText}>Refresh Public Log</Text>
        </Pressable>
        {transparency ? (
          <Text style={styles.meta}>
            Published: {transparency.publishable_legal} · Rejected: {transparency.deficient_rejected} · Restored: {transparency.restored} · Delay: {Math.round(transparency.band_delay_secs / 3600)}h
          </Text>
        ) : (
          <Text style={styles.meta}>Tap Refresh to load latest compliance totals.</Text>
        )}
      </View>

      <View style={styles.card}>
        <Text style={styles.title}>{tMobile(language, "relaysTitle")}</Text>
        {isMinor ? <Text style={styles.warning}>{tMobile(language, "minorLockNotice")}</Text> : null}
        <View style={styles.row}>
          <TextInput
            style={styles.input}
            value={relayInput}
            onChangeText={(txt) => {
              setRelayInput(txt);
              setRelayError(null);
            }}
            placeholder="wss://backup-relay.example"
            placeholderTextColor="#64748B"
            editable={!isMinor}
          />
          <Pressable
            style={[styles.primaryBtn, isMinor && styles.disabledBtn]}
            disabled={isMinor}
            onPress={() => {
              try {
                onAddRelay(relayInput);
                setRelayInput("");
                setRelayError(null);
              } catch (e) {
                setRelayError(e instanceof Error ? e.message : "Invalid relay URL");
              }
            }}
          >
            <Text style={styles.btnText}>Add</Text>
          </Pressable>
        </View>
        {relayError ? <Text style={styles.error}>{relayError}</Text> : null}
        {customRelays.map((url) => (
          <View key={url} style={styles.relayRow}>
            <Text style={styles.meta}>{url}</Text>
            <Pressable style={styles.secondaryBtn} onPress={() => onRemoveRelay(url)}>
              <Text style={styles.secondaryText}>Remove</Text>
            </Pressable>
          </View>
        ))}
      </View>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#F1F5F9" },
  rtl: { direction: "rtl" },
  content: { padding: 12, gap: 12 },
  card: { backgroundColor: "#FFFFFF", borderRadius: 10, padding: 12, borderWidth: 1, borderColor: "#CBD5E1", gap: 8 },
  title: { fontSize: 16, fontWeight: "700", color: "#0F172A" },
  meta: { fontSize: 12, color: "#334155" },
  row: { flexDirection: "row", gap: 8 },
  relayRow: { flexDirection: "row", justifyContent: "space-between", alignItems: "center", paddingTop: 4 },
  input: { flex: 1, borderWidth: 1, borderColor: "#CBD5E1", borderRadius: 8, paddingHorizontal: 10, paddingVertical: 8, color: "#0F172A" },
  primaryBtn: { backgroundColor: "#1D4ED8", borderRadius: 8, paddingHorizontal: 14, justifyContent: "center" },
  disabledBtn: { backgroundColor: "#94A3B8" },
  btnText: { color: "#FFFFFF", fontSize: 13, fontWeight: "700" },
  secondaryBtn: { backgroundColor: "#E2E8F0", borderRadius: 8, paddingHorizontal: 10, paddingVertical: 6, alignSelf: "flex-start" },
  secondaryText: { fontSize: 12, fontWeight: "600", color: "#0F172A" },
  itemLine: { fontSize: 13, color: "#1E293B", backgroundColor: "#F8FAFC", padding: 8, borderRadius: 6 },
  resultBox: { backgroundColor: "#F8FAFC", padding: 8, borderRadius: 6, gap: 2 },
  resultTitle: { fontSize: 13, fontWeight: "700", color: "#0F172A" },
  warning: { fontSize: 12, color: "#B45309", backgroundColor: "#FFFBEB", padding: 8, borderRadius: 6 },
  error: { fontSize: 12, color: "#B91C1C" },
});
