import React, { useState } from "react";
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";

export interface VoiceAndPhotoIntakeProps {
  pendingDuplicateIssueId: string | null;
  onConfirmDuplicateCosign: () => void;
  onSubmitVoice15s: (bcp47Lang: string, simulatedTranscript: string) => void;
  onSubmitPhotoWebp: (ruleId: string, title: string, summary: string) => void;
}

const SCHEDULED_LANG_PRESETS = [
  { code: "kn-IN", label: "ಕನ್ನಡ (Kannada)" },
  { code: "hi-IN", label: "हिन्दी (Hindi)" },
  { code: "ta-IN", label: "தமிழ் (Tamil)" },
  { code: "te-IN", label: "తెలుగు (Telugu)" },
  { code: "mr-IN", label: "मराठी (Marathi)" },
  { code: "bn-IN", label: "বাংলা (Bengali)" },
  { code: "ml-IN", label: "മലയാളം (Malayalam)" },
  { code: "en-IN", label: "English (India)" },
];

export const VoiceAndPhotoIntakeScreen: React.FC<VoiceAndPhotoIntakeProps> = ({
  pendingDuplicateIssueId,
  onConfirmDuplicateCosign,
  onSubmitVoice15s,
  onSubmitPhotoWebp,
}) => {
  const [selectedLang, setSelectedLang] = useState("kn-IN");
  const [voiceUtterance, setVoiceUtterance] = useState(
    "ನಮ್ಮ ಶಾಲೆಯ ಮುಂದೆ ಒಳಚರಂಡಿ ನೀರು ತುಂಬಿ ಹರಿಯುತ್ತಿದೆ"
  );
  const [photoTitle, setPhotoTitle] = useState("Broken sanitary manhole cover");
  const [photoSummary, setPhotoSummary] = useState("Open sewage overflow blocking pedestrian lane");

  return (
    <ScrollView style={styles.container}>
      {pendingDuplicateIssueId ? (
        <View style={styles.dupAlert}>
          <Text style={styles.dupTitle}>
            9-Cell Borderless Match Found ({pendingDuplicateIssueId})
          </Text>
          <Text style={styles.dupBody}>
            Neighbors within 500m already reported this exact hazard. Co-sign their canonical
            ticket instead of splitting public pressure!
          </Text>
          <Pressable style={styles.dupBtn} onPress={onConfirmDuplicateCosign}>
            <Text style={styles.dupBtnText}>1-Tap Co-Sign Existing Ticket (+1)</Text>
          </Pressable>
        </View>
      ) : null}

      <View style={styles.section}>
        <Text style={styles.heading}>15-Second Vernacular Voice-to-Ticket (22 Scheduled Languages)</Text>
        <View style={styles.langWrap}>
          {SCHEDULED_LANG_PRESETS.map((l) => (
            <Pressable
              key={l.code}
              style={[styles.langChip, selectedLang === l.code && styles.langChipActive]}
              onPress={() => setSelectedLang(l.code)}
            >
              <Text
                style={[styles.langText, selectedLang === l.code && styles.langTextActive]}
              >
                {l.label}
              </Text>
            </Pressable>
          ))}
        </View>
        <TextInput
          style={styles.input}
          value={voiceUtterance}
          onChangeText={setVoiceUtterance}
          placeholder="On-device IndicASR transcript preview"
        />
        <Pressable
          style={styles.primaryBtn}
          onPress={() => onSubmitVoice15s(selectedLang, voiceUtterance)}
        >
          <Text style={styles.primaryBtnText}>Hold-to-Speak & Auto-Bind Statutory SLA</Text>
        </Pressable>
      </View>

      <View style={styles.section}>
        <Text style={styles.heading}>Camera Evidence (&lt;= 40 KB EXIF-Scrubbed WebP + C2PA)</Text>
        <TextInput
          style={styles.input}
          value={photoTitle}
          onChangeText={setPhotoTitle}
          placeholder="Hazard headline"
        />
        <TextInput
          style={styles.input}
          value={photoSummary}
          onChangeText={setPhotoSummary}
          placeholder="Ground details"
        />
        <Pressable
          style={styles.primaryBtn}
          onPress={() => onSubmitPhotoWebp("INFRA_SEWAGE_001", photoTitle, photoSummary)}
        >
          <Text style={styles.primaryBtnText}>Scrub GPS EXIF, Check 9-Cell dHash & Sign</Text>
        </Pressable>
      </View>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#F8FAFC", padding: 14 },
  dupAlert: {
    backgroundColor: "#EFF6FF",
    borderColor: "#2563EB",
    borderWidth: 1.5,
    borderRadius: 10,
    padding: 14,
    marginBottom: 16,
  },
  dupTitle: { fontSize: 15, fontWeight: "700", color: "#1E40AF", marginBottom: 4 },
  dupBody: { fontSize: 13, color: "#1E293B", marginBottom: 10 },
  dupBtn: { backgroundColor: "#2563EB", padding: 10, borderRadius: 6, alignItems: "center" },
  dupBtnText: { color: "#FFFFFF", fontWeight: "700", fontSize: 13 },
  section: {
    backgroundColor: "#FFFFFF",
    borderRadius: 10,
    padding: 14,
    marginBottom: 16,
    borderWidth: 1,
    borderColor: "#E2E8F0",
  },
  heading: { fontSize: 15, fontWeight: "700", color: "#0F172A", marginBottom: 10 },
  langWrap: { flexDirection: "row", flexWrap: "wrap", marginBottom: 10 },
  langChip: {
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 16,
    backgroundColor: "#E2E8F0",
    marginRight: 8,
    marginBottom: 8,
  },
  langChipActive: { backgroundColor: "#1D4ED8" },
  langText: { fontSize: 12, color: "#1E293B", fontWeight: "600" },
  langTextActive: { color: "#FFFFFF" },
  input: {
    borderWidth: 1,
    borderColor: "#CBD5E1",
    borderRadius: 8,
    padding: 10,
    fontSize: 14,
    marginBottom: 10,
    color: "#0F172A",
  },
  primaryBtn: { backgroundColor: "#0F172A", padding: 12, borderRadius: 8, alignItems: "center" },
  primaryBtnText: { color: "#FFFFFF", fontSize: 13, fontWeight: "700" },
});
