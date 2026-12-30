import React, { useState } from "react";
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";
import { AgeTier, BazaarNoticeDto, CommunityPollDto } from "../bridge/NativeCivicCoreSpec";
import { getMobileLanguageMeta, tMobile } from "../i18n/languages";

export interface PollsAndBazaarScreenProps {
  language: string;
  ageTier: AgeTier;
  polls: CommunityPollDto[];
  bazaarNotices: BazaarNoticeDto[];
  onCreatePoll: (question: string, options: string[]) => void;
  onVotePoll: (pollId: string, optionId: string) => void;
  onSupportLocalAd: (adId: string) => void;
  onVerifyBirthYear: (birthYear: number) => void;
}

export const PollsAndBazaarScreen: React.FC<PollsAndBazaarScreenProps> = ({
  language,
  ageTier,
  polls,
  bazaarNotices,
  onCreatePoll,
  onVotePoll,
  onSupportLocalAd,
  onVerifyBirthYear,
}) => {
  const [question, setQuestion] = useState("");
  const [opt1, setOpt1] = useState("");
  const [opt2, setOpt2] = useState("");
  const [birthYear, setBirthYear] = useState("");
  const isMinor = ageTier === "minor_under18";
  const isRtl = getMobileLanguageMeta(language).dir === "rtl";

  return (
    <ScrollView style={[styles.container, isRtl && styles.rtl]} contentContainerStyle={styles.content}>
      <View style={styles.card}>
        <Text style={styles.title}>{tMobile(language, "pollsTitle")}</Text>
        <TextInput
          style={styles.input}
          value={question}
          onChangeText={setQuestion}
          placeholder="Ask your street a question..."
          placeholderTextColor="#64748B"
        />
        <TextInput style={styles.input} value={opt1} onChangeText={setOpt1} placeholder="Option 1" placeholderTextColor="#64748B" />
        <TextInput style={styles.input} value={opt2} onChangeText={setOpt2} placeholder="Option 2" placeholderTextColor="#64748B" />
        <Pressable
          style={styles.primaryBtn}
          onPress={() => {
            if (!question.trim() || !opt1.trim() || !opt2.trim()) return;
            onCreatePoll(question, [opt1, opt2]);
            setQuestion("");
            setOpt1("");
            setOpt2("");
          }}
        >
          <Text style={styles.btnText}>Publish Poll</Text>
        </Pressable>

        {polls.map((poll) => (
          <View key={poll.poll_id} style={styles.pollBox}>
            <Text style={styles.pollQ}>{poll.question}</Text>
            {poll.options.map((opt) => (
              <Pressable
                key={opt.option_id}
                style={[styles.optBtn, poll.voted_option_id === opt.option_id && styles.optVoted]}
                disabled={poll.voted_option_id !== null}
                onPress={() => onVotePoll(poll.poll_id, opt.option_id)}
              >
                <Text style={styles.optText}>
                  {opt.label} — {opt.votes} votes
                </Text>
              </Pressable>
            ))}
          </View>
        ))}
      </View>

      <View style={styles.card}>
        <View style={styles.rowBetween}>
          <Text style={styles.title}>{tMobile(language, "bazaarTitle")}</Text>
          <Text style={styles.meta}>{isMinor ? "Mode: Under 18" : "Mode: 18+"}</Text>
        </View>
        <View style={styles.rowBetween}>
          <TextInput
            style={[styles.input, styles.yearInput]}
            value={birthYear}
            onChangeText={setBirthYear}
            placeholder="Birth year (e.g. 1998)"
            placeholderTextColor="#64748B"
            keyboardType="number-pad"
          />
          <Pressable
            style={styles.secondaryBtn}
            onPress={() => onVerifyBirthYear(Number(birthYear))}
          >
            <Text style={styles.secondaryText}>Check Age</Text>
          </Pressable>
        </View>
        {isMinor ? <Text style={styles.warning}>{tMobile(language, "minorLockNotice")}</Text> : null}
        {bazaarNotices.map((ad) => (
          <View key={ad.ad_id} style={styles.adBox}>
            <Text style={styles.sponsoredBadge}>Sponsored · {ad.currency_unit}</Text>
            <Text style={styles.pollQ}>{ad.merchant_name}</Text>
            <Text style={styles.meta}>{ad.headline}</Text>
            <Pressable
              style={[styles.primaryBtn, isMinor && styles.disabledBtn]}
              disabled={isMinor}
              onPress={() => onSupportLocalAd(ad.ad_id)}
            >
              <Text style={styles.btnText}>
                {isMinor ? "Locked for under-18" : "Support Local (+40)"}
              </Text>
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
  yearInput: { flex: 1, marginEnd: 8 },
  content: { padding: 12, gap: 12 },
  card: { backgroundColor: "#FFFFFF", borderRadius: 10, padding: 12, borderWidth: 1, borderColor: "#CBD5E1", gap: 8 },
  title: { fontSize: 16, fontWeight: "700", color: "#0F172A" },
  rowBetween: { flexDirection: "row", justifyContent: "space-between", alignItems: "center" },
  input: { borderWidth: 1, borderColor: "#CBD5E1", borderRadius: 8, paddingHorizontal: 10, paddingVertical: 8, color: "#0F172A" },
  primaryBtn: { backgroundColor: "#1D4ED8", borderRadius: 8, paddingVertical: 9, alignItems: "center" },
  disabledBtn: { backgroundColor: "#94A3B8" },
  btnText: { color: "#FFFFFF", fontSize: 13, fontWeight: "700" },
  secondaryBtn: { backgroundColor: "#E2E8F0", borderRadius: 8, paddingHorizontal: 10, paddingVertical: 6 },
  secondaryText: { fontSize: 12, fontWeight: "600", color: "#0F172A" },
  warning: { fontSize: 12, color: "#B45309", backgroundColor: "#FFFBEB", padding: 8, borderRadius: 6 },
  pollBox: { borderTopWidth: 1, borderColor: "#E2E8F0", paddingTop: 8, gap: 6 },
  pollQ: { fontSize: 14, fontWeight: "700", color: "#0F172A" },
  optBtn: { padding: 10, borderRadius: 8, backgroundColor: "#F1F5F9", borderWidth: 1, borderColor: "#CBD5E1" },
  optVoted: { backgroundColor: "#DCFCE7", borderColor: "#16A34A" },
  optText: { fontSize: 13, fontWeight: "600", color: "#0F172A" },
  adBox: { backgroundColor: "#FFFBEB", borderRadius: 8, padding: 10, borderWidth: 1, borderColor: "#FCD34D", gap: 4 },
  sponsoredBadge: { fontSize: 11, fontWeight: "700", color: "#92400E" },
  meta: { fontSize: 12, color: "#334155" },
});
