import React from "react";
import { FlatList, Pressable, StyleSheet, Text, View } from "react-native";
import {
  GroundIssueSummary,
  SwarmTickOutcomeDto,
  WalletAndYieldSummaryDto,
} from "../bridge/NativeCivicCoreSpec";

export interface WardAccountabilityProps {
  wardId: string;
  shineBanner: string | null;
  issues: GroundIssueSummary[];
  wallet: WalletAndYieldSummaryDto;
  swarmTick: SwarmTickOutcomeDto | null;
  onQuickQrVote: () => void;
  onCosignIssue: (issueId: string) => void;
  onClaimLocalAdReward: () => void;
}

export const WardAccountabilityScreen: React.FC<WardAccountabilityProps> = ({
  wardId,
  shineBanner,
  issues,
  wallet,
  swarmTick,
  onQuickQrVote,
  onCosignIssue,
  onClaimLocalAdReward,
}) => {
  const stageBadge = swarmTick
    ? `Stage ${swarmTick.active_transport_stage} (${swarmTick.selected_endpoint_uri})`
    : "Stage 1 Fast Ward Swarm";

  return (
    <View style={styles.container}>
      <View style={styles.topBar}>
        <Text style={styles.wardTitle}>{wardId} Accountability Feed</Text>
        <Text style={styles.transportBadge}>{stageBadge}</Text>
      </View>

      {shineBanner ? (
        <View style={styles.shineBox}>
          <Text style={styles.shineText}>{shineBanner}</Text>
        </View>
      ) : null}

      <View style={styles.walletStrip}>
        <Text style={styles.walletMetric}>Your Sats: {wallet.wallet_balance_sats}</Text>
        <Text style={styles.walletMetric}>
          Ward Street Bounty: {wallet.active_ward_bounty_funded_sats} sats
        </Text>
        <Pressable style={styles.quickVoteBtn} onPress={onQuickQrVote}>
          <Text style={styles.quickVoteText}>1-Tap Ward Poll</Text>
        </Pressable>
      </View>

      <View style={styles.adCard}>
        <Text style={styles.adTag}>LOCAL PRIVACY-MATCHED CIVIC AD (40% You / 40% Node / 20% Street Repair)</Text>
        <Text style={styles.adHeadline}>Indiranagar Filter Coffee & Solar Collective</Text>
        <Pressable style={styles.adClaimBtn} onPress={onClaimLocalAdReward}>
          <Text style={styles.adClaimText}>Verify View & Fund Ward Bounty (+40 sats)</Text>
        </Pressable>
      </View>

      <FlatList
        data={issues}
        keyExtractor={(item) => item.issue_id}
        contentContainerStyle={styles.listPad}
        renderItem={({ item }) => (
          <View style={styles.issueCard}>
            <View style={styles.issueHeader}>
              <Text style={styles.stagePill}>{item.stage}</Text>
              <Text style={styles.ruleCode}>{item.statutory_rule_id}</Text>
            </View>
            <Text style={styles.issueTitle}>{item.title}</Text>
            <Text style={styles.issueSummary}>{item.summary}</Text>
            <Text style={styles.deptText}>
              Bound Agencies (Trap 1): {item.active_departments.join(", ")}
            </Text>
            <View style={styles.actionRow}>
              <Text style={styles.cosignCount}>{item.cosign_count} Verified Residents</Text>
              <Pressable
                style={styles.cosignBtn}
                onPress={() => onCosignIssue(item.issue_id)}
              >
                <Text style={styles.cosignBtnText}>+1 Co-Sign (128B Merkle)</Text>
              </Pressable>
            </View>
          </View>
        )}
      />
    </View>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#F1F5F9" },
  topBar: { padding: 14, backgroundColor: "#1E3A8A" },
  wardTitle: { color: "#FFFFFF", fontSize: 17, fontWeight: "700" },
  transportBadge: { color: "#BFDBFE", fontSize: 12, marginTop: 2 },
  shineBox: { backgroundColor: "#DCFCE7", padding: 10, borderBottomWidth: 1, borderColor: "#86EFAC" },
  shineText: { color: "#166534", fontSize: 13, fontWeight: "600" },
  walletStrip: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    padding: 12,
    backgroundColor: "#FFFFFF",
  },
  walletMetric: { fontSize: 13, fontWeight: "600", color: "#0F172A" },
  quickVoteBtn: { backgroundColor: "#2563EB", paddingHorizontal: 10, paddingVertical: 6, borderRadius: 6 },
  quickVoteText: { color: "#FFFFFF", fontSize: 12, fontWeight: "700" },
  adCard: {
    margin: 12,
    padding: 12,
    borderRadius: 8,
    backgroundColor: "#FFFBEB",
    borderWidth: 1,
    borderColor: "#FCD34D",
  },
  adTag: { fontSize: 10, fontWeight: "700", color: "#92400E" },
  adHeadline: { fontSize: 14, fontWeight: "700", color: "#0F172A", marginVertical: 4 },
  adClaimBtn: { backgroundColor: "#D97706", padding: 8, borderRadius: 6, alignSelf: "flex-start" },
  adClaimText: { color: "#FFFFFF", fontSize: 12, fontWeight: "700" },
  listPad: { paddingHorizontal: 12, paddingBottom: 24 },
  issueCard: {
    backgroundColor: "#FFFFFF",
    borderRadius: 10,
    padding: 14,
    marginBottom: 12,
    borderWidth: 1,
    borderColor: "#CBD5E1",
  },
  issueHeader: { flexDirection: "row", justifyContent: "space-between", marginBottom: 6 },
  stagePill: { fontSize: 11, fontWeight: "700", color: "#1D4ED8" },
  ruleCode: { fontSize: 11, color: "#64748B" },
  issueTitle: { fontSize: 15, fontWeight: "700", color: "#0F172A", marginBottom: 4 },
  issueSummary: { fontSize: 13, color: "#334155", marginBottom: 8 },
  deptText: { fontSize: 12, color: "#B45309", fontWeight: "600", marginBottom: 10 },
  actionRow: { flexDirection: "row", justifyContent: "space-between", alignItems: "center" },
  cosignCount: { fontSize: 13, fontWeight: "700", color: "#15803D" },
  cosignBtn: { backgroundColor: "#16A34A", paddingHorizontal: 12, paddingVertical: 7, borderRadius: 6 },
  cosignBtnText: { color: "#FFFFFF", fontSize: 12, fontWeight: "700" },
});
