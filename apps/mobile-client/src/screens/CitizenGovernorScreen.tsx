import React from "react";
import { Pressable, ScrollView, StyleSheet, Switch, Text, View } from "react-native";
import { GovernorSliderConfig } from "../bridge/CivicMobileClient";
import { NodeRoleFlags, SwarmTickOutcomeDto } from "../bridge/NativeCivicCoreSpec";

export interface CitizenGovernorProps {
  sliders: GovernorSliderConfig;
  lastTick: SwarmTickOutcomeDto | null;
  earnedCvmUnits: number;
  onUpdateSliders: (partial: Partial<GovernorSliderConfig>) => void;
}

export const CitizenGovernorScreen: React.FC<CitizenGovernorProps> = ({
  sliders,
  lastTick,
  earnedCvmUnits,
  onUpdateSliders,
}) => {
  const toggleRole = (flag: number) => {
    const nextMask =
      (sliders.rolesMask & flag) !== 0 ? sliders.rolesMask & ~flag : sliders.rolesMask | flag;
    onUpdateSliders({ rolesMask: nextMask });
  };

  return (
    <ScrollView style={styles.container}>
      <View style={styles.card}>
        <Text style={styles.title}>Earn & Power Your Neighborhood (kind: 30166)</Text>
        <Text style={styles.subtitle}>
          Your smartphone donates idle storage/compute strictly within your hardware rules and earns
          Cashu Nutzaps automatically.
        </Text>
        <Text style={styles.yieldBadge}>ContextVM Micro-Yield Earned: {earnedCvmUnits} sats</Text>
        {lastTick ? (
          <Text style={styles.statusLine}>
            Governor Status: {lastTick.paused_by_governor ? "PAUSED (Thermal/Battery Gate)" : "ACTIVE"} |
            Queued IN865 LoRa Frames: {lastTick.queued_in865_lora_frames}
          </Text>
        ) : null}
      </View>

      <View style={styles.card}>
        <Text style={styles.sectionLabel}>
          1. Storage Ring-Buffer Quota: {sliders.storageQuotaMb} MB
        </Text>
        <View style={styles.presetRow}>
          {[256, 1024, 2048, 5120, 10240].map((mb) => (
            <Pressable
              key={mb}
              style={[styles.presetBtn, sliders.storageQuotaMb === mb && styles.presetActive]}
              onPress={() => onUpdateSliders({ storageQuotaMb: mb })}
            >
              <Text style={styles.presetText}>{mb >= 1024 ? `${mb / 1024} GB` : `${mb} MB`}</Text>
            </Pressable>
          ))}
        </View>

        <Text style={styles.sectionLabel}>
          2. Battery Floor: {sliders.minBatteryPct}% | Thermal Cutoff:{" "}
          {(sliders.maxThermalCelsiusTenths / 10).toFixed(1)}°C
        </Text>
        <View style={styles.presetRow}>
          {[25, 35, 50].map((pct) => (
            <Pressable
              key={pct}
              style={[styles.presetBtn, sliders.minBatteryPct === pct && styles.presetActive]}
              onPress={() => onUpdateSliders({ minBatteryPct: pct })}
            >
              <Text style={styles.presetText}>&gt;{pct}%</Text>
            </Pressable>
          ))}
        </View>

        <View style={styles.toggleRow}>
          <Text style={styles.toggleLabel}>Unmetered Wi-Fi Only (Zero 5G Data Drain)</Text>
          <Switch
            value={sliders.unmeteredWifiOnly}
            onValueChange={(v) => onUpdateSliders({ unmeteredWifiOnly: v })}
          />
        </View>
      </View>

      <View style={styles.card}>
        <Text style={styles.sectionLabel}>3. Donated Smartphone Swarm Roles</Text>
        {[
          { flag: NodeRoleFlags.WARD_CACHE, name: "Ward Geohash Feed Cache (NIP-77 + CEP-41)" },
          { flag: NodeRoleFlags.FROSTR_GUARDIAN, name: "1-Click zkLogin FROSTR Guardian Co-Signer" },
          { flag: NodeRoleFlags.BLOSSOM_MIRROR, name: "Blossom SHA-256 Civic Evidence Mirror" },
          { flag: NodeRoleFlags.CVM_AI_WORKER, name: "On-Device NPU 22-Language IndicASR Worker" },
          { flag: NodeRoleFlags.BLE_MESH_MULE, name: "Blackout BitChat Noise BLE Mesh Mule" },
          { flag: NodeRoleFlags.LORA_VMN_BRIDGE, name: "WPC IN865 Solar LoRa Village Bridge" },
        ].map((r) => (
          <View key={r.flag} style={styles.toggleRow}>
            <Text style={styles.toggleLabel}>{r.name}</Text>
            <Switch
              value={(sliders.rolesMask & r.flag) !== 0}
              onValueChange={() => toggleRole(r.flag)}
            />
          </View>
        ))}
      </View>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#F8FAFC", padding: 14 },
  card: {
    backgroundColor: "#FFFFFF",
    borderRadius: 10,
    padding: 14,
    marginBottom: 14,
    borderWidth: 1,
    borderColor: "#E2E8F0",
  },
  title: { fontSize: 16, fontWeight: "700", color: "#0F172A" },
  subtitle: { fontSize: 13, color: "#475569", marginTop: 4 },
  yieldBadge: { marginTop: 8, fontSize: 14, fontWeight: "700", color: "#15803D" },
  statusLine: { marginTop: 6, fontSize: 12, color: "#1E40AF", fontWeight: "600" },
  sectionLabel: { fontSize: 14, fontWeight: "700", color: "#1E293B", marginBottom: 8 },
  presetRow: { flexDirection: "row", flexWrap: "wrap", marginBottom: 12 },
  presetBtn: {
    paddingHorizontal: 12,
    paddingVertical: 7,
    backgroundColor: "#E2E8F0",
    borderRadius: 8,
    marginRight: 8,
    marginBottom: 6,
  },
  presetActive: { backgroundColor: "#93C5FD" },
  presetText: { fontSize: 12, fontWeight: "700", color: "#0F172A" },
  toggleRow: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    paddingVertical: 8,
    borderTopWidth: 1,
    borderTopColor: "#F1F5F9",
  },
  toggleLabel: { fontSize: 13, color: "#1E293B", flex: 1, paddingRight: 10 },
});
