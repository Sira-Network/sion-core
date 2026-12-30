import React, { useState } from "react";
import { Pressable, StyleSheet, Text, View } from "react-native";
import { MiniAppBridgeResponse } from "../bridge/MiniAppBridge";
import { getMobileLanguageMeta, tMobile } from "../i18n/languages";

export interface MiniAppsScreenProps {
  language: string;
  activeMiniAppId: string | null;
  onOpenWaterTracker: () => void;
  onCloseMiniApp: () => void;
  onDispatchRequest: (json: string) => MiniAppBridgeResponse;
}

export const MiniAppsScreen: React.FC<MiniAppsScreenProps> = ({
  language,
  activeMiniAppId,
  onOpenWaterTracker,
  onCloseMiniApp,
  onDispatchRequest,
}) => {
  const [status, setStatus] = useState("Sandbox closed.");
  const isRtl = getMobileLanguageMeta(language).dir === "rtl";

  return (
    <View style={[styles.container, isRtl && styles.rtl]}>
      <View style={styles.card}>
        <Text style={styles.title}>{tMobile(language, "miniAppsTitle")}</Text>
        <Text style={styles.meta}>{tMobile(language, "miniAppsSafety")}</Text>

        {!activeMiniAppId ? (
          <Pressable
            style={styles.primaryBtn}
            onPress={() => {
              onOpenWaterTracker();
              setStatus("Ward Water Tracker running in sandbox (area code only).");
            }}
          >
            <Text style={styles.btnText}>Open Ward Water Tracker</Text>
          </Pressable>
        ) : (
          <View style={styles.sandboxBox}>
            <Text style={styles.sandboxTitle}>Ward Water Tracker (Sandboxed)</Text>
            <Pressable
              style={styles.secondaryBtn}
              onPress={() => {
                const res = onDispatchRequest(JSON.stringify({ id: "req-geo", method: "ward.get_coarse_geo" }));
                setStatus(res.ok ? `Allowed: ${JSON.stringify(res.result)}` : res.error ?? "Blocked");
              }}
            >
              <Text style={styles.secondaryText}>Read Area Code (Allowed)</Text>
            </Pressable>
            <Pressable
              style={styles.secondaryBtn}
              onPress={() => {
                const res = onDispatchRequest(JSON.stringify({ id: "req-key", method: "export_nsec" }));
                setStatus(res.ok ? "Unexpected!" : res.error ?? "Blocked");
              }}
            >
              <Text style={styles.secondaryText}>Test Security Boundary (Block Keys)</Text>
            </Pressable>
            <Pressable
              style={styles.closeBtn}
              onPress={() => {
                onCloseMiniApp();
                setStatus("Sandbox closed.");
              }}
            >
              <Text style={styles.btnText}>Close Mini-App</Text>
            </Pressable>
          </View>
        )}

        <Text style={styles.status}>{status}</Text>
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#F1F5F9", padding: 12 },
  rtl: { direction: "rtl" },
  card: { backgroundColor: "#FFFFFF", borderRadius: 10, padding: 14, borderWidth: 1, borderColor: "#CBD5E1", gap: 10 },
  title: { fontSize: 16, fontWeight: "700", color: "#0F172A" },
  meta: { fontSize: 13, color: "#475569", lineHeight: 18 },
  primaryBtn: { backgroundColor: "#1D4ED8", borderRadius: 8, paddingVertical: 10, alignItems: "center" },
  btnText: { color: "#FFFFFF", fontSize: 13, fontWeight: "700" },
  sandboxBox: { backgroundColor: "#F8FAFC", borderRadius: 8, borderWidth: 1, borderColor: "#94A3B8", padding: 12, gap: 8 },
  sandboxTitle: { fontSize: 14, fontWeight: "700", color: "#0F172A" },
  secondaryBtn: { backgroundColor: "#E2E8F0", borderRadius: 8, paddingVertical: 8, alignItems: "center" },
  secondaryText: { fontSize: 13, fontWeight: "600", color: "#0F172A" },
  closeBtn: { backgroundColor: "#475569", borderRadius: 8, paddingVertical: 8, alignItems: "center" },
  status: { fontSize: 12, color: "#0F172A", fontWeight: "600" },
});
