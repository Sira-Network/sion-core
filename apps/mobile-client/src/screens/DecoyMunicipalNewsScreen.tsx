import React from "react";
import { FlatList, StyleSheet, Text, View } from "react-native";
import { DecoyNewsItemDto } from "../bridge/NativeCivicCoreSpec";

export interface DecoyScreenProps {
  wardId: string;
  newsItems: DecoyNewsItemDto[];
}

/**
 * Plausible, read-only Municipal Parks, Library & Streetlight Bulletin displayed
 * whenever the citizen unlocks the app with their Duress PIN under physical coercion.
 * Contains zero visual references to Nostr, keys, vaults, or whistleblower reports.
 */
export const DecoyMunicipalNewsScreen: React.FC<DecoyScreenProps> = ({ wardId, newsItems }) => {
  return (
    <View style={styles.container}>
      <View style={styles.header}>
        <Text style={styles.headerTitle}>Neighborhood Bulletin — {wardId}</Text>
        <Text style={styles.headerSub}>Public Parks, Library & Utility Schedules</Text>
      </View>
      <FlatList
        data={newsItems}
        keyExtractor={(item) => item.item_id}
        contentInsetAdjustmentBehavior="automatic"
        contentContainerStyle={styles.listContent}
        renderItem={({ item }) => (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>{item.headline}</Text>
            <Text style={styles.cardBody}>{item.summary}</Text>
          </View>
        )}
      />
    </View>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#F8FAFC" },
  header: { padding: 16, backgroundColor: "#0F172A" },
  headerTitle: { color: "#FFFFFF", fontSize: 18, fontWeight: "700" },
  headerSub: { color: "#CBD5E1", fontSize: 13, marginTop: 4 },
  listContent: { padding: 16 },
  card: {
    backgroundColor: "#FFFFFF",
    borderRadius: 10,
    padding: 14,
    marginBottom: 12,
    borderWidth: 1,
    borderColor: "#E2E8F0",
  },
  cardTitle: { fontSize: 16, fontWeight: "600", color: "#1E293B", marginBottom: 6 },
  cardBody: { fontSize: 14, color: "#475569", lineHeight: 20 },
});
