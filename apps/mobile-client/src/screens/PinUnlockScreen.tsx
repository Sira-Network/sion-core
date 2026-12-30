import React, { useState } from "react";
import { Pressable, StyleSheet, Text, TextInput, View } from "react-native";

export interface PinUnlockScreenProps {
  onUnlock: (pin: string) => Promise<void>;
  onCancel?: () => void;
}

/**
 * Dual-PIN unlock screen supporting both Primary Citizen PIN and Emergency Safety (Duress) PIN.
 * Zero hints or branching distinguish the two PINs before Rust `unlock_with_pin` resolves.
 */
export const PinUnlockScreen: React.FC<PinUnlockScreenProps> = ({ onUnlock, onCancel }) => {
  const [pin, setPin] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async () => {
    const trimmed = pin.trim();
    if (trimmed.length < 4) {
      setError("Enter at least 4 characters.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onUnlock(trimmed);
      setPin("");
    } catch {
      setPin("");
      setError("Incorrect PIN. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <View style={styles.root}>
      <Text style={styles.title}>Enter Your PIN</Text>
      <Text style={styles.subtitle}>Unlock your private civic account on this device.</Text>
      <TextInput
        style={styles.input}
        value={pin}
        onChangeText={setPin}
        secureTextEntry
        autoCapitalize="none"
        autoCorrect={false}
        maxLength={128}
        placeholder="PIN or passphrase"
        placeholderTextColor="#64748B"
      />
      {error ? <Text style={styles.error}>{error}</Text> : null}
      <Pressable style={[styles.btn, busy && styles.btnDisabled]} onPress={() => void handleSubmit()} disabled={busy}>
        <Text style={styles.btnText}>{busy ? "Checking…" : "Unlock"}</Text>
      </Pressable>
      {onCancel ? (
        <Pressable style={styles.cancel} onPress={onCancel}>
          <Text style={styles.cancelText}>Cancel</Text>
        </Pressable>
      ) : null}
    </View>
  );
};

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: "#0F172A", justifyContent: "center", padding: 24 },
  title: { color: "#F8FAFC", fontSize: 22, fontWeight: "700", marginBottom: 8 },
  subtitle: { color: "#94A3B8", fontSize: 14, marginBottom: 20 },
  input: {
    backgroundColor: "#1E293B",
    color: "#F8FAFC",
    borderRadius: 10,
    paddingHorizontal: 14,
    paddingVertical: 12,
    fontSize: 16,
    marginBottom: 12,
  },
  error: { color: "#FCA5A5", fontSize: 13, marginBottom: 10 },
  btn: { backgroundColor: "#0284C7", paddingVertical: 13, borderRadius: 10, alignItems: "center" },
  btnDisabled: { opacity: 0.6 },
  btnText: { color: "#FFFFFF", fontSize: 15, fontWeight: "700" },
  cancel: { marginTop: 14, alignItems: "center" },
  cancelText: { color: "#94A3B8", fontSize: 14 },
});
