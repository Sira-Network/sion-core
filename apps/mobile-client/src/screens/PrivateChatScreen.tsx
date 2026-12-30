import React, { useState } from "react";
import { FlatList, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";
import { ChatRoomDto, DirectMessageDto } from "../bridge/NativeCivicCoreSpec";
import { getMobileLanguageMeta, tMobile } from "../i18n/languages";

export interface PrivateChatScreenProps {
  language: string;
  rooms: ChatRoomDto[];
  directMessages: DirectMessageDto[];
  onCreateRoom: (title: string) => void;
  onInviteMember: (roomId: string, keyPackageJson: string) => void;
  onSendRoomMessage: (roomId: string, plaintext: string) => void;
  onSendDirectMessage: (peerPubkeyHex: string, plaintext: string) => void;
}

export const PrivateChatScreen: React.FC<PrivateChatScreenProps> = ({
  language,
  rooms,
  directMessages,
  onCreateRoom,
  onInviteMember,
  onSendRoomMessage,
  onSendDirectMessage,
}) => {
  const [roomTitle, setRoomTitle] = useState("");
  const [selectedRoomId, setSelectedRoomId] = useState<string>("");
  const [inviteCode, setInviteCode] = useState("");
  const [groupMsg, setGroupMsg] = useState("");
  const [dmPeer, setDmPeer] = useState("");
  const [dmText, setDmText] = useState("");
  const isRtl = getMobileLanguageMeta(language).dir === "rtl";

  const activeRoom = rooms.find((r) => r.room_id === selectedRoomId) ?? rooms[0] ?? null;

  return (
    <ScrollView style={[styles.container, isRtl && styles.rtl]} contentContainerStyle={styles.content}>
      <View style={styles.card}>
        <Text style={styles.title}>{tMobile(language, "chatTitle")}</Text>
        <View style={styles.row}>
          <TextInput
            style={styles.input}
            value={roomTitle}
            onChangeText={setRoomTitle}
            placeholder="Group name (e.g. Street Safety Watch)"
            placeholderTextColor="#64748B"
          />
          <Pressable
            style={styles.primaryBtn}
            onPress={() => {
              if (!roomTitle.trim()) return;
              onCreateRoom(roomTitle);
              setRoomTitle("");
            }}
          >
            <Text style={styles.btnText}>{tMobile(language, "createGroup")}</Text>
          </Pressable>
        </View>

        {rooms.length > 0 ? (
          <View style={styles.pillRow}>
            {rooms.map((r) => (
              <Pressable
                key={r.room_id}
                style={[styles.pill, activeRoom?.room_id === r.room_id && styles.pillActive]}
                onPress={() => setSelectedRoomId(r.room_id)}
              >
                <Text style={styles.pillText}>
                  {r.title} ({r.member_count})
                </Text>
              </Pressable>
            ))}
          </View>
        ) : (
          <Text style={styles.meta}>No private groups yet.</Text>
        )}

        {activeRoom ? (
          <View style={styles.roomBox}>
            <Text style={styles.meta}>Invite code: {activeRoom.invite_code}</Text>
            <View style={styles.row}>
              <TextInput
                style={styles.input}
                value={inviteCode}
                onChangeText={setInviteCode}
                placeholder="Neighbor invite key package"
                placeholderTextColor="#64748B"
              />
              <Pressable
                style={styles.secondaryBtn}
                onPress={() => {
                  if (!inviteCode.trim()) return;
                  onInviteMember(activeRoom.room_id, inviteCode.trim());
                  setInviteCode("");
                }}
              >
                <Text style={styles.secondaryText}>{tMobile(language, "inviteMember")}</Text>
              </Pressable>
            </View>
            <FlatList
              scrollEnabled={false}
              data={activeRoom.messages}
              keyExtractor={(m) => m.msg_id}
              renderItem={({ item }) => (
                <Text style={styles.msgLine}>
                  {item.sender_label}: {item.plaintext_utf8}
                </Text>
              )}
            />
            <View style={styles.row}>
              <TextInput
                style={styles.input}
                value={groupMsg}
                onChangeText={setGroupMsg}
                placeholder="Encrypted group message..."
                placeholderTextColor="#64748B"
              />
              <Pressable
                style={styles.primaryBtn}
                onPress={() => {
                  if (!groupMsg.trim()) return;
                  onSendRoomMessage(activeRoom.room_id, groupMsg);
                  setGroupMsg("");
                }}
              >
                <Text style={styles.btnText}>{tMobile(language, "send")}</Text>
              </Pressable>
            </View>
          </View>
        ) : null}
      </View>

      <View style={styles.card}>
        <Text style={styles.title}>{tMobile(language, "dmTitle")}</Text>
        <TextInput
          style={styles.input}
          value={dmPeer}
          onChangeText={setDmPeer}
          placeholder="Recipient public ID (hex)"
          placeholderTextColor="#64748B"
        />
        <View style={styles.row}>
          <TextInput
            style={styles.input}
            value={dmText}
            onChangeText={setDmText}
            placeholder="Sealed private message..."
            placeholderTextColor="#64748B"
          />
          <Pressable
            style={styles.primaryBtn}
            onPress={() => {
              if (!dmPeer.trim() || !dmText.trim()) return;
              onSendDirectMessage(dmPeer, dmText);
              setDmText("");
            }}
          >
            <Text style={styles.btnText}>{tMobile(language, "send")}</Text>
          </Pressable>
        </View>
        {directMessages.map((dm) => (
          <Text key={dm.dm_id} style={styles.msgLine}>
            To {dm.peer_pubkey_hex.slice(0, 10)}…: {dm.text}
          </Text>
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
  meta: { fontSize: 12, color: "#475569" },
  row: { flexDirection: "row", gap: 8 },
  input: { flex: 1, borderWidth: 1, borderColor: "#CBD5E1", borderRadius: 8, paddingHorizontal: 10, paddingVertical: 8, color: "#0F172A" },
  primaryBtn: { backgroundColor: "#1D4ED8", borderRadius: 8, paddingHorizontal: 12, justifyContent: "center" },
  btnText: { color: "#FFFFFF", fontSize: 13, fontWeight: "700" },
  secondaryBtn: { backgroundColor: "#E2E8F0", borderRadius: 8, paddingHorizontal: 12, justifyContent: "center" },
  secondaryText: { color: "#0F172A", fontSize: 13, fontWeight: "600" },
  pillRow: { flexDirection: "row", flexWrap: "wrap", gap: 6 },
  pill: { paddingHorizontal: 10, paddingVertical: 6, borderRadius: 14, backgroundColor: "#E2E8F0" },
  pillActive: { backgroundColor: "#1E3A8A" },
  pillText: { fontSize: 12, fontWeight: "600", color: "#0F172A" },
  roomBox: { gap: 8, borderTopWidth: 1, borderColor: "#E2E8F0", paddingTop: 8 },
  msgLine: { fontSize: 13, color: "#1E293B", backgroundColor: "#F8FAFC", padding: 8, borderRadius: 6 },
});
