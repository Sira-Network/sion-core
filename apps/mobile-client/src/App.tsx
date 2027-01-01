import React, { useEffect, useState } from "react";
import { Linking, NativeModules, Platform, Pressable, StyleSheet, Text, TurboModuleRegistry, View } from "react-native";
import { utf8ToBase64 } from "./utils/base64";
import { CivicMobileClient, InMemoryCivicCoreBridge } from "./bridge/CivicMobileClient";
import {
  MediaIntakeOutcomeDto,
  NativeCivicCoreModule,
  RadioLinkMode,
  SwarmTickOutcomeDto,
  UnlockStatusDto,
} from "./bridge/NativeCivicCoreSpec";
import { MOBILE_LANGUAGES, getMobileLanguageMeta, tMobile } from "./i18n/languages";
import { CitizenGovernorScreen } from "./screens/CitizenGovernorScreen";
import { CommunityHubScreen } from "./screens/CommunityHubScreen";
import { DecoyMunicipalNewsScreen } from "./screens/DecoyMunicipalNewsScreen";
import { MiniAppsScreen } from "./screens/MiniAppsScreen";
import { PinUnlockScreen } from "./screens/PinUnlockScreen";
import { PollsAndBazaarScreen } from "./screens/PollsAndBazaarScreen";
import { PrivateChatScreen } from "./screens/PrivateChatScreen";
import { SocialFeedScreen } from "./screens/SocialFeedScreen";
import { VoiceAndPhotoIntakeScreen } from "./screens/VoiceAndPhotoIntakeScreen";
import { WardAccountabilityScreen } from "./screens/WardAccountabilityScreen";
import { CivicAppController, CivicAppState } from "./state/CivicAppController";
import { isSafeSameOriginBlossomUrl, parsePostDeepLink } from "./utils/mediaImeta";

export interface CivicAppProps {
  nativeBridge?: NativeCivicCoreModule;
  initialWardId?: string;
  initialGeohash7?: string;
  originUrl?: string;
}

interface RawKotlinCivicModule {
  initRuntime(wardId: string, defaultGeohash7: string, storageQuotaMb: number): Promise<void>;
  castColdStartPollVote(pollIdHex: string, optionCode: string): Promise<string>;
  provisionCitizenVault(primaryPin: string, duressPin: string): Promise<string>;
  unlockWithPin(pin: string): Promise<UnlockStatusDto>;
  submitPhotoReport(
    ruleId: string,
    title: string,
    summary: string,
    geohash7: string,
    rawImageBase64: string,
    rgbWidth: number,
    rgbHeight: number,
    rgbPreviewBase64: string
  ): Promise<MediaIntakeOutcomeDto>;
  submitVernacularVoiceReport(
    bcp47Lang: string,
    geohash7: string,
    durationMs: number,
    audioMimeType: string,
    audioBase64: string
  ): Promise<string>;
  tickHardwareGovernor(
    batteryPct: number,
    isCharging: boolean,
    thermalCelsiusTenths: number,
    swarmRamUsedMb: number,
    storageUsedMb: number,
    radioLinkMode: string
  ): Promise<SwarmTickOutcomeDto>;
  dispatchJsonRpc(commandJson: string): Promise<string>;
}

/**
 * Adapts the Kotlin `@ReactMethod` signatures on `CivicTurboModule.kt` to `NativeCivicCoreModule`.
 */
function createNativeBridgeAdapter(raw: RawKotlinCivicModule): NativeCivicCoreModule {
  return {
    initRuntime: (wardId, defaultGeohash7, storageQuotaMb) =>
      raw.initRuntime(wardId, defaultGeohash7, storageQuotaMb),
    castColdStartPollVote: (pollIdHex, optionCode, _nowUtc) =>
      raw.castColdStartPollVote(pollIdHex, optionCode),
    provisionCitizenVault: (primaryPin, duressPin) =>
      raw.provisionCitizenVault(primaryPin, duressPin),
    unlockWithPin: (pin, _storageDirPath) =>
      raw.unlockWithPin(pin),
    submitPhotoReport: (ruleId, title, summary, geohash7, rawImgB64, w, h, rgbB64, _nowUtc) =>
      raw.submitPhotoReport(ruleId, title, summary, geohash7, rawImgB64, w, h, rgbB64),
    submitVernacularVoiceReport: (lang, geohash7, durMs, mime, audioB64, _nowUtc) =>
      raw.submitVernacularVoiceReport(lang, geohash7, durMs, mime, audioB64),
    tickHardwareGovernor: (bat, chg, temp, ram, st, mode: RadioLinkMode, _nowUtc) =>
      raw.tickHardwareGovernor(bat, chg, temp, ram, st, mode),
    dispatchJsonRpc: (commandJson) =>
      raw.dispatchJsonRpc(commandJson),
  };
}

export const CivicMobileApp: React.FC<CivicAppProps> = ({
  nativeBridge,
  initialWardId = "IN-KA-BLR-W148",
  initialGeohash7 = "tdr1v9q",
  originUrl = "https://sionhub.com",
}) => {
  const [controller] = useState(() => {
    const turboMod =
      typeof TurboModuleRegistry?.get === "function"
        ? (TurboModuleRegistry.get("CivicCoreModule") as RawKotlinCivicModule | null)
        : null;
    const rawNative = (turboMod ?? NativeModules?.CivicCoreModule) as RawKotlinCivicModule | undefined;
    const isDeviceRuntime = Platform?.OS === "android" || Platform?.OS === "ios";
    if (!nativeBridge && isDeviceRuntime && (!rawNative || typeof rawNative.initRuntime !== "function")) {
      throw new Error("CivicCoreModule native Rust engine unavailable — failing closed.");
    }
    const bridge =
      nativeBridge ??
      (rawNative && typeof rawNative.initRuntime === "function"
        ? createNativeBridgeAdapter(rawNative)
        : new InMemoryCivicCoreBridge());
    return new CivicAppController(new CivicMobileClient(bridge), initialWardId, initialGeohash7);
  });
  const [appState, setAppState] = useState<CivicAppState>(() => controller.getState());
  const [showPinLock, setShowPinLock] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [focusedPostId, setFocusedPostId] = useState<string | null>(null);

  useEffect(() => {
    const unsub = controller.subscribe(setAppState);
    void controller.boot().catch(() => setActionError("Unable to initialize local engine."));
    return unsub;
  }, [controller]);

  useEffect(() => {
    const handleDeepLink = (rawUrl: string | null | undefined) => {
      if (!rawUrl) return;
      const hashIdx = rawUrl.indexOf("#");
      const hash = hashIdx >= 0 ? rawUrl.slice(hashIdx) : "";
      const beforeHash = hashIdx >= 0 ? rawUrl.slice(0, hashIdx) : rawUrl;
      const qIdx = beforeHash.indexOf("?");
      const search = qIdx >= 0 ? beforeHash.slice(qIdx) : "";
      const parsed = parsePostDeepLink(search, hash);
      if (parsed.valid && parsed.postId) {
        setFocusedPostId(parsed.postId);
        controller.setTab("SOCIAL_FEED");
      }
    };
    if (typeof Linking?.getInitialURL === "function") {
      void Linking.getInitialURL().then(handleDeepLink).catch(() => {});
    }
    const sub = typeof Linking?.addEventListener === "function"
      ? Linking.addEventListener("url", (ev) => handleDeepLink(ev?.url))
      : null;
    return () => {
      sub?.remove?.();
    };
  }, [controller]);

  const openVerifiedBlossomUrl = (rawUrl: string) => {
    const safe = isSafeSameOriginBlossomUrl(rawUrl, originUrl);
    if (!safe) {
      setActionError("Blocked unsafe or external media URL.");
      return;
    }
    const target = `${originUrl.replace(/\/+$/, "")}${safe.url}`;
    if (typeof Linking?.openURL === "function") {
      void Linking.openURL(target).catch(() => setActionError("Could not open media viewer."));
    }
  };

  const runAction = (fn: () => unknown | Promise<unknown>) => {
    setActionError(null);
    try {
      const res = fn();
      if (res instanceof Promise) {
        void res.catch((e: unknown) => {
          setActionError(e instanceof Error ? e.message : "Action could not be completed.");
        });
      }
    } catch (e: unknown) {
      setActionError(e instanceof Error ? e.message : "Action could not be completed.");
    }
  };

  if (showPinLock) {
    return (
      <PinUnlockScreen
        onUnlock={async (pin) => {
          setActionError(null);
          await controller.unlockWithPin(pin);
          setShowPinLock(false);
        }}
        onCancel={() => setShowPinLock(false)}
      />
    );
  }

  // Anti-coercion posture: render ONLY the benign Municipal Bulletin with zero navigation tabs!
  if (appState.vaultMode === "DECOY_READ_ONLY") {
    return (
      <DecoyMunicipalNewsScreen
        wardId={appState.wardId}
        newsItems={appState.decoyFeed}
      />
    );
  }

  const lang = appState.language;
  const isRtl = getMobileLanguageMeta(lang).dir === "rtl";
  const cycleLanguage = () => {
    const idx = MOBILE_LANGUAGES.findIndex((l) => l.code === lang);
    const next = MOBILE_LANGUAGES[(idx + 1) % MOBILE_LANGUAGES.length];
    runAction(() => controller.setLanguage(next.code));
  };

  const inCivic =
    appState.activeTab === "WARD_FEED" ||
    appState.activeTab === "REPORT_HAZARD" ||
    appState.activeTab === "POLLS_BAZAAR";
  const inHub = appState.activeTab === "COMMUNITY_HUB" || appState.activeTab === "MINI_APPS";

  return (
    <View style={[styles.root, isRtl && styles.rtl]}>
      <View style={styles.topBar}>
        <Text style={styles.topBrand}>SION · {appState.wardId}</Text>
        <Pressable style={styles.langPill} onPress={cycleLanguage}>
          <Text style={styles.langText}>
            {MOBILE_LANGUAGES.find((l) => l.code === lang)?.nativeName ?? "English"}
          </Text>
        </Pressable>
      </View>

      {actionError ? (
        <Pressable style={styles.errorBar} onPress={() => setActionError(null)}>
          <Text style={styles.errorText}>{actionError} (tap to dismiss)</Text>
        </Pressable>
      ) : null}

      {inCivic ? (
        <View style={styles.subBar}>
          <Pressable style={styles.subBtn} onPress={() => controller.setTab("WARD_FEED")}>
            <Text style={[styles.subText, appState.activeTab === "WARD_FEED" && styles.subActive]}>
              {tMobile(lang, "subIssues")}
            </Text>
          </Pressable>
          <Pressable style={styles.subBtn} onPress={() => controller.setTab("REPORT_HAZARD")}>
            <Text style={[styles.subText, appState.activeTab === "REPORT_HAZARD" && styles.subActive]}>
              {tMobile(lang, "subReport")}
            </Text>
          </Pressable>
          <Pressable style={styles.subBtn} onPress={() => controller.setTab("POLLS_BAZAAR")}>
            <Text style={[styles.subText, appState.activeTab === "POLLS_BAZAAR" && styles.subActive]}>
              {tMobile(lang, "subPolls")}
            </Text>
          </Pressable>
        </View>
      ) : null}

      {inHub ? (
        <View style={styles.subBar}>
          <Pressable style={styles.subBtn} onPress={() => controller.setTab("COMMUNITY_HUB")}>
            <Text style={[styles.subText, appState.activeTab === "COMMUNITY_HUB" && styles.subActive]}>
              {tMobile(lang, "subAudioGazette")}
            </Text>
          </Pressable>
          <Pressable style={styles.subBtn} onPress={() => controller.setTab("MINI_APPS")}>
            <Text style={[styles.subText, appState.activeTab === "MINI_APPS" && styles.subActive]}>
              {tMobile(lang, "subMiniApps")}
            </Text>
          </Pressable>
        </View>
      ) : null}

      <View style={styles.body}>
        {appState.activeTab === "SOCIAL_FEED" ? (
          <SocialFeedScreen
            language={lang}
            wardId={appState.wardId}
            reporterRole={appState.reporterRole}
            sortMode={appState.feedSortMode}
            posts={controller.getSortedSocialPosts()}
            followingPubkeys={appState.followingPubkeys}
            originUrl={originUrl}
            focusedPostId={focusedPostId}
            isSignedIn={appState.vaultMode === "PRIMARY_CITIZEN"}
            onRequireSignIn={() => setShowPinLock(true)}
            onClearFocus={() => setFocusedPostId(null)}
            onAttachMedia={(kind) => {
              if (kind === "image" || kind === "audio") {
                controller.setTab("REPORT_HAZARD");
              } else {
                setActionError(`Use the verified ${kind.toUpperCase()} uploader to queue media for safety review.`);
              }
            }}
            onPlayMedia={(att) => openVerifiedBlossomUrl(att.hlsUrl || att.url)}
            onOpenPdfInline={(att) => {
              const safe = isSafeSameOriginBlossomUrl(att.url, originUrl);
              if (!safe) setActionError("Blocked unsafe PDF URL.");
            }}
            onDownloadMedia={(att) => openVerifiedBlossomUrl(att.url)}
            onChangeRole={(role) => runAction(() => controller.setActiveWard(appState.wardId, appState.geohash7, role))}
            onChangeSort={(mode) => runAction(() => controller.setFeedSortMode(mode))}
            onPublishPost={(text) => runAction(() => controller.publishSocialPost({ text }))}
            onToggleLike={(postId) => runAction(() => controller.toggleLikePost(postId))}
            onAddReply={(postId, text) => runAction(() => controller.addPostReply(postId, text))}
            onToggleFollow={(pk) => runAction(() => controller.toggleFollowAuthor(pk))}
          />
        ) : null}

        {appState.activeTab === "WARD_FEED" ? (
          <WardAccountabilityScreen
            wardId={appState.wardId}
            shineBanner={appState.shineBannerMessage}
            issues={appState.issues}
            wallet={appState.wallet}
            swarmTick={appState.lastSwarmTick}
            onQuickQrVote={() => runAction(() => controller.handleOneTapQrVote("ab".repeat(32), "prioritize_drain_repair"))}
            onCosignIssue={(id) => runAction(() => controller.confirmOneTapCosignOnDuplicate().then(() => { void id; }))}
            onClaimLocalAdReward={() => runAction(() => controller.viewLocalCivicAd("ad-w148-filter-coffee"))}
          />
        ) : null}

        {appState.activeTab === "REPORT_HAZARD" ? (
          <VoiceAndPhotoIntakeScreen
            pendingDuplicateIssueId={appState.pendingDuplicateIssueId}
            onConfirmDuplicateCosign={() => runAction(() => controller.confirmOneTapCosignOnDuplicate())}
            onSubmitVoice15s={(voiceLang, text) => runAction(() => {
              const b64 = utf8ToBase64(text);
              return controller.submitVoiceHazard15s({
                bcp47Lang: voiceLang,
                durationMs: 6500,
                audioMimeType: "audio/opus",
                audioBase64: b64,
              });
            })}
            onSubmitPhotoWebp={(ruleId, title, summary) => runAction(() => {
              const rawB64 = utf8ToBase64("RIFF-WEBP-SCRUBBED");
              return controller.submitPhotoHazard({
                statutoryRuleId: ruleId,
                title,
                summary,
                rawImageBase64: rawB64,
                rgbWidth: 36,
                rgbHeight: 32,
                rgbPreviewBase64: rawB64,
              });
            })}
          />
        ) : null}

        {appState.activeTab === "POLLS_BAZAAR" ? (
          <PollsAndBazaarScreen
            language={lang}
            ageTier={appState.ageTier}
            polls={appState.polls}
            bazaarNotices={appState.bazaarNotices}
            onCreatePoll={(q, opts) => runAction(() => controller.createCommunityPoll(q, opts))}
            onVotePoll={(pollId, optId) => runAction(() => controller.voteCommunityPoll(pollId, optId))}
            onSupportLocalAd={(adId) => runAction(() => controller.viewLocalCivicAd(adId))}
            onVerifyBirthYear={(year) => runAction(() => controller.verifyAgeByBirthYear(year))}
          />
        ) : null}

        {appState.activeTab === "PRIVATE_CHAT" ? (
          <PrivateChatScreen
            language={lang}
            rooms={appState.chatRooms}
            directMessages={appState.directMessages}
            onCreateRoom={(title) => runAction(() => controller.createEncryptedGroupRoom(title))}
            onInviteMember={(roomId, kp) => runAction(() => controller.inviteGroupMember(roomId, kp))}
            onSendRoomMessage={(roomId, pt) => runAction(() => controller.sendGroupMessage(roomId, pt))}
            onSendDirectMessage={(peer, pt) => runAction(() => controller.sendDirectMessage(peer, pt))}
          />
        ) : null}

        {appState.activeTab === "COMMUNITY_HUB" ? (
          <CommunityHubScreen
            language={lang}
            ageTier={appState.ageTier}
            audioRooms={appState.audioRooms}
            gazetteResults={appState.gazetteResults}
            transparency={appState.transparency}
            customRelays={appState.customRelays}
            onCreateAudioRoom={(title) => runAction(() => controller.createLiveAudioRoom(title))}
            onSearchGazette={(q) => runAction(() => controller.searchOfflineGazette(q))}
            onRefreshTransparency={() => runAction(() => controller.refreshTransparencySummary())}
            onAddRelay={(url) => runAction(() => controller.addBackupRelay(url))}
            onRemoveRelay={(url) => runAction(() => controller.removeBackupRelay(url))}
          />
        ) : null}

        {appState.activeTab === "MINI_APPS" ? (
          <MiniAppsScreen
            language={lang}
            activeMiniAppId={appState.activeMiniAppId}
            onOpenWaterTracker={() => runAction(() => controller.openMiniApp("ward-water-tracker"))}
            onCloseMiniApp={() => controller.closeMiniApp()}
            onDispatchRequest={(json) => controller.dispatchMiniAppRequest(json)}
          />
        ) : null}

        {appState.activeTab === "SWARM_GOVERNOR" ? (
          <CitizenGovernorScreen
            sliders={appState.governorSliders}
            lastTick={appState.lastSwarmTick}
            earnedCvmUnits={appState.wallet.cvm_earned_units}
            onUpdateSliders={(partial) => runAction(() => controller.updateCitizenGovernorSliders(partial))}
          />
        ) : null}
      </View>

      <View style={styles.tabBar}>
        <Pressable style={styles.tabItem} onPress={() => controller.setTab("SOCIAL_FEED")}>
          <Text style={styles.tabText}>{tMobile(lang, "tabFeed")}</Text>
        </Pressable>
        <Pressable style={styles.tabItem} onPress={() => controller.setTab("WARD_FEED")}>
          <Text style={styles.tabText}>{tMobile(lang, "tabCivic")}</Text>
        </Pressable>
        <Pressable style={styles.tabItem} onPress={() => controller.setTab("PRIVATE_CHAT")}>
          <Text style={styles.tabText}>{tMobile(lang, "tabChat")}</Text>
        </Pressable>
        <Pressable style={styles.tabItem} onPress={() => controller.setTab("COMMUNITY_HUB")}>
          <Text style={styles.tabText}>{tMobile(lang, "tabHub")}</Text>
        </Pressable>
        <Pressable style={styles.tabItem} onPress={() => controller.setTab("SWARM_GOVERNOR")}>
          <Text style={styles.tabText}>{tMobile(lang, "tabNode")}</Text>
        </Pressable>
        <Pressable style={styles.tabItem} onPress={() => setShowPinLock(true)}>
          <Text style={styles.tabText}>{tMobile(lang, "tabLock")}</Text>
        </Pressable>
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: "#0F172A" },
  rtl: { direction: "rtl" },
  topBar: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 14,
    paddingVertical: 10,
    backgroundColor: "#0F172A",
    borderBottomWidth: 1,
    borderBottomColor: "#1E293B",
  },
  topBrand: { color: "#F8FAFC", fontSize: 14, fontWeight: "700" },
  langPill: { backgroundColor: "#1E293B", borderRadius: 14, paddingHorizontal: 10, paddingVertical: 5 },
  langText: { color: "#E2E8F0", fontSize: 12, fontWeight: "600" },
  errorBar: { backgroundColor: "#7F1D1D", paddingHorizontal: 12, paddingVertical: 8 },
  errorText: { color: "#FECACA", fontSize: 12, fontWeight: "600" },
  subBar: { flexDirection: "row", backgroundColor: "#1E293B", paddingVertical: 6 },
  subBtn: { flex: 1, alignItems: "center" },
  subText: { color: "#94A3B8", fontSize: 12, fontWeight: "600" },
  subActive: { color: "#FFFFFF", fontWeight: "700" },
  body: { flex: 1 },
  tabBar: {
    flexDirection: "row",
    backgroundColor: "#0F172A",
    borderTopWidth: 1,
    borderTopColor: "#1E293B",
    paddingVertical: 10,
  },
  tabItem: { flex: 1, alignItems: "center" },
  tabText: { color: "#F8FAFC", fontSize: 12, fontWeight: "700" },
});
