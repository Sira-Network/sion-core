/**
 * Plain-language catalog covering all 22 Scheduled Indian Languages + English (23 total).
 * Matches `apps/web-pwa-nsite/public/i18n.js` language codes and RTL markings.
 */

export interface MobileLanguageMeta {
  code: string;
  nativeName: string;
  englishName: string;
  dir: "ltr" | "rtl";
}

export const MOBILE_LANGUAGES: MobileLanguageMeta[] = [
  { code: "en-IN", nativeName: "English", englishName: "English", dir: "ltr" },
  { code: "hi-IN", nativeName: "हिन्दी", englishName: "Hindi", dir: "ltr" },
  { code: "kn-IN", nativeName: "ಕನ್ನಡ", englishName: "Kannada", dir: "ltr" },
  { code: "ta-IN", nativeName: "தமிழ்", englishName: "Tamil", dir: "ltr" },
  { code: "te-IN", nativeName: "తెలుగు", englishName: "Telugu", dir: "ltr" },
  { code: "mr-IN", nativeName: "मराठी", englishName: "Marathi", dir: "ltr" },
  { code: "bn-IN", nativeName: "বাংলা", englishName: "Bengali", dir: "ltr" },
  { code: "ml-IN", nativeName: "മലയാളം", englishName: "Malayalam", dir: "ltr" },
  { code: "gu-IN", nativeName: "ગુજરાતી", englishName: "Gujarati", dir: "ltr" },
  { code: "pa-IN", nativeName: "ਪੰਜਾਬੀ", englishName: "Punjabi", dir: "ltr" },
  { code: "or-IN", nativeName: "ଓଡ଼ିଆ", englishName: "Odia", dir: "ltr" },
  { code: "as-IN", nativeName: "অসমীয়া", englishName: "Assamese", dir: "ltr" },
  { code: "ur-IN", nativeName: "اردو", englishName: "Urdu", dir: "rtl" },
  { code: "ks-IN", nativeName: "کٲشُر", englishName: "Kashmiri", dir: "rtl" },
  { code: "sd-IN", nativeName: "سنڌي", englishName: "Sindhi", dir: "rtl" },
  { code: "kok-IN", nativeName: "कोंकणी", englishName: "Konkani", dir: "ltr" },
  { code: "mai-IN", nativeName: "मैथिली", englishName: "Maithili", dir: "ltr" },
  { code: "ne-IN", nativeName: "नेपाली", englishName: "Nepali", dir: "ltr" },
  { code: "brx-IN", nativeName: "बर'", englishName: "Bodo", dir: "ltr" },
  { code: "doi-IN", nativeName: "डोगरी", englishName: "Dogri", dir: "ltr" },
  { code: "mni-IN", nativeName: "ꯃꯩꯇꯩꯂꯣꯟ", englishName: "Manipuri", dir: "ltr" },
  { code: "sa-IN", nativeName: "संस्कृतम्", englishName: "Sanskrit", dir: "ltr" },
  { code: "sat-IN", nativeName: "ᱥᱟᱱᱛᱟᱲᱤ", englishName: "Santali", dir: "ltr" },
];

export type MobileTextKey =
  | "tabFeed"
  | "tabCivic"
  | "tabChat"
  | "tabHub"
  | "tabNode"
  | "tabLock"
  | "subIssues"
  | "subReport"
  | "subPolls"
  | "subAudioGazette"
  | "subMiniApps"
  | "socialPlaceholder"
  | "postBtn"
  | "roleResident"
  | "roleVisitor"
  | "sortLatest"
  | "sortLikes"
  | "sortNearby"
  | "sortPopular"
  | "like"
  | "reply"
  | "follow"
  | "following"
  | "chatTitle"
  | "dmTitle"
  | "createGroup"
  | "inviteMember"
  | "send"
  | "pollsTitle"
  | "bazaarTitle"
  | "minorLockNotice"
  | "hubTitle"
  | "audioTitle"
  | "gazetteTitle"
  | "transparencyTitle"
  | "relaysTitle"
  | "miniAppsTitle"
  | "miniAppsSafety";

const EN: Record<MobileTextKey, string> = {
  tabFeed: "Feed",
  tabCivic: "Civic",
  tabChat: "Chat",
  tabHub: "Hub",
  tabNode: "Node",
  tabLock: "Lock",
  subIssues: "Issues",
  subReport: "Report",
  subPolls: "Polls & Bazaar",
  subAudioGazette: "Audio & Laws",
  subMiniApps: "Mini-Apps",
  socialPlaceholder: "Share a local update with your neighborhood...",
  postBtn: "Post",
  roleResident: "I live here",
  roleVisitor: "Visiting",
  sortLatest: "Latest",
  sortLikes: "Likes",
  sortNearby: "Nearby",
  sortPopular: "Popular",
  like: "Like",
  reply: "Reply",
  follow: "Follow",
  following: "Following",
  chatTitle: "Private Group Chat",
  dmTitle: "Private Direct Messages",
  createGroup: "Create Group",
  inviteMember: "Invite",
  send: "Send",
  pollsTitle: "Neighborhood Polls",
  bazaarTitle: "Local Bazaar",
  minorLockNotice: "Safety defaults ON (under 18): payouts and external relays are locked.",
  hubTitle: "Community Hub",
  audioTitle: "Live Audio Rooms",
  gazetteTitle: "Offline Public Laws & Gazette",
  transparencyTitle: "Public Transparency Log",
  relaysTitle: "Backup Relays",
  miniAppsTitle: "Community Mini-Apps",
  miniAppsSafety: "Mini-Apps run in a locked sandbox and can never access secret keys, emergency PIN, or private chats.",
};

const TRANSLATIONS: Record<string, Partial<Record<MobileTextKey, string>>> = {
  "en-IN": EN,
  "hi-IN": { tabFeed: "फ़ीड", tabCivic: "नागरिक", tabChat: "चैट", tabHub: "हब", tabNode: "नोड", tabLock: "लॉक", postBtn: "पोस्ट", send: "भेजें", like: "पसंद", reply: "जवाब", follow: "फ़ॉलो", pollsTitle: "मोहल्ला मतदान", bazaarTitle: "स्थानीय बाज़ार", audioTitle: "लाइव ऑडियो रूम", gazetteTitle: "ऑफ़लाइन कानून व गज़ट", minorLockNotice: "सुरक्षा डिफ़ॉल्ट चालू (18 से कम): भुगतान और बाहरी रिले लॉक हैं।", miniAppsSafety: "मिनी-ऐप लॉक किए गए सैंडबॉक्स में चलते हैं और गुप्त कुंजी, आपातकालीन पिन या निजी चैट नहीं पढ़ सकते।" },
  "kn-IN": { tabFeed: "ಫೀಡ್", tabCivic: "ನಾಗರಿಕ", tabChat: "ಚಾಟ್", tabHub: "ಹಬ್", tabNode: "ನೋಡ್", tabLock: "ಲಾಕ್", postBtn: "ಪೋಸ್ಟ್", send: "ಕಳುಹಿಸಿ", like: "ಇಷ್ಟ", reply: "ಉತ್ತರ", follow: "ಅನುಸರಿಸಿ", pollsTitle: "ಸ್ಥಳೀಯ ಮತದಾನ", bazaarTitle: "ಸ್ಥಳೀಯ ಬಜಾರ್", minorLockNotice: "ಸುರಕ್ಷತೆ ಚಾಲನೆ (18 ಕ್ಕಿಂತ ಕಡಿಮೆ): ಪಾವತಿಗಳು ಮತ್ತು ಬಾಹ್ಯ ರಿಲೇಗಳು ಲಾಕ್ ಆಗಿವೆ.", miniAppsSafety: "ಮಿನಿ-ಅಪ್ಲಿಕೇಶನ್‌ಗಳು ಸ್ಯಾಂಡ್‌ಬಾಕ್ಸ್‌ನಲ್ಲಿ ಕಾರ್ಯನಿರ್ವಹಿಸುತ್ತವೆ ಮತ್ತು ರಹಸ್ಯ ಕೀಗಳನ್ನು ಓದಲಾಗದು." },
  "ta-IN": { tabFeed: "பீட்", tabCivic: "குடிமை", tabChat: "அரட்டை", tabHub: "மையம்", tabNode: "முனை", tabLock: "பூட்டு", postBtn: "பதிவிடு", send: "அனுப்பு", like: "விருப்பம்", reply: "பதில்", follow: "பின்தொடர்", minorLockNotice: "பாதுகாப்பு இயக்கம் (18 வயதுக்கு கீழ்): பணம் செலுத்துதல் மற்றும் வெளிப்புற ரிலேக்கள் பூட்டப்பட்டுள்ளன.", miniAppsSafety: "மினி-செயலிகள் தனிமைப்படுத்தப்பட்ட பெட்டியில் இயங்கும்; ரகசிய விசைகளை அணுக முடியாது." },
  "te-IN": { tabFeed: "ఫీడ్", tabCivic: "పౌర", tabChat: "చాట్", tabHub: "హబ్", tabNode: "నోడ్", tabLock: "లాక్", postBtn: "పోస్ట్", send: "పంపు", like: "లైక్", reply: "స్పందించండి" },
  "mr-IN": { tabFeed: "फीड", tabCivic: "नागरी", tabChat: "चॅट", tabHub: "हब", tabNode: "नोड", tabLock: "लॉक", postBtn: "पोस्ट", send: "पाठवा", like: "आवडले", reply: "उत्तर" },
  "bn-IN": { tabFeed: "ফিড", tabCivic: "নাগরিক", tabChat: "চ্যাট", tabHub: "হাব", tabNode: "নোড", tabLock: "লক", postBtn: "পোস্ট", send: "পাঠান", like: "পছন্দ", reply: "উত্তর" },
  "ml-IN": { tabFeed: "ഫീഡ്", tabCivic: "പൗര", tabChat: "ചാറ്റ്", tabHub: "ഹബ്", tabNode: "നോഡ്", tabLock: "ലോക്ക്", postBtn: "പോസ്റ്റ്", send: "അയയ്ക്കുക" },
  "gu-IN": { tabFeed: "ફીડ", tabCivic: "નાગરિક", tabChat: "ચેટ", tabHub: "હબ", tabNode: "નોડ", tabLock: "લૉક", postBtn: "પોસ્ટ", send: "મોકલો" },
  "pa-IN": { tabFeed: "ਫੀਡ", tabCivic: "ਨਾਗਰਿਕ", tabChat: "ਚੈਟ", tabHub: "ਹੱਬ", tabNode: "ਨੋਡ", tabLock: "ਲਾਕ", postBtn: "ਪੋਸਟ", send: "ਭੇਜੋ" },
  "or-IN": { tabFeed: "ଫିଡ୍", tabCivic: "ନାଗରିକ", tabChat: "ଚାଟ୍", tabHub: "ହବ୍", tabNode: "ନୋଡ୍", tabLock: "ଲକ୍", postBtn: "ପୋଷ୍ଟ", send: "ପଠାନ୍ତୁ" },
  "as-IN": { tabFeed: "ফিড", tabCivic: "নাগৰিক", tabChat: "চেট", tabHub: "হাব", tabNode: "নড", tabLock: "লক", postBtn: "পোষ্ট", send: "পঠিয়াওক" },
  "ur-IN": { tabFeed: "فیڈ", tabCivic: "شہری", tabChat: "چیٹ", tabHub: "ہب", tabNode: "نوڈ", tabLock: "لاک", postBtn: "پوسٹ", send: "بھیجیں", like: "پسند", reply: "جواب", minorLockNotice: "تحفظ آن ہے (18 سال سے کم): ادائیگیاں اور بیرونی ریلے بند ہیں۔", miniAppsSafety: "منی ایپس محفوظ سینڈ باکس میں چلتی ہیں اور خفیہ کلیدیں یا ایمرجنسی پن نہیں پڑھ سکتیں۔" },
  "ks-IN": { tabFeed: "فیڈ", tabCivic: "شہری", tabChat: "چیٹ", tabHub: "ہب", tabNode: "نوڈ", tabLock: "لاک", postBtn: "پوسٹ", send: "سوٗزِو", minorLockNotice: "حفاظت چھِ آن (18 وُہُر کھوتہٕ کم): ادائیگی تہٕ بیرونی ریلے چھِ بند۔", miniAppsSafety: "منی ایپس چھِ محفوظ سینڈ باکس منٛز چلان۔" },
  "sd-IN": { tabFeed: "فيڊ", tabCivic: "شهري", tabChat: "چيٽ", tabHub: "هب", tabNode: "نوڊ", tabLock: "لاڪ", postBtn: "پوسٽ", send: "موڪليو", minorLockNotice: "حفاظت آن آهي (18 سالن کان گهٽ): ادائيگيون ۽ ٻاهريان ريلي لاڪ آهن.", miniAppsSafety: "مني ايپس محفوظ سينڊ باڪس ۾ هلن ٿيون." },
  "kok-IN": { tabFeed: "फीड", tabCivic: "नागरी", tabChat: "चॅट", tabHub: "हब", tabNode: "नोड", tabLock: "लॉक", postBtn: "पोस्ट", send: "धाड" },
  "mai-IN": { tabFeed: "फीड", tabCivic: "नागरिक", tabChat: "चैट", tabHub: "हब", tabNode: "नोड", tabLock: "लॉक", postBtn: "पोस्ट", send: "पठाउ" },
  "ne-IN": { tabFeed: "फिड", tabCivic: "नागरिक", tabChat: "च्याट", tabHub: "हब", tabNode: "नोड", tabLock: "लक", postBtn: "पोस्ट", send: "पठाउनुहोस्" },
  "brx-IN": { tabFeed: "फिड", tabCivic: "नागरि", tabChat: "चेट", tabHub: "हाब", tabNode: "नड", tabLock: "लक", postBtn: "पस्ट", send: "हर" },
  "doi-IN": { tabFeed: "फीड", tabCivic: "नागरिक", tabChat: "चैट", tabHub: "हब", tabNode: "नोड", tabLock: "लॉक", postBtn: "पोस्ट", send: "भेजो" },
  "mni-IN": { tabFeed: "ꯐꯤꯗ", tabCivic: "ꯃꯤꯌꯥꯝ", tabChat: "ꯆꯦꯠ", tabHub: "ꯍꯕ", tabNode: "ꯅꯣꯗ", tabLock: "ꯂꯣꯛ", postBtn: "ꯄꯣꯁ꯭ꯠ", send: "ꯊꯥꯎ" },
  "sa-IN": { tabFeed: "प्रवाहः", tabCivic: "नागरिकम्", tabChat: "संवादः", tabHub: "केन्द्रम्", tabNode: "ग्रन्थिः", tabLock: "तालकः", postBtn: "प्रकाशनम्", send: "प्रेषयतु" },
  "sat-IN": { tabFeed: "ᱯᱷᱤᱰ", tabCivic: "ᱱᱟᱜᱚᱨᱤᱠ", tabChat: "ᱪᱮᱴ", tabHub: "ᱦᱟᱵᱽ", tabNode: "ᱱᱚᱰ", tabLock: "ᱞᱚᱠ", postBtn: "ᱯᱚᱥᱴ", send: "ᱵᱷᱮᱡᱟᱭ" },
};

const VALID_CODES = new Set(MOBILE_LANGUAGES.map((l) => l.code));

export function isSupportedLanguage(code: string): boolean {
  return VALID_CODES.has(code);
}

export function getMobileLanguageMeta(code: string): MobileLanguageMeta {
  return MOBILE_LANGUAGES.find((l) => l.code === code) ?? MOBILE_LANGUAGES[0];
}

export function tMobile(langCode: string, key: MobileTextKey): string {
  const dict = TRANSLATIONS[langCode];
  return dict?.[key] ?? EN[key];
}
