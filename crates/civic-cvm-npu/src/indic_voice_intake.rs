use crate::errors::CvmNpuError;
use civic_types::geohash::validate_geohash;
use civic_types::issue::{
    DepartmentJurisdictionState, GroundIssueRecord, IssueStage, ZkResidencyProofRef,
};
use civic_types::kinds::CivicEventKind;
use civic_types::legal::LegalRegister;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Strict V2 15-second voice-first vernacular intake limit (`15,000 ms`).
pub const MAX_VOICE_NOTE_DURATION_MS: u32 = 15_000;

/// Hard cap on raw microphone audio accepted by the on-device intake (256 KiB).
pub const MAX_VOICE_AUDIO_BYTES: usize = 256 * 1024;

/// Hard cap on the on-device speech-to-text hint length (characters).
pub const MAX_TRANSCRIPT_CHARS: usize = 1000;

/// All **22 Scheduled Languages of India** (Eighth Schedule) plus English code-mix
/// supported by the quantized IndicConformer / Whisper-Indic NPU pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IndicLanguage {
    Assamese,
    Bengali,
    Bodo,
    Dogri,
    Gujarati,
    Hindi,
    Kannada,
    Kashmiri,
    Konkani,
    Maithili,
    Malayalam,
    Manipuri,
    Marathi,
    Nepali,
    Odia,
    Punjabi,
    Sanskrit,
    Santali,
    Sindhi,
    Tamil,
    Telugu,
    Urdu,
    EnglishCodeMix,
}

impl IndicLanguage {
    pub const ALL_SCHEDULED_22: [Self; 22] = [
        Self::Assamese,
        Self::Bengali,
        Self::Bodo,
        Self::Dogri,
        Self::Gujarati,
        Self::Hindi,
        Self::Kannada,
        Self::Kashmiri,
        Self::Konkani,
        Self::Maithili,
        Self::Malayalam,
        Self::Manipuri,
        Self::Marathi,
        Self::Nepali,
        Self::Odia,
        Self::Punjabi,
        Self::Sanskrit,
        Self::Santali,
        Self::Sindhi,
        Self::Tamil,
        Self::Telugu,
        Self::Urdu,
    ];

    pub const fn bcp47_code(self) -> &'static str {
        match self {
            Self::Assamese => "as-IN",
            Self::Bengali => "bn-IN",
            Self::Bodo => "brx-IN",
            Self::Dogri => "doi-IN",
            Self::Gujarati => "gu-IN",
            Self::Hindi => "hi-IN",
            Self::Kannada => "kn-IN",
            Self::Kashmiri => "ks-IN",
            Self::Konkani => "kok-IN",
            Self::Maithili => "mai-IN",
            Self::Malayalam => "ml-IN",
            Self::Manipuri => "mni-IN",
            Self::Marathi => "mr-IN",
            Self::Nepali => "ne-IN",
            Self::Odia => "or-IN",
            Self::Punjabi => "pa-IN",
            Self::Sanskrit => "sa-IN",
            Self::Santali => "sat-IN",
            Self::Sindhi => "sd-IN",
            Self::Tamil => "ta-IN",
            Self::Telugu => "te-IN",
            Self::Urdu => "ur-IN",
            Self::EnglishCodeMix => "en-IN",
        }
    }

    pub fn from_bcp47(tag: &str) -> Option<Self> {
        let lower = tag.trim().to_ascii_lowercase();
        match lower.as_str() {
            "as" | "as-in" => Some(Self::Assamese),
            "bn" | "bn-in" => Some(Self::Bengali),
            "brx" | "brx-in" => Some(Self::Bodo),
            "doi" | "doi-in" => Some(Self::Dogri),
            "gu" | "gu-in" => Some(Self::Gujarati),
            "hi" | "hi-in" => Some(Self::Hindi),
            "kn" | "kn-in" => Some(Self::Kannada),
            "ks" | "ks-in" => Some(Self::Kashmiri),
            "kok" | "kok-in" => Some(Self::Konkani),
            "mai" | "mai-in" => Some(Self::Maithili),
            "ml" | "ml-in" => Some(Self::Malayalam),
            "mni" | "mni-in" => Some(Self::Manipuri),
            "mr" | "mr-in" => Some(Self::Marathi),
            "ne" | "ne-in" => Some(Self::Nepali),
            "or" | "or-in" => Some(Self::Odia),
            "pa" | "pa-in" => Some(Self::Punjabi),
            "sa" | "sa-in" => Some(Self::Sanskrit),
            "sat" | "sat-in" => Some(Self::Santali),
            "sd" | "sd-in" => Some(Self::Sindhi),
            "ta" | "ta-in" => Some(Self::Tamil),
            "te" | "te-in" => Some(Self::Telugu),
            "ur" | "ur-in" => Some(Self::Urdu),
            "en" | "en-in" => Some(Self::EnglishCodeMix),
            _ => None,
        }
    }
}

/// `NIP-A0` (`kind: 1222`) Vernacular Citizen Voice Message metadata + Blossom audio hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NipA0VoiceComplaint {
    pub voice_event_id_hex: String,
    pub ward_id: String,
    pub geohash_7: String,
    pub language_hint: IndicLanguage,
    pub duration_ms: u32,
    pub audio_mime_type: String,
    pub audio_blossom_sha256_hex: String,
    /// Compact 16-bar waveform preview (`0..=100` amplitude buckets per `NIP-A0` `imeta`).
    pub waveform_bars: Vec<u8>,
    pub companion_photo_sha256_hex: Option<String>,
    pub companion_photo_dhash_hex: Option<String>,
    pub recorded_at_utc: i64,
}

impl NipA0VoiceComplaint {
    pub const KIND: CivicEventKind = CivicEventKind::VoiceMessage;

    pub fn validate(&self) -> Result<(), CvmNpuError> {
        if self.duration_ms == 0 || self.duration_ms > MAX_VOICE_NOTE_DURATION_MS {
            return Err(CvmNpuError::VoiceNoteTooLong {
                duration_ms: self.duration_ms,
            });
        }
        if self.geohash_7.len() != 7 {
            return Err(CvmNpuError::ProtocolError(
                civic_types::errors::CivicTypeError::InvalidGeohash(self.geohash_7.clone()),
            ));
        }
        validate_geohash(&self.geohash_7)?;
        if self.audio_blossom_sha256_hex.len() != 64
            || hex::decode(&self.audio_blossom_sha256_hex).is_err()
        {
            return Err(CvmNpuError::InvalidVoiceMetadata(
                "audio_blossom_sha256_hex must be 64-char hex".to_string(),
            ));
        }
        if !matches!(
            self.audio_mime_type.as_str(),
            "audio/ogg" | "audio/webm" | "audio/opus" | "audio/mp4" | "audio/aac"
        ) {
            return Err(CvmNpuError::InvalidVoiceMetadata(format!(
                "unsupported NIP-A0 audio mime '{}'",
                self.audio_mime_type
            )));
        }
        Ok(())
    }

    pub fn to_nostr_tags(&self) -> Result<Vec<Vec<String>>, CvmNpuError> {
        self.validate()?;
        let wf_str = self
            .waveform_bars
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let dur_secs = (self.duration_ms as f64) / 1000.0;
        Ok(vec![
            vec![
                "imeta".to_string(),
                format!("m {}", self.audio_mime_type),
                format!("x {}", self.audio_blossom_sha256_hex),
                format!("duration {dur_secs:.2}"),
                format!("waveform {wf_str}"),
            ],
            vec!["g".to_string(), self.geohash_7.clone()],
            vec!["ward".to_string(), self.ward_id.clone()],
            vec![
                "lang".to_string(),
                self.language_hint.bcp47_code().to_string(),
            ],
        ])
    }
}

/// Output of an on-device NPU quantized speech-to-text & translation pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceTranscriptionResult {
    pub detected_language: IndicLanguage,
    pub vernacular_transcript: String,
    pub normalized_english_summary: String,
    pub confidence_pct: u8,
}

/// Hardware-abstracted trait implemented by quantized ONNX Runtime / GGML Whisper-Indic &
/// AI4Bharat IndicConformer engines on Snapdragon Hexagon / Apple Neural Engine NPUs.
pub trait OnDeviceAsrEngine {
    fn transcribe_and_translate(
        &self,
        complaint: &NipA0VoiceComplaint,
        audio_bytes: &[u8],
    ) -> Result<VoiceTranscriptionResult, CvmNpuError>;
}

/// Deterministic test & offline fallback ASR adapter verifying audio `SHA-256` against
/// `complaint.audio_blossom_sha256_hex` and decoding embedded UTF-8 test utterances.
#[derive(Debug, Clone, Default)]
pub struct DeterministicRuleBasedAsrMock;

impl OnDeviceAsrEngine for DeterministicRuleBasedAsrMock {
    fn transcribe_and_translate(
        &self,
        complaint: &NipA0VoiceComplaint,
        audio_bytes: &[u8],
    ) -> Result<VoiceTranscriptionResult, CvmNpuError> {
        complaint.validate()?;
        let actual_sha = hex::encode(Sha256::digest(audio_bytes));
        if !actual_sha.eq_ignore_ascii_case(&complaint.audio_blossom_sha256_hex) {
            return Err(CvmNpuError::AsrInferenceFailure(
                "audio bytes SHA-256 mismatch against NIP-A0 Blossom hash".to_string(),
            ));
        }

        let vernacular_transcript = String::from_utf8_lossy(audio_bytes).trim().to_string();
        if vernacular_transcript.is_empty() {
            return Err(CvmNpuError::AsrInferenceFailure(
                "empty audio buffer".to_string(),
            ));
        }
        let normalized_english_summary =
            normalize_vernacular_keywords_to_english(&vernacular_transcript);

        Ok(VoiceTranscriptionResult {
            detected_language: complaint.language_hint,
            vernacular_transcript,
            normalized_english_summary,
            confidence_pct: 94,
        })
    }
}

/// Production adapter for real phone/browser recordings: binary Opus/WebM audio is verified
/// against the Blossom `SHA-256` (fail-closed) and paired with the transcript produced by the
/// device's own speech recognizer (`transcript_hint`). Without a hint, UTF-8 audio is decoded
/// (offline test fallback); opaque binary audio gets a neutral caption.
#[derive(Debug, Clone, Default)]
pub struct TranscriptHintAsrEngine<'a> {
    pub transcript_hint: Option<&'a str>,
}

impl OnDeviceAsrEngine for TranscriptHintAsrEngine<'_> {
    fn transcribe_and_translate(
        &self,
        complaint: &NipA0VoiceComplaint,
        audio_bytes: &[u8],
    ) -> Result<VoiceTranscriptionResult, CvmNpuError> {
        complaint.validate()?;
        if audio_bytes.is_empty() {
            return Err(CvmNpuError::AsrInferenceFailure(
                "empty audio buffer".to_string(),
            ));
        }
        if audio_bytes.len() > MAX_VOICE_AUDIO_BYTES {
            return Err(CvmNpuError::AsrInferenceFailure(format!(
                "audio exceeds {MAX_VOICE_AUDIO_BYTES} byte cap"
            )));
        }
        let actual_sha = hex::encode(Sha256::digest(audio_bytes));
        if !actual_sha.eq_ignore_ascii_case(&complaint.audio_blossom_sha256_hex) {
            return Err(CvmNpuError::AsrInferenceFailure(
                "audio bytes SHA-256 mismatch against NIP-A0 Blossom hash".to_string(),
            ));
        }

        let hint = self
            .transcript_hint
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(|h| h.chars().take(MAX_TRANSCRIPT_CHARS).collect::<String>());
        let vernacular_transcript = match hint {
            Some(h) => h,
            None => match std::str::from_utf8(audio_bytes) {
                Ok(text) if !text.trim().is_empty() => text
                    .trim()
                    .chars()
                    .take(MAX_TRANSCRIPT_CHARS)
                    .collect::<String>(),
                _ => "Voice complaint recorded".to_string(),
            },
        };
        let normalized_english_summary =
            normalize_vernacular_keywords_to_english(&vernacular_transcript);

        Ok(VoiceTranscriptionResult {
            detected_language: complaint.language_hint,
            vernacular_transcript,
            normalized_english_summary,
            confidence_pct: 90,
        })
    }
}

/// Multilingual vernacular lexicon mapping regional Indian scripts & transliterations
/// (Kannada, Hindi, Tamil, Telugu, Bengali, Marathi, and English code-mix) into canonical
/// civic domain tokens so statutory rule matching works offline without cloud LLMs.
fn normalize_vernacular_keywords_to_english(text: &str) -> String {
    let lower = text.to_lowercase();
    let mut tags = Vec::new();

    // Sewage / Drain / Manhole keywords (English + Kannada + Hindi + Tamil + Telugu + Marathi + Bengali)
    let sewage_terms = [
        "sewage",
        "drain",
        "manhole",
        "gutter",
        "ugadi",
        "morri",
        "chambaru",
        "ಒಳಚರಂಡಿ", // Kannada: olacharandi (sewage/underground drain)
        "ಚರಂಡಿ",   // Kannada: charandi (drain)
        "ಮ್ಯಾನ್ಹೋಲ್",
        "नाला",     // Hindi/Marathi: nala
        "सीवर",     // Hindi: sewer
        "गटर",      // Hindi/Marathi: gutter
        "சாக்கடை",   // Tamil: saakkadai (sewage drain)
        "మురుగు",    // Telugu: murugu (sewage)
        "নর্দমা",    // Bengali: nordoma (drain)
    ];
    if sewage_terms.iter().any(|t| text.contains(t) || lower.contains(t)) {
        tags.push("sewage overflow drain sanitary hazard");
    }

    // Pothole / Broken Road / Excavation keywords
    let pothole_terms = [
        "pothole",
        "road",
        "crater",
        "excavation",
        "dug",
        "trench",
        "ರಸ್ತೆ",   // Kannada: raste (road)
        "ಗುಂಡಿ",   // Kannada: gundi (pothole/pit)
        "गड्ढा",   // Hindi: gaddha (pothole)
        "सड़क",    // Hindi: sadak (road)
        "खड्डा",   // Marathi: khadda (pothole)
        "சாலை",    // Tamil: saalai (road)
        "பள்ளம்",   // Tamil: pallam (pit/pothole)
        "గుంత",    // Telugu: guntha (pothole)
        "রাস্তা",   // Bengali: rasta (road)
    ];
    if pothole_terms.iter().any(|t| text.contains(t) || lower.contains(t)) {
        tags.push("dangerous road excavation pothole hazard");
    }

    if tags.is_empty() {
        text.to_string()
    } else {
        format!("{} | Original: {}", tags.join("; "), text)
    }
}

/// Deterministically matches a vernacular/translated civic transcript against a verified
/// `kind: 30881` `LegalRegister`, returning the best-matching statutory `rule_id`.
pub fn classify_vernacular_transcript_to_rule(
    transcript: &VoiceTranscriptionResult,
    register: &LegalRegister,
) -> Result<String, CvmNpuError> {
    let combined = format!(
        "{} {}",
        transcript.normalized_english_summary, transcript.vernacular_transcript
    )
    .to_lowercase();

    let mut best_rule: Option<(usize, f64, &str)> = None;
    for rule in &register.rules {
        let slug_tokens: Vec<&str> = rule.category_slug.split('_').collect();
        let hits = slug_tokens
            .iter()
            .filter(|tok| tok.len() >= 3 && combined.contains(**tok))
            .count();

        let cand = (hits, rule.severity_weight, rule.rule_id.as_str());
        let replace = match best_rule {
            None => true,
            Some((b_hits, b_weight, _)) => {
                cand.0 > b_hits || (cand.0 == b_hits && cand.1 > b_weight)
            }
        };
        if replace {
            best_rule = Some(cand);
        }
    }

    best_rule
        .map(|(_, _, id)| id.to_string())
        .ok_or_else(|| CvmNpuError::AsrInferenceFailure("empty legal register".to_string()))
}

/// End-to-end 15-second voice-to-statutory-ticket pipeline:
/// runs `asr_engine`, matches the verified `LegalRegister`, binds overlapping agencies
/// under Trap 1 preview, and outputs a ready-to-publish `kind: 30880` `GroundIssueRecord`.
pub fn draft_issue_from_voice_complaint(
    complaint: &NipA0VoiceComplaint,
    audio_bytes: &[u8],
    asr_engine: &dyn OnDeviceAsrEngine,
    register: &LegalRegister,
    reporter_zk_proof: ZkResidencyProofRef,
) -> Result<(VoiceTranscriptionResult, GroundIssueRecord), CvmNpuError> {
    let tx = asr_engine.transcribe_and_translate(complaint, audio_bytes)?;
    let rule_id = classify_vernacular_transcript_to_rule(&tx, register)?;
    let rule = register
        .find_rule(&rule_id)
        .ok_or_else(|| CvmNpuError::AsrInferenceFailure("matched rule missing".to_string()))?;

    let jurisdictions = rule
        .responsible_entities
        .iter()
        .map(|code| DepartmentJurisdictionState {
            entity_code: code.clone(),
            active_liability: true,
            untag_proof: None,
        })
        .collect();

    let media_sha = complaint
        .companion_photo_sha256_hex
        .clone()
        .unwrap_or_else(|| complaint.audio_blossom_sha256_hex.clone());
    let media_dhash = complaint
        .companion_photo_dhash_hex
        .clone()
        .unwrap_or_else(|| "0000000000000000".to_string());

    let issue = GroundIssueRecord {
        issue_id: format!("issue-voice-{}", &complaint.voice_event_id_hex[..16.min(complaint.voice_event_id_hex.len())]),
        ward_id: complaint.ward_id.clone(),
        geohash_7: complaint.geohash_7.clone(),
        statutory_rule_id: rule_id,
        title: format!(
            "[{}] {}",
            tx.detected_language.bcp47_code(),
            rule.category_slug.replace('_', " ")
        ),
        summary: tx.normalized_english_summary.clone(),
        stage: IssueStage::Reported,
        created_at_utc: complaint.recorded_at_utc,
        sla_locked_at_utc: None,
        sla_deadline_utc: None,
        official_silent_on_breach: false,
        primary_media_sha256_hex: media_sha,
        primary_media_dhash_hex: media_dhash,
        ots_event_id_hex: None,
        reporter_zk_proof,
        proximity_witnesses: Vec::new(),
        jurisdictions,
        current_bottleneck: None,
        attached_precedent_ids: Vec::new(),
        official_resolution_media_sha256_hex: None,
        official_resolution_claim: None,
        verification_votes: Vec::new(),
        cosign_count: 1,
        cosign_merkle_root_hex: "00".repeat(32),
        zap_goal_event_id_hex: None,
    };
    issue.validate()?;
    Ok((tx, issue))
}
