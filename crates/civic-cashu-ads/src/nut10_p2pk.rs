use crate::errors::CashuAdsError;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::schnorr::{
    Signature, SigningKey, VerifyingKey,
};
use k256::{AffinePoint, Sec1Point, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// `NUT-11` signature enforcement scope stored inside `["sigflag", "<flag>"]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Nut11SigFlag {
    /// Default `NUT-11`: each input `Proof.witness` signs `SHA256(Proof.secret)`.
    SigInputs,
    /// `SIG_ALL`: signatures cover all input secrets/Cs and all output amounts/Bs.
    SigAll,
}

impl Nut11SigFlag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SigInputs => "SIG_INPUTS",
            Self::SigAll => "SIG_ALL",
        }
    }

    pub fn parse_strict(raw: &str) -> Result<Self, CashuAdsError> {
        match raw {
            "SIG_INPUTS" => Ok(Self::SigInputs),
            "SIG_ALL" => Ok(Self::SigAll),
            other => Err(CashuAdsError::MalformedNut10Secret(format!(
                "unsupported NUT-11 sigflag '{other}'"
            ))),
        }
    }
}

/// Inner object of a `NUT-10` well-known secret tuple `["P2PK", { "nonce", "data", "tags" }]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nut10SecretData {
    pub nonce: String,
    /// Primary 33-byte compressed `secp256k1` public key hex (`02...` or `03...`).
    pub data: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Vec<String>>,
}

impl Nut10SecretData {
    /// Builds a validated `NUT-10` `P2PK` secret with optional `locktime` and `refund` compressed pubkeys.
    /// Per `NUT-10` / `NUT-11` (2026 spec), every tag entry MUST be non-empty strings with `>= 2` elements
    /// (key + at least one non-empty string value; key-only spending condition tags are rejected).
    pub fn new_p2pk(
        nonce_hex: String,
        primary_compressed_pubkey_hex: String,
        sig_flag: Nut11SigFlag,
        locktime_utc: Option<i64>,
        refund_compressed_pubkey_hex: Option<String>,
    ) -> Result<Self, CashuAdsError> {
        if nonce_hex.trim().is_empty() {
            return Err(CashuAdsError::MalformedNut10Secret(
                "nonce must be non-empty".to_string(),
            ));
        }
        let _ = extract_xonly_from_compressed_sec1(&primary_compressed_pubkey_hex)?;

        let mut tags = vec![vec![
            "sigflag".to_string(),
            sig_flag.as_str().to_string(),
        ]];
        if let Some(lt) = locktime_utc {
            if lt <= 0 {
                return Err(CashuAdsError::MalformedNut10Secret(
                    "locktime must be positive unix seconds".to_string(),
                ));
            }
            tags.push(vec!["locktime".to_string(), lt.to_string()]);
        }
        if let Some(refund_pk) = refund_compressed_pubkey_hex {
            let _ = extract_xonly_from_compressed_sec1(&refund_pk)?;
            tags.push(vec!["refund".to_string(), refund_pk.to_ascii_lowercase()]);
        }

        let data = Self {
            nonce: nonce_hex,
            data: primary_compressed_pubkey_hex.to_ascii_lowercase(),
            tags,
        };
        data.validate_strict()?;
        Ok(data)
    }

    /// Validates all `NUT-10` / `NUT-11` structural rules, rejecting key-only tags or empty strings.
    pub fn validate_strict(&self) -> Result<(), CashuAdsError> {
        if self.nonce.trim().is_empty() {
            return Err(CashuAdsError::MalformedNut10Secret(
                "empty NUT-10 nonce".to_string(),
            ));
        }
        let primary_x = extract_xonly_from_compressed_sec1(&self.data)?;
        let mut primary_pathway_xkeys = vec![primary_x];
        let mut refund_pathway_xkeys = Vec::new();

        for tag in &self.tags {
            if tag.len() < 2 {
                return Err(CashuAdsError::MalformedNut10Secret(
                    "NUT-11 spending-condition tag must contain key and >= 1 value".to_string(),
                ));
            }
            if tag.iter().any(|s| s.trim().is_empty()) {
                return Err(CashuAdsError::MalformedNut10Secret(
                    "NUT-10 tag elements must be non-empty strings".to_string(),
                ));
            }
            match tag[0].as_str() {
                "sigflag" => {
                    let _ = Nut11SigFlag::parse_strict(&tag[1])?;
                }
                "locktime" => {
                    let parsed: i64 = tag[1].parse().map_err(|_| {
                        CashuAdsError::MalformedNut10Secret("invalid locktime integer".to_string())
                    })?;
                    if parsed <= 0 {
                        return Err(CashuAdsError::MalformedNut10Secret(
                            "locktime must be > 0".to_string(),
                        ));
                    }
                }
                "pubkeys" => {
                    for pk_hex in &tag[1..] {
                        let x = extract_xonly_from_compressed_sec1(pk_hex)?;
                        if primary_pathway_xkeys.contains(&x) {
                            return Err(CashuAdsError::MalformedNut10Secret(
                                "duplicate x-only pubkey in primary P2PK pathway".to_string(),
                            ));
                        }
                        primary_pathway_xkeys.push(x);
                    }
                }
                "refund" => {
                    for pk_hex in &tag[1..] {
                        let x = extract_xonly_from_compressed_sec1(pk_hex)?;
                        if refund_pathway_xkeys.contains(&x) {
                            return Err(CashuAdsError::MalformedNut10Secret(
                                "duplicate x-only pubkey in refund P2PK pathway".to_string(),
                            ));
                        }
                        refund_pathway_xkeys.push(x);
                    }
                }
                "n_sigs" => {
                    let n: usize = tag[1].parse().map_err(|_| {
                        CashuAdsError::MalformedNut10Secret("invalid n_sigs integer".to_string())
                    })?;
                    if n == 0 {
                        return Err(CashuAdsError::MalformedNut10Secret(
                            "n_sigs must be >= 1".to_string(),
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Encodes into the unescaped `NUT-10` JSON tuple string `["P2PK",{...}]`.
    pub fn to_unescaped_secret_string(&self) -> Result<String, CashuAdsError> {
        self.validate_strict()?;
        serde_json::to_string(&("P2PK", self))
            .map_err(|e| CashuAdsError::MalformedNut10Secret(e.to_string()))
    }

    /// Parses and validates a `Proof.secret` string as a `NUT-10` `P2PK` spending condition.
    pub fn from_unescaped_secret_string(secret_str: &str) -> Result<Self, CashuAdsError> {
        let tuple: (String, Nut10SecretData) = serde_json::from_str(secret_str)
            .map_err(|e| CashuAdsError::MalformedNut10Secret(e.to_string()))?;
        if tuple.0 != "P2PK" {
            return Err(CashuAdsError::MalformedNut10Secret(format!(
                "expected NUT-10 kind 'P2PK', got '{}'",
                tuple.0
            )));
        }
        tuple.1.validate_strict()?;
        Ok(tuple.1)
    }

    pub fn sig_flag(&self) -> Result<Nut11SigFlag, CashuAdsError> {
        for tag in &self.tags {
            if tag.first().map(String::as_str) == Some("sigflag") {
                if let Some(v) = tag.get(1) {
                    return Nut11SigFlag::parse_strict(v);
                }
            }
        }
        Ok(Nut11SigFlag::SigInputs)
    }

    pub fn locktime_utc(&self) -> Option<i64> {
        self.tags
            .iter()
            .find(|t| t.first().map(String::as_str) == Some("locktime"))
            .and_then(|t| t.get(1))
            .and_then(|v| v.parse::<i64>().ok())
    }

    pub fn allowed_primary_xonly_pubkeys(&self) -> Result<Vec<[u8; 32]>, CashuAdsError> {
        let mut out = vec![extract_xonly_from_compressed_sec1(&self.data)?];
        for tag in &self.tags {
            if tag.first().map(String::as_str) == Some("pubkeys") {
                for pk in &tag[1..] {
                    out.push(extract_xonly_from_compressed_sec1(pk)?);
                }
            }
        }
        Ok(out)
    }

    pub fn n_sigs(&self) -> Result<usize, CashuAdsError> {
        for tag in &self.tags {
            if tag.first().map(String::as_str) == Some("n_sigs") {
                let raw = tag.get(1).ok_or_else(|| {
                    CashuAdsError::MalformedNut10Secret("missing n_sigs value".to_string())
                })?;
                let n: usize = raw.parse().map_err(|_| {
                    CashuAdsError::MalformedNut10Secret("invalid n_sigs integer".to_string())
                })?;
                if n == 0 {
                    return Err(CashuAdsError::MalformedNut10Secret(
                        "n_sigs must be >= 1".to_string(),
                    ));
                }
                return Ok(n);
            }
        }
        Ok(1)
    }

    pub fn allowed_refund_xonly_pubkeys(&self) -> Result<Vec<[u8; 32]>, CashuAdsError> {
        let mut out = Vec::new();
        for tag in &self.tags {
            if tag.first().map(String::as_str) == Some("refund") {
                for pk in &tag[1..] {
                    out.push(extract_xonly_from_compressed_sec1(pk)?);
                }
            }
        }
        Ok(out)
    }
}

/// `NUT-11` P2PK witness structure serialized as JSON inside `CashuProof.witness`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pkWitness {
    pub signatures: Vec<String>,
}

/// Standard `NUT-00` / `NUT-11` Cashu ecash proof carried in `NIP-60` (`kind: 7375`)
/// and `NIP-61` (`kind: 9321`) Nutzaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashuProof {
    /// Mint keyset identifier (`id`).
    pub id: String,
    pub amount: u64,
    /// Unescaped `NUT-10` JSON string `["P2PK", {...}]` (or random string for plain NUT-00 tokens).
    pub secret: String,
    /// Mint unblinded signature point `C` (33-byte compressed SEC1 hex).
    #[serde(rename = "C")]
    pub c_point_sec1_hex: String,
    /// Optional serialized `P2pkWitness` JSON string (or structured witness object).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<String>,
}

impl CashuProof {
    /// Deterministic SHA-256 digest of `self.secret` used for local double-spend prevention.
    pub fn secret_sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(self.secret.as_bytes()))
    }
}

/// Extracts the 32-byte lowercase x-coordinate from a 33-byte compressed SEC1 public key
/// (`02` or `03` prefix ignored per `NUT-11` Schnorr comparison specification).
pub fn extract_xonly_from_compressed_sec1(sec1_hex: &str) -> Result<[u8; 32], CashuAdsError> {
    let bytes =
        hex::decode(sec1_hex).map_err(|e| CashuAdsError::MalformedNut10Secret(e.to_string()))?;
    if bytes.len() != 33 {
        return Err(CashuAdsError::MalformedNut10Secret(
            "NUT-11 public key must be 33-byte compressed SEC1 hex".to_string(),
        ));
    }
    let ep = Sec1Point::from_bytes(&bytes)
        .map_err(|e| CashuAdsError::MalformedNut10Secret(e.to_string()))?;
    let is_on_curve = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep)).is_some();
    if !is_on_curve {
        return Err(CashuAdsError::MalformedNut10Secret(
            "SEC1 public key is not on secp256k1 curve".to_string(),
        ));
    }
    let mut xonly = [0_u8; 32];
    xonly.copy_from_slice(&bytes[1..33]);
    Ok(xonly)
}

/// Converts a 32-byte `secp256k1` secret key scalar into its 33-byte compressed SEC1 public key hex.
pub fn secret_to_compressed_sec1_hex(secret_32: &[u8; 32]) -> Result<String, CashuAdsError> {
    let sk = SecretKey::from_slice(secret_32)
        .map_err(|e| CashuAdsError::MalformedNut10Secret(e.to_string()))?;
    Ok(hex::encode(sk.public_key().to_sec1_point(true).as_bytes()))
}

/// Signs a single `SIG_INPUTS` `CashuProof` per `NUT-11`:
/// computes `msg_hash = SHA256(proof.secret.as_bytes())`, signs raw 32-byte digest via BIP-340
/// Schnorr, and populates `proof.witness` with `{"signatures":["<hex64>"]}`.
pub fn sign_nut11_p2pk_proof(
    proof: &mut CashuProof,
    unlock_secret_32: &[u8; 32],
) -> Result<(), CashuAdsError> {
    let parsed = Nut10SecretData::from_unescaped_secret_string(&proof.secret)?;
    if parsed.sig_flag()? == Nut11SigFlag::SigAll {
        return Err(CashuAdsError::SigAllConstraintViolation(
            "proof requires SIG_ALL transaction-wide signature via sign_nut11_sig_all_swap"
                .to_string(),
        ));
    }
    let sk = SigningKey::from_slice(unlock_secret_32)
        .map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;
    let digest: [u8; 32] = Sha256::digest(proof.secret.as_bytes()).into();
    let mut aux = [0_u8; 32];
    let _ = getrandom::fill(&mut aux);
    let sig: Signature = sk.sign_raw(&digest, &aux)
        .map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;

    let mut sigs = match &proof.witness {
        Some(existing_json) => {
            let w: P2pkWitness = serde_json::from_str(existing_json)
                .map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;
            w.signatures
        }
        None => Vec::new(),
    };
    sigs.push(hex::encode(sig.to_bytes()));

    let witness_json = serde_json::to_string(&P2pkWitness { signatures: sigs })
        .map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;
    proof.witness = Some(witness_json);
    Ok(())
}

/// Verifies a `SIG_INPUTS` `CashuProof` `NUT-11` P2PK witness at `now_utc`:
/// - Before `locktime` (or if no `locktime`), requires a valid signature from `primary`/`pubkeys`.
/// - After `locktime`:
///   - if `refund` keys exist, accepts a valid signature from EITHER `primary` OR `refund`;
///   - if NO `refund` keys exist on an expired `locktime`, anyone-can-spend per `NUT-11`.
pub fn verify_nut11_p2pk_proof(proof: &CashuProof, now_utc: i64) -> Result<(), CashuAdsError> {
    let parsed = Nut10SecretData::from_unescaped_secret_string(&proof.secret)?;
    if parsed.sig_flag()? == Nut11SigFlag::SigAll {
        return Err(CashuAdsError::SigAllConstraintViolation(
            "SIG_ALL proof must be verified with verify_nut11_sig_all_swap".to_string(),
        ));
    }

    let locktime_expired = parsed
        .locktime_utc()
        .is_some_and(|lt| now_utc >= lt);
    let refund_xkeys = parsed.allowed_refund_xonly_pubkeys()?;

    // NUT-11 rule: if locktime has passed and no refund pubkey tag is present, proof becomes anyone-can-spend
    if locktime_expired && refund_xkeys.is_empty() {
        return Ok(());
    }

    let witness_str = proof
        .witness
        .as_ref()
        .ok_or_else(|| CashuAdsError::InvalidP2pkWitness("missing P2PK witness".to_string()))?;
    let witness: P2pkWitness = parse_witness_str_or_obj(witness_str)?;
    if witness.signatures.is_empty() {
        return Err(CashuAdsError::InvalidP2pkWitness(
            "empty signatures array in P2PK witness".to_string(),
        ));
    }

    let primary_xkeys = parsed.allowed_primary_xonly_pubkeys()?;
    let required_sigs = parsed.n_sigs()?;
    let digest: [u8; 32] = Sha256::digest(proof.secret.as_bytes()).into();
    let mut matched_primary: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    let mut matched_refund: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    for sig_hex in &witness.signatures {
        let sig_bytes =
            hex::decode(sig_hex).map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;
        let Ok(sig) = Signature::try_from(sig_bytes.as_slice()) else {
            continue;
        };
        for xk in &primary_xkeys {
            if let Ok(vk) = VerifyingKey::from_slice(xk) {
                if vk.verify_raw(&digest, &sig).is_ok() {
                    matched_primary.insert(*xk);
                }
            }
        }
        if locktime_expired {
            for rx in &refund_xkeys {
                if let Ok(vk) = VerifyingKey::from_slice(rx) {
                    if vk.verify_raw(&digest, &sig).is_ok() {
                        matched_refund.insert(*rx);
                    }
                }
            }
        }
    }
    if matched_primary.len() >= required_sigs || (locktime_expired && !matched_refund.is_empty()) {
        return Ok(());
    }

    Err(CashuAdsError::InvalidP2pkWitness(format!(
        "insufficient distinct P2PK signatures (got {} primary, need {})",
        matched_primary.len(),
        required_sigs
    )))
}

fn parse_witness_str_or_obj(raw: &str) -> Result<P2pkWitness, CashuAdsError> {
    if let Ok(w) = serde_json::from_str::<P2pkWitness>(raw) {
        return Ok(w);
    }
    if let Ok(Value::String(inner)) = serde_json::from_str::<Value>(raw) {
        return serde_json::from_str::<P2pkWitness>(&inner)
            .map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()));
    }
    Err(CashuAdsError::InvalidP2pkWitness(
        "invalid P2PKWitness JSON".to_string(),
    ))
}

fn build_sig_all_swap_digest(
    inputs: &[CashuProof],
    outputs_amount_and_b_hex: &[(u64, String)],
) -> Result<[u8; 32], CashuAdsError> {
    if inputs.is_empty() {
        return Err(CashuAdsError::SigAllConstraintViolation(
            "SIG_ALL swap requires at least one input".to_string(),
        ));
    }
    let first = Nut10SecretData::from_unescaped_secret_string(&inputs[0].secret)?;
    if first.sig_flag()? != Nut11SigFlag::SigAll {
        return Err(CashuAdsError::SigAllConstraintViolation(
            "first input does not carry SIG_ALL".to_string(),
        ));
    }

    for inp in &inputs[1..] {
        let cur = Nut10SecretData::from_unescaped_secret_string(&inp.secret)?;
        if cur.sig_flag()? != Nut11SigFlag::SigAll
            || cur.data != first.data
            || cur.tags != first.tags
        {
            return Err(CashuAdsError::SigAllConstraintViolation(
                "all SIG_ALL swap inputs must share identical P2PK data and tags".to_string(),
            ));
        }
    }

    // NUT-11 swap concatenation: secret_0 || C_0 || ... || secret_n || C_n || amount_0 || B_0 || ...
    let mut concat = String::new();
    for inp in inputs {
        concat.push_str(&inp.secret);
        concat.push_str(&inp.c_point_sec1_hex);
    }
    for (amt, b_hex) in outputs_amount_and_b_hex {
        concat.push_str(&amt.to_string());
        concat.push_str(b_hex);
    }
    Ok(Sha256::digest(concat.as_bytes()).into())
}

/// Signs a `NUT-11` `SIG_ALL` multi-input swap transaction, attaching the aggregated witness
/// to `inputs[0].witness`.
pub fn sign_nut11_sig_all_swap(
    inputs: &mut [CashuProof],
    outputs_amount_and_b_hex: &[(u64, String)],
    unlock_secret_32: &[u8; 32],
) -> Result<(), CashuAdsError> {
    let digest = build_sig_all_swap_digest(inputs, outputs_amount_and_b_hex)?;
    let sk = SigningKey::from_slice(unlock_secret_32)
        .map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;
    let mut aux = [0_u8; 32];
    let _ = getrandom::fill(&mut aux);
    let sig: Signature = sk
        .sign_raw(&digest, &aux)
        .map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;

    let witness_json = serde_json::to_string(&P2pkWitness {
        signatures: vec![hex::encode(sig.to_bytes())],
    })
    .map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;
    inputs[0].witness = Some(witness_json);
    Ok(())
}

/// Verifies a `NUT-11` `SIG_ALL` swap transaction across all `inputs` and `outputs`,
/// enforcing `n_sigs`, `locktime`, and `refund` keys at `now_utc`.
pub fn verify_nut11_sig_all_swap_at(
    inputs: &[CashuProof],
    outputs_amount_and_b_hex: &[(u64, String)],
    now_utc: i64,
) -> Result<(), CashuAdsError> {
    let digest = build_sig_all_swap_digest(inputs, outputs_amount_and_b_hex)?;
    let parsed = Nut10SecretData::from_unescaped_secret_string(&inputs[0].secret)?;
    let locktime_expired = parsed.locktime_utc().is_some_and(|lt| now_utc >= lt);
    let refund_xkeys = parsed.allowed_refund_xonly_pubkeys()?;
    if locktime_expired && refund_xkeys.is_empty() {
        return Ok(());
    }
    let primary_xkeys = parsed.allowed_primary_xonly_pubkeys()?;
    let required_sigs = parsed.n_sigs()?;

    let witness_str = inputs[0]
        .witness
        .as_ref()
        .ok_or_else(|| CashuAdsError::InvalidP2pkWitness("missing SIG_ALL witness".to_string()))?;
    let witness = parse_witness_str_or_obj(witness_str)?;

    let mut matched_primary: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    let mut matched_refund: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    for sig_hex in &witness.signatures {
        let sig_bytes =
            hex::decode(sig_hex).map_err(|e| CashuAdsError::InvalidP2pkWitness(e.to_string()))?;
        let Ok(sig) = Signature::try_from(sig_bytes.as_slice()) else {
            continue;
        };
        for xk in &primary_xkeys {
            if let Ok(vk) = VerifyingKey::from_slice(xk) {
                if vk.verify_raw(&digest, &sig).is_ok() {
                    matched_primary.insert(*xk);
                }
            }
        }
        if locktime_expired {
            for rx in &refund_xkeys {
                if let Ok(vk) = VerifyingKey::from_slice(rx) {
                    if vk.verify_raw(&digest, &sig).is_ok() {
                        matched_refund.insert(*rx);
                    }
                }
            }
        }
    }
    if matched_primary.len() >= required_sigs || (locktime_expired && !matched_refund.is_empty()) {
        return Ok(());
    }
    Err(CashuAdsError::InvalidP2pkWitness(
        "SIG_ALL swap signature did not verify".to_string(),
    ))
}

/// Verifies a `NUT-11` `SIG_ALL` swap transaction across all `inputs` and `outputs`.
pub fn verify_nut11_sig_all_swap(
    inputs: &[CashuProof],
    outputs_amount_and_b_hex: &[(u64, String)],
) -> Result<(), CashuAdsError> {
    verify_nut11_sig_all_swap_at(inputs, outputs_amount_and_b_hex, 0)
}
