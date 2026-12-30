use crate::errors::MediaBlossomError;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use civic_dedup_media::c2pa_claim::OpenTimestampsAnchorDraft;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Official 31-byte OpenTimestamps `.ots` binary file header magic (`v0x01`).
pub const OTS_MAGIC_HEADER: &[u8; 31] =
    b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";

const OTS_VERSION_BYTE: u8 = 0x01;
const OP_SHA256: u8 = 0x08;
const OP_APPEND: u8 = 0xF0;
const OP_PREPEND: u8 = 0xF1;
const ATTESTATION_BITCOIN_MERKLE_TAG: &[u8; 8] = b"\x05\x88\x96\x0d\x73\xd7\x19\x01";

/// Deterministic commitment step inside an OpenTimestamps Merkle path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtsStepOp {
    Sha256,
    Append(Vec<u8>),
    Prepend(Vec<u8>),
}

/// Encodes a linear `.ots` binary proof starting from a 32-byte `initial_digest`
/// (computed as `SHA256(target_event_id_32 || media_blossom_sha256_32)`), applying
/// `steps` (`Append`/`Prepend`/`Sha256`) up to a 32-byte Bitcoin block Merkle root
/// at `bitcoin_block_height`.
pub fn build_ots_binary_proof(
    initial_digest: &[u8; 32],
    steps: &[OtsStepOp],
    bitcoin_block_height: u32,
) -> Result<(Vec<u8>, [u8; 32]), MediaBlossomError> {
    let mut current = initial_digest.to_vec();
    let mut raw = Vec::with_capacity(128 + steps.len() * 36);

    raw.extend_from_slice(OTS_MAGIC_HEADER);
    raw.push(OTS_VERSION_BYTE);
    raw.push(OP_SHA256);
    raw.extend_from_slice(initial_digest);

    for step in steps {
        match step {
            OtsStepOp::Sha256 => {
                raw.push(OP_SHA256);
                current = Sha256::digest(&current).to_vec();
            }
            OtsStepOp::Append(suffix) => {
                if suffix.is_empty() || suffix.len() > 64 {
                    return Err(MediaBlossomError::InvalidOpenTimestampsProof(
                        "OpAppend operand must be 1..=64 bytes".to_string(),
                    ));
                }
                raw.push(OP_APPEND);
                raw.push(suffix.len() as u8);
                raw.extend_from_slice(suffix);
                current.extend_from_slice(suffix);
            }
            OtsStepOp::Prepend(prefix) => {
                if prefix.is_empty() || prefix.len() > 64 {
                    return Err(MediaBlossomError::InvalidOpenTimestampsProof(
                        "OpPrepend operand must be 1..=64 bytes".to_string(),
                    ));
                }
                raw.push(OP_PREPEND);
                raw.push(prefix.len() as u8);
                raw.extend_from_slice(prefix);
                let mut next = Vec::with_capacity(prefix.len() + current.len());
                next.extend_from_slice(prefix);
                next.extend_from_slice(&current);
                current = next;
            }
        }
    }

    if current.len() != 32 {
        return Err(MediaBlossomError::InvalidOpenTimestampsProof(
            "final OpenTimestamps commitment state must be a 32-byte Bitcoin Merkle root"
                .to_string(),
        ));
    }

    let mut derived_merkle_root = [0_u8; 32];
    derived_merkle_root.copy_from_slice(&current);

    // Append Bitcoin Block Header Attestation record (`tag_8 || block_height_be4`)
    raw.extend_from_slice(ATTESTATION_BITCOIN_MERKLE_TAG);
    raw.extend_from_slice(&bitcoin_block_height.to_be_bytes());

    Ok((raw, derived_merkle_root))
}

/// Parses and executes a binary `.ots` proof against `expected_initial_digest` and verifies
/// that the resulting 32-byte digest matches `expected_bitcoin_merkle_root`, returning
/// the attested `bitcoin_block_height`.
pub fn verify_ots_binary_proof(
    ots_bytes: &[u8],
    expected_initial_digest: &[u8; 32],
    expected_bitcoin_merkle_root: &[u8; 32],
) -> Result<u32, MediaBlossomError> {
    // 31 magic + 1 ver + 1 hash_op + 32 digest + 12 attestation = 77 bytes minimum
    if ots_bytes.len() < 77 || &ots_bytes[0..31] != OTS_MAGIC_HEADER {
        return Err(MediaBlossomError::InvalidOpenTimestampsProof(
            "missing OpenTimestamps magic header".to_string(),
        ));
    }
    if ots_bytes[31] != OTS_VERSION_BYTE || ots_bytes[32] != OP_SHA256 {
        return Err(MediaBlossomError::InvalidOpenTimestampsProof(
            "unsupported OTS proof version or initial hash algorithm".to_string(),
        ));
    }
    if !bool::from(ots_bytes[33..65].ct_eq(expected_initial_digest)) {
        return Err(MediaBlossomError::InvalidOpenTimestampsProof(
            "OTS proof initial digest does not match civic evidence commitment".to_string(),
        ));
    }

    let mut current = ots_bytes[33..65].to_vec();
    let mut pos = 65_usize;

    while pos < ots_bytes.len() {
        // Check for 8-byte Bitcoin block header attestation tag
        if pos + 12 == ots_bytes.len()
            && &ots_bytes[pos..pos + 8] == ATTESTATION_BITCOIN_MERKLE_TAG
        {
            let height = u32::from_be_bytes([
                ots_bytes[pos + 8],
                ots_bytes[pos + 9],
                ots_bytes[pos + 10],
                ots_bytes[pos + 11],
            ]);
            if current.len() != 32 || !bool::from(current.ct_eq(expected_bitcoin_merkle_root)) {
                return Err(MediaBlossomError::InvalidOpenTimestampsProof(
                    "computed OTS root does not match Bitcoin block header Merkle root".to_string(),
                ));
            }
            return Ok(height);
        }

        let op = ots_bytes[pos];
        pos += 1;
        match op {
            OP_SHA256 => {
                current = Sha256::digest(&current).to_vec();
            }
            OP_APPEND => {
                if pos >= ots_bytes.len() {
                    return Err(MediaBlossomError::InvalidOpenTimestampsProof(
                        "truncated OpAppend length".to_string(),
                    ));
                }
                let len = ots_bytes[pos] as usize;
                pos += 1;
                if len == 0 || len > 64 || pos + len > ots_bytes.len() {
                    return Err(MediaBlossomError::InvalidOpenTimestampsProof(
                        "invalid OpAppend operand".to_string(),
                    ));
                }
                current.extend_from_slice(&ots_bytes[pos..pos + len]);
                pos += len;
            }
            OP_PREPEND => {
                if pos >= ots_bytes.len() {
                    return Err(MediaBlossomError::InvalidOpenTimestampsProof(
                        "truncated OpPrepend length".to_string(),
                    ));
                }
                let len = ots_bytes[pos] as usize;
                pos += 1;
                if len == 0 || len > 64 || pos + len > ots_bytes.len() {
                    return Err(MediaBlossomError::InvalidOpenTimestampsProof(
                        "invalid OpPrepend operand".to_string(),
                    ));
                }
                let mut next = Vec::with_capacity(len + current.len());
                next.extend_from_slice(&ots_bytes[pos..pos + len]);
                next.extend_from_slice(&current);
                current = next;
                pos += len;
            }
            other => {
                return Err(MediaBlossomError::InvalidOpenTimestampsProof(format!(
                    "unrecognized OTS opcode 0x{other:02x}"
                )));
            }
        }
    }

    Err(MediaBlossomError::InvalidOpenTimestampsProof(
        "missing Bitcoin block header attestation terminal".to_string(),
    ))
}

/// Computes the canonical 32-byte `NIP-03` (`kind: 1040`) civic evidence anchor digest
/// `SHA256(event_id_bytes_32 || media_blossom_sha256_bytes_32)` and verifies the Base64
/// `.ots` proof inside `OpenTimestampsAnchorDraft` against a known Bitcoin block Merkle root.
pub fn verify_nip03_ots_anchor(
    draft: &OpenTimestampsAnchorDraft,
    known_bitcoin_merkle_root: &[u8; 32],
) -> Result<u32, MediaBlossomError> {
    let ev_bytes = hex::decode(&draft.target_event_id_hex)
        .map_err(|e| MediaBlossomError::InvalidOpenTimestampsProof(e.to_string()))?;
    let media_bytes = hex::decode(&draft.media_blossom_sha256_hex)
        .map_err(|e| MediaBlossomError::InvalidOpenTimestampsProof(e.to_string()))?;
    if ev_bytes.len() != 32 || media_bytes.len() != 32 {
        return Err(MediaBlossomError::InvalidOpenTimestampsProof(
            "event_id and media_blossom_sha256 must be 32-byte hex digests".to_string(),
        ));
    }

    let mut h = Sha256::new();
    h.update(&ev_bytes);
    h.update(&media_bytes);
    let initial_digest: [u8; 32] = h.finalize().into();

    let ots_bytes = STANDARD
        .decode(&draft.ots_proof_base64)
        .map_err(|e| MediaBlossomError::InvalidOpenTimestampsProof(e.to_string()))?;
    verify_ots_binary_proof(&ots_bytes, &initial_digest, known_bitcoin_merkle_root)
}
