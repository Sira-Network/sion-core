use crate::errors::LegalRtiError;
use civic_types::ads_cvm::canonicalize_jcs;
use civic_types::legal::LegalRegister;
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Individual legal-aid NGO / bar-association maintainer signature over a `kind: 30881` register.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainerSignature {
    pub maintainer_xonly_pubkey_hex: String,
    pub schnorr_sig_hex: String,
}

/// Multi-sig signed envelope wrapping `LegalRegister` (`kind: 30881`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedLegalRegisterEnvelope {
    pub register: LegalRegister,
    pub signatures: Vec<MaintainerSignature>,
}

fn legal_register_digest(register: &LegalRegister) -> Result<[u8; 32], LegalRtiError> {
    register.validate()?;
    let val = serde_json::to_value(register)
        .map_err(|e| LegalRtiError::SerializationError(e.to_string()))?;
    let jcs = canonicalize_jcs(&val)?;
    let mut h = Sha256::new();
    h.update(b"CIVICv2-LEGAL-REGISTER-30881|");
    h.update(jcs.as_bytes());
    Ok(h.finalize().into())
}

/// Produces a maintainer's BIP-340 Schnorr signature approving a `LegalRegister` revision.
pub fn sign_legal_register_approval(
    maintainer_sk: &SigningKey,
    register: &LegalRegister,
) -> Result<MaintainerSignature, LegalRtiError> {
    let digest = legal_register_digest(register)?;
    let sig: Signature = maintainer_sk.sign(&digest);
    let pk_bytes: [u8; 32] = maintainer_sk.verifying_key().to_bytes().into();
    Ok(MaintainerSignature {
        maintainer_xonly_pubkey_hex: hex::encode(pk_bytes),
        schnorr_sig_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verifies that `envelope.register` is valid and carries at least `min_quorum` distinct
/// valid BIP-340 signatures from `trusted_maintainer_pubkeys`.
pub fn verify_multisig_legal_register(
    envelope: &SignedLegalRegisterEnvelope,
    trusted_maintainer_pubkeys: &HashSet<String>,
    min_quorum: usize,
) -> Result<(), LegalRtiError> {
    let required = min_quorum.max(1);
    let digest = legal_register_digest(&envelope.register)?;
    let mut verified_signers = HashSet::new();

    for entry in &envelope.signatures {
        let norm_pk = entry.maintainer_xonly_pubkey_hex.to_ascii_lowercase();
        if !trusted_maintainer_pubkeys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&norm_pk))
        {
            continue;
        }
        if verified_signers.contains(&norm_pk) {
            continue;
        }

        let Ok(pk_bytes) = hex::decode(&norm_pk) else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_slice(pk_bytes.as_slice()) else {
            continue;
        };
        let Ok(sig_bytes) = hex::decode(&entry.schnorr_sig_hex) else {
            continue;
        };
        let Ok(sig) = Signature::try_from(sig_bytes.as_slice()) else {
            continue;
        };

        if vk.verify(&digest, &sig).is_ok() {
            verified_signers.insert(norm_pk);
        }
    }

    if verified_signers.len() < required {
        return Err(LegalRtiError::InsufficientMaintainerQuorum {
            required,
            valid: verified_signers.len(),
        });
    }
    Ok(())
}
