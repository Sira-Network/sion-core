use crate::errors::FrostrCryptoError;
use crate::frost_bip340::{
    frost_round1_commit, frost_round2_sign, KeySharePackage, NonceCommitment,
    PartialSignatureShare, SigningNoncePair, SigningPackage,
};
use crate::zk_login_verifier::{
    verify_zklogin_proof, OidcProviderConfig, OidcPublicJwkRecord, ZkLoginStatementProof,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use civic_types::kinds::CivicEventKind;
use hkdf::Hkdf;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::{AffinePoint, PublicKey, Sec1Point, SecretKey};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;

const NIP46_GUARDIAN_AAD: &[u8] = b"CIVICv2-NIP46-KIND24133-AEAD";
const MAX_RPC_CLOCK_SKEW_SECS: i64 = 300;

/// Blinded `NIP-46` (`kind: 24133`) RPC methods served by opted-in Citizen Guardian phones.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum GuardianRpcRequest {
    /// Round-1 request: verifies `zkLogin` proof and returns a fresh FROST `NonceCommitment`.
    RequestRound1Commitment {
        request_id: String,
        sent_at_utc: i64,
        zk_login_proof: ZkLoginStatementProof,
    },
    /// Round-2 request: consumes `session_token` from Round 1 and co-signs `signing_package`.
    RequestRound2PartialSig {
        request_id: String,
        sent_at_utc: i64,
        session_token: String,
        zk_login_proof: ZkLoginStatementProof,
        signing_package: SigningPackage,
    },
}

/// Encrypted `NIP-46` (`kind: 24133`) RPC response from a Citizen Guardian phone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuardianRpcResponse {
    Round1Ready {
        request_id: String,
        session_token: String,
        commitment: NonceCommitment,
    },
    Round2Signed {
        request_id: String,
        partial_signature: PartialSignatureShare,
    },
    Rejected {
        request_id: String,
        reason: String,
    },
}

/// `NIP-44`-style ECDH (`secp256k1` Diffie-Hellman + HKDF-SHA256 + ChaCha20-Poly1305)
/// encrypted transport payload carried inside Nostr `kind: 24133` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianEncryptedEnvelope {
    pub sender_compressed_pubkey_hex: String,
    pub recipient_compressed_pubkey_hex: String,
    pub nonce_12: [u8; 12],
    pub ciphertext_base64: String,
}

const MAX_BLINDED_SHARES: usize = 10_000;
const MAX_PENDING_NONCES: usize = 4_096;
const MAX_CONSUMED_REQ_IDS: usize = 16_384;
const MAX_CONSUMED_ZK_PROOFS: usize = 16_384;
const PENDING_NONCE_TTL_SECS: i64 = 300;

fn nip46_envelope_aad(sender_33: &[u8; 33], recipient_33: &[u8; 33]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(NIP46_GUARDIAN_AAD.len() + 66);
    aad.extend_from_slice(NIP46_GUARDIAN_AAD);
    aad.extend_from_slice(sender_33);
    aad.extend_from_slice(recipient_33);
    aad
}

fn derive_nip44_conversation_key(
    local_sk: &SecretKey,
    remote_compressed_sec1: &[u8],
    sender_33: &[u8; 33],
    recipient_33: &[u8; 33],
) -> Result<[u8; 32], FrostrCryptoError> {
    let ep = Sec1Point::from_bytes(remote_compressed_sec1)
        .map_err(|e| FrostrCryptoError::Nip46EnvelopeError(e.to_string()))?;
    let remote_affine = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep))
        .ok_or_else(|| {
            FrostrCryptoError::Nip46EnvelopeError("invalid remote secp256k1 pubkey".to_string())
        })?;
    let remote_pk = PublicKey::from_affine(remote_affine)
        .map_err(|e| FrostrCryptoError::Nip46EnvelopeError(e.to_string()))?;

    let shared = k256::ecdh::diffie_hellman(local_sk.to_nonzero_scalar(), remote_pk.as_affine());
    let hk = Hkdf::<Sha256>::new(Some(b"nip44-v2-civic-guardian"), shared.raw_secret_bytes());
    let mut info = Vec::with_capacity(34 + 66);
    info.extend_from_slice(b"chacha20-poly1305-conversation-key");
    info.extend_from_slice(sender_33);
    info.extend_from_slice(recipient_33);
    let mut aead_key = [0_u8; 32];
    hk.expand(&info, &mut aead_key)
        .map_err(|_| FrostrCryptoError::Nip46EnvelopeError("HKDF expand failed".to_string()))?;
    Ok(aead_key)
}

impl GuardianEncryptedEnvelope {
    pub const KIND: CivicEventKind = CivicEventKind::NostrConnectRpc;

    /// Seals any serializable RPC request/response between `sender_sk` and `recipient_sec1_33`.
    pub fn seal_json<T: Serialize>(
        sender_sk: &SecretKey,
        recipient_sec1_33: &[u8; 33],
        payload: &T,
    ) -> Result<Self, FrostrCryptoError> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use zeroize::Zeroize;

        let sender_ep = sender_sk.public_key().to_sec1_point(true);
        let mut sender_33 = [0_u8; 33];
        sender_33.copy_from_slice(sender_ep.as_bytes());

        let mut aead_key = derive_nip44_conversation_key(
            sender_sk,
            recipient_sec1_33,
            &sender_33,
            recipient_sec1_33,
        )?;
        let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
        aead_key.zeroize();
        let mut nonce_12 = [0_u8; 12];
        getrandom::fill(&mut nonce_12)
            .map_err(|e| FrostrCryptoError::Nip46EnvelopeError(e.to_string()))?;

        let mut plaintext = serde_json::to_vec(payload)
            .map_err(|e| FrostrCryptoError::Nip46EnvelopeError(e.to_string()))?;
        let aad = nip46_envelope_aad(&sender_33, recipient_sec1_33);
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce_12),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| FrostrCryptoError::Nip46EnvelopeError("AEAD encrypt failed".to_string()));
        plaintext.zeroize();
        let ct = ct?;

        Ok(Self {
            sender_compressed_pubkey_hex: hex::encode(sender_33),
            recipient_compressed_pubkey_hex: hex::encode(recipient_sec1_33),
            nonce_12,
            ciphertext_base64: STANDARD.encode(ct),
        })
    }

    /// Decrypts and deserializes an encrypted `kind: 24133` RPC message using `recipient_sk`.
    pub fn open_json<T: for<'de> Deserialize<'de>>(
        &self,
        recipient_sk: &SecretKey,
    ) -> Result<([u8; 33], T), FrostrCryptoError> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use subtle::ConstantTimeEq;
        use zeroize::Zeroize;

        let sender_bytes = hex::decode(&self.sender_compressed_pubkey_hex)
            .map_err(|e| FrostrCryptoError::Nip46EnvelopeError(e.to_string()))?;
        if sender_bytes.len() != 33 {
            return Err(FrostrCryptoError::Nip46EnvelopeError(
                "expected 33-byte compressed sender pubkey".to_string(),
            ));
        }
        let mut sender_33 = [0_u8; 33];
        sender_33.copy_from_slice(&sender_bytes);

        let local_rec_ep = recipient_sk.public_key().to_sec1_point(true);
        let mut recipient_33 = [0_u8; 33];
        recipient_33.copy_from_slice(local_rec_ep.as_bytes());
        let claimed_rec = hex::decode(&self.recipient_compressed_pubkey_hex)
            .map_err(|e| FrostrCryptoError::Nip46EnvelopeError(e.to_string()))?;
        if claimed_rec.len() != 33 || !bool::from(claimed_rec.as_slice().ct_eq(&recipient_33)) {
            return Err(FrostrCryptoError::Nip46EnvelopeError(
                "envelope recipient pubkey mismatch".to_string(),
            ));
        }

        let mut aead_key = derive_nip44_conversation_key(
            recipient_sk,
            &sender_33,
            &sender_33,
            &recipient_33,
        )?;
        let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
        aead_key.zeroize();
        let ct = STANDARD
            .decode(&self.ciphertext_base64)
            .map_err(|e| FrostrCryptoError::Nip46EnvelopeError(e.to_string()))?;
        let aad = nip46_envelope_aad(&sender_33, &recipient_33);

        let mut pt = cipher
            .decrypt(
                &Nonce::from(self.nonce_12),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| FrostrCryptoError::Nip46EnvelopeError("AEAD decrypt failed".to_string()))?;

        let parsed: T = serde_json::from_slice(&pt)
            .map_err(|e| FrostrCryptoError::Nip46EnvelopeError(e.to_string()))?;
        pt.zeroize();
        Ok((sender_33, parsed))
    }
}

/// Stateful Citizen Guardian Co-Signer service hosted on an opted-in flagship smartphone
/// (`NodeRole::FROSTR_GUARDIAN`).
///
/// Stores ONLY blinded `(zk_identity_commitment -> KeySharePackage)` records—never OAuth emails,
/// never real names, and never more than 1 sub-share of Virtual Share #3.
#[derive(Debug)]
pub struct GuardianRpcNode {
    transport_sk: SecretKey,
    blinded_shares: HashMap<[u8; 32], KeySharePackage>,
    pending_nonces: HashMap<String, ([u8; 32], SigningNoncePair, i64)>,
    consumed_request_ids: std::collections::BTreeMap<String, i64>,
    consumed_zklogin_proofs: std::collections::BTreeMap<[u8; 32], i64>,
    trusted_providers: HashMap<String, OidcProviderConfig>,
    pinned_jwks: Vec<OidcPublicJwkRecord>,
}

impl GuardianRpcNode {
    pub fn new(
        transport_sk: SecretKey,
        trusted_providers: HashMap<String, OidcProviderConfig>,
        pinned_jwks: Vec<OidcPublicJwkRecord>,
    ) -> Self {
        Self {
            transport_sk,
            blinded_shares: HashMap::new(),
            pending_nonces: HashMap::new(),
            consumed_request_ids: std::collections::BTreeMap::new(),
            consumed_zklogin_proofs: std::collections::BTreeMap::new(),
            trusted_providers,
            pinned_jwks,
        }
    }

    pub fn transport_pubkey_sec1(&self) -> Result<[u8; 33], FrostrCryptoError> {
        let ep = self.transport_sk.public_key().to_sec1_point(true);
        let b = ep.as_bytes();
        if b.len() != 33 {
            return Err(FrostrCryptoError::InvalidPointCommitment(
                "invalid guardian transport pubkey",
            ));
        }
        let mut out = [0_u8; 33];
        out.copy_from_slice(b);
        Ok(out)
    }

    /// Registers a blinded citizen guardian sub-share keyed solely by `zk_identity_commitment`.
    /// Refuses silent overwrite of existing commitments and enforces `MAX_BLINDED_SHARES`.
    pub fn enroll_blinded_share(
        &mut self,
        zk_identity_commitment: [u8; 32],
        guardian_share: KeySharePackage,
    ) -> Result<(), FrostrCryptoError> {
        if self.blinded_shares.contains_key(&zk_identity_commitment) {
            return Err(FrostrCryptoError::InvalidQuorum(
                "blinded share already enrolled for commitment".to_string(),
            ));
        }
        if self.blinded_shares.len() >= MAX_BLINDED_SHARES {
            return Err(FrostrCryptoError::InvalidQuorum(
                "guardian blinded share capacity reached".to_string(),
            ));
        }
        self.blinded_shares
            .insert(zk_identity_commitment, guardian_share);
        Ok(())
    }

    /// Processes an incoming encrypted `NIP-46` (`kind: 24133`) envelope and returns an
    /// encrypted response envelope addressed back to the requester's ephemeral transport key.
    pub fn handle_encrypted_rpc<R: CryptoRng>(
        &mut self,
        rng: &mut R,
        incoming: &GuardianEncryptedEnvelope,
        now_utc: i64,
    ) -> Result<GuardianEncryptedEnvelope, FrostrCryptoError> {
        let (sender_sec1_33, req): ([u8; 33], GuardianRpcRequest) =
            incoming.open_json(&self.transport_sk)?;
        // Bind zkLogin ephemeral_session_pubkey to the actual ECDH sender x-coordinate (`sender_sec1_33[1..33]`)
        let mut sender_xonly = [0_u8; 32];
        sender_xonly.copy_from_slice(&sender_sec1_33[1..33]);

        let resp = self.dispatch_request(rng, req, &sender_xonly, now_utc)?;
        GuardianEncryptedEnvelope::seal_json(&self.transport_sk, &sender_sec1_33, &resp)
    }

    fn prune_caches(&mut self, now_utc: i64) {
        self.pending_nonces.retain(|_, (_, _, exp)| *exp > now_utc);
        self.consumed_request_ids
            .retain(|_, seen_at| (now_utc - *seen_at).abs() <= MAX_RPC_CLOCK_SKEW_SECS);
        self.consumed_zklogin_proofs.retain(|_, exp| *exp >= now_utc);
    }

    fn check_freshness_only(
        &mut self,
        request_id: &str,
        sent_at_utc: i64,
        now_utc: i64,
    ) -> Result<(), FrostrCryptoError> {
        self.prune_caches(now_utc);
        if (now_utc - sent_at_utc).abs() > MAX_RPC_CLOCK_SKEW_SECS {
            return Err(FrostrCryptoError::RpcReplayOrExpired {
                req_utc: sent_at_utc,
                now_utc,
            });
        }
        if self.consumed_request_ids.contains_key(request_id) {
            return Err(FrostrCryptoError::RpcReplayOrExpired {
                req_utc: sent_at_utc,
                now_utc,
            });
        }
        Ok(())
    }

    fn commit_replay_guard(
        &mut self,
        request_id: String,
        sent_at_utc: i64,
        zk_key: [u8; 32],
        zk_exp: i64,
        now_utc: i64,
    ) -> Result<(), FrostrCryptoError> {
        if self.consumed_request_ids.len() >= MAX_CONSUMED_REQ_IDS
            || self.consumed_zklogin_proofs.len() >= MAX_CONSUMED_ZK_PROOFS
        {
            return Err(FrostrCryptoError::RpcReplayOrExpired {
                req_utc: sent_at_utc,
                now_utc,
            });
        }
        if self.consumed_zklogin_proofs.contains_key(&zk_key) {
            return Err(FrostrCryptoError::RpcReplayOrExpired {
                req_utc: sent_at_utc,
                now_utc,
            });
        }
        self.consumed_request_ids.insert(request_id, sent_at_utc);
        self.consumed_zklogin_proofs.insert(zk_key, zk_exp);
        Ok(())
    }

    fn zk_replay_key(
        id_commit: &[u8; 32],
        oidc_nonce_hash: &[u8; 32],
        step_tag: &[u8],
    ) -> [u8; 32] {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(b"CIVICv2-ZK-REPLAY|");
        h.update(id_commit);
        h.update(oidc_nonce_hash);
        h.update(step_tag);
        h.finalize().into()
    }

    fn dispatch_request<R: CryptoRng>(
        &mut self,
        rng: &mut R,
        req: GuardianRpcRequest,
        sender_xonly: &[u8; 32],
        now_utc: i64,
    ) -> Result<GuardianRpcResponse, FrostrCryptoError> {
        match req {
            GuardianRpcRequest::RequestRound1Commitment {
                request_id,
                sent_at_utc,
                zk_login_proof,
            } => {
                self.check_freshness_only(&request_id, sent_at_utc, now_utc)?;
                if self.pending_nonces.len() >= MAX_PENDING_NONCES {
                    return Err(FrostrCryptoError::InvalidQuorum(
                        "guardian pending nonce capacity reached".to_string(),
                    ));
                }
                let id_commit = zk_login_proof.public_inputs.zk_identity_commitment;
                let share = self.blinded_shares.get(&id_commit).ok_or_else(|| {
                    FrostrCryptoError::ZkLoginVerificationFailed(
                        "no blinded share enrolled for commitment".to_string(),
                    )
                })?;

                // Verify zkLogin BEFORE inserting into replay caches!
                verify_zklogin_proof(
                    &zk_login_proof,
                    &id_commit,
                    sender_xonly,
                    &self.trusted_providers,
                    &self.pinned_jwks,
                    now_utc,
                )?;
                let zk_key = Self::zk_replay_key(
                    &id_commit,
                    &zk_login_proof.public_inputs.expected_oidc_nonce_hash,
                    b"r1",
                );
                let (nonce_pair, commitment) = frost_round1_commit(rng, share)?;
                self.commit_replay_guard(
                    request_id.clone(),
                    sent_at_utc,
                    zk_key,
                    zk_login_proof.public_inputs.max_epoch_utc,
                    now_utc,
                )?;
                let mut tok_bytes = [0_u8; 16];
                rng.fill_bytes(&mut tok_bytes);
                let session_token = hex::encode(tok_bytes);
                self.pending_nonces.insert(
                    session_token.clone(),
                    (id_commit, nonce_pair, now_utc + PENDING_NONCE_TTL_SECS),
                );

                Ok(GuardianRpcResponse::Round1Ready {
                    request_id,
                    session_token,
                    commitment,
                })
            }
            GuardianRpcRequest::RequestRound2PartialSig {
                request_id,
                sent_at_utc,
                session_token,
                zk_login_proof,
                signing_package,
            } => {
                self.check_freshness_only(&request_id, sent_at_utc, now_utc)?;
                let (enrolled_commit, _, _) = self
                    .pending_nonces
                    .get(&session_token)
                    .ok_or_else(|| {
                        FrostrCryptoError::InvalidQuorum(
                            "unknown or already-used Round-1 session_token".to_string(),
                        )
                    })?;
                let enrolled_commit = *enrolled_commit;

                // Verify zkLogin BEFORE consuming nonce or inserting replay entries!
                verify_zklogin_proof(
                    &zk_login_proof,
                    &enrolled_commit,
                    sender_xonly,
                    &self.trusted_providers,
                    &self.pinned_jwks,
                    now_utc,
                )?;
                let zk_key = Self::zk_replay_key(
                    &enrolled_commit,
                    &zk_login_proof.public_inputs.expected_oidc_nonce_hash,
                    b"r2",
                );
                self.commit_replay_guard(
                    request_id.clone(),
                    sent_at_utc,
                    zk_key,
                    zk_login_proof.public_inputs.max_epoch_utc,
                    now_utc,
                )?;
                let (_, nonce_pair, _) = self
                    .pending_nonces
                    .remove(&session_token)
                    .ok_or_else(|| {
                        FrostrCryptoError::InvalidQuorum(
                            "unknown or already-used Round-1 session_token".to_string(),
                        )
                    })?;

                let share = self.blinded_shares.get(&enrolled_commit).ok_or_else(|| {
                    FrostrCryptoError::ZkLoginVerificationFailed(
                        "blinded share missing during Round 2".to_string(),
                    )
                })?;

                let partial_signature = frost_round2_sign(share, nonce_pair, &signing_package)?;
                Ok(GuardianRpcResponse::Round2Signed {
                    request_id,
                    partial_signature,
                })
            }
        }
    }
}
