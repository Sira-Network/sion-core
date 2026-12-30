use crate::errors::MarmotMlsError;
use crate::key_package::{decode_sec1_pubkey, MarmotKeyPackagePrivate, MarmotKeyPackagePublic};
use crate::ratchet_tree::{EpochSecretSchedule, RatchetTreeState};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use civic_types::kinds::CivicEventKind;
use hkdf::Hkdf;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::Generate;
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use k256::{PublicKey, SecretKey};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

const WELCOME_AAD: &[u8] = b"CIVICv2-MARMOT-KIND444-WELCOME";
const COMMIT_SECRET_AAD: &[u8] = b"CIVICv2-MARMOT-KIND445-COMMIT-SECRET";
const APP_MSG_AAD_PREFIX: &[u8] = b"CIVICv2-MARMOT-KIND445-APP|";
const MAX_COMMIT_OPERATIONS: usize = 64;

/// Atomic roster/key operation inside an MLS Epoch Commit (`kind: 445`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MarmotCommitOperation {
    AddMember {
        key_package: MarmotKeyPackagePublic,
    },
    UpdateSelfLeafKey {
        leaf_index: u32,
        new_leaf_pubkey_sec1_hex: String,
    },
    RemoveMember {
        leaf_index: u32,
    },
}

/// Per-recipient HPKE ciphertext (`secp256k1` DHKEM + ChaCha20-Poly1305) delivering
/// the fresh 32-byte `commit_secret` only to non-evicted tree leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedLeafCommitSecret {
    pub recipient_leaf_index: u32,
    pub nonce_12: [u8; 12],
    pub ciphertext_hex: String,
}

/// Epoch-advancing Commit payload carried inside `MarmotGroupFrame::EpochCommit` (`kind: 445`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarmotCommitBundle {
    pub prior_epoch: u64,
    pub new_epoch: u64,
    pub committer_leaf_index: u32,
    pub ephemeral_kem_pubkey_sec1_hex: String,
    pub operations: Vec<MarmotCommitOperation>,
    pub encrypted_commit_secrets: BTreeMap<u32, EncryptedLeafCommitSecret>,
    pub confirmation_mac_hex: String,
    #[serde(default)]
    pub committer_sig_hex: String,
}

/// End-to-end encrypted whistleblower / council message (`kind: 445`).
/// Notice: sender leaf index & plaintext are encrypted inside `ciphertext_hex` under the
/// epoch's `application_secret`, while per-generation forward-secret keys protect the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarmotApplicationCiphertext {
    pub epoch: u64,
    pub sender_leaf_index: u32,
    pub generation: u32,
    pub ciphertext_hex: String,
    #[serde(default)]
    pub sender_sig_hex: String,
}

/// Wire payload carried inside Nostr `kind: 445` (`CivicEventKind::MarmotGroupEvent`)
/// tagged ONLY with `["h", blinded_epoch_routing_tag_hex]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame_kind", rename_all = "snake_case")]
pub enum MarmotGroupFrame {
    EpochCommit {
        blinded_h_tag: String,
        commit: MarmotCommitBundle,
    },
    ApplicationMessage {
        blinded_h_tag: String,
        app: MarmotApplicationCiphertext,
    },
}

impl MarmotGroupFrame {
    pub const KIND: CivicEventKind = CivicEventKind::MarmotGroupEvent;

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        let h_tag = match self {
            Self::EpochCommit { blinded_h_tag, .. }
            | Self::ApplicationMessage { blinded_h_tag, .. } => blinded_h_tag.clone(),
        };
        vec![vec!["h".to_string(), h_tag]]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WelcomeInnerSecretPayload {
    tree_snapshot: RatchetTreeState,
    joiner_secret: [u8; 32],
    assigned_leaf_index: u32,
    confirmation_mac: [u8; 32],
}

/// `kind: 444` Marmot Welcome Envelope encrypted to a new member's `kind: 443` `hpke_init_pubkey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarmotWelcomeEnvelope {
    pub target_key_package_id: String,
    pub ephemeral_kem_pubkey_sec1_hex: String,
    pub nonce_12: [u8; 12],
    pub ciphertext_hex: String,
}

impl MarmotWelcomeEnvelope {
    pub const KIND: CivicEventKind = CivicEventKind::MarmotWelcome;

    pub fn to_nostr_tags(&self, recipient_xonly_pubkey_hex: &str) -> Vec<Vec<String>> {
        vec![
            vec!["p".to_string(), recipient_xonly_pubkey_hex.to_string()],
            vec!["i".to_string(), self.target_key_package_id.clone()],
        ]
    }
}

fn commit_secret_aad(group_id: &str, new_epoch: u64, recipient_leaf_index: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(COMMIT_SECRET_AAD.len() + 17 + group_id.len());
    aad.extend_from_slice(COMMIT_SECRET_AAD);
    aad.push(b'|');
    aad.extend_from_slice(&(group_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&new_epoch.to_be_bytes());
    aad.extend_from_slice(&recipient_leaf_index.to_be_bytes());
    aad
}

fn commit_signing_digest(
    group_id: &str,
    prior_epoch: u64,
    new_epoch: u64,
    committer_leaf_index: u32,
    ephemeral_kem_pubkey_sec1_hex: &str,
    operations: &[MarmotCommitOperation],
    encrypted_commit_secrets: &BTreeMap<u32, EncryptedLeafCommitSecret>,
    confirmation_mac_hex: &str,
) -> Result<[u8; 32], MarmotMlsError> {
    let ops_json = serde_json::to_vec(operations)
        .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;
    let secs_json = serde_json::to_vec(encrypted_commit_secrets)
        .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;
    let mut h = Sha256::new();
    h.update(b"CIVICv2-MARMOT-COMMIT-SIG|");
    h.update((group_id.len() as u32).to_be_bytes());
    h.update(group_id.as_bytes());
    h.update(prior_epoch.to_be_bytes());
    h.update(new_epoch.to_be_bytes());
    h.update(committer_leaf_index.to_be_bytes());
    h.update((ephemeral_kem_pubkey_sec1_hex.len() as u32).to_be_bytes());
    h.update(ephemeral_kem_pubkey_sec1_hex.to_ascii_lowercase().as_bytes());
    h.update((ops_json.len() as u32).to_be_bytes());
    h.update(&ops_json);
    h.update((secs_json.len() as u32).to_be_bytes());
    h.update(&secs_json);
    h.update((confirmation_mac_hex.len() as u32).to_be_bytes());
    h.update(confirmation_mac_hex.to_ascii_lowercase().as_bytes());
    Ok(h.finalize().into())
}

fn app_msg_signing_digest(
    group_context_hash: &[u8; 32],
    epoch: u64,
    sender_leaf_index: u32,
    generation: u32,
    ciphertext_bytes: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CIVICv2-MARMOT-APP-SIG|");
    h.update(group_context_hash);
    h.update(epoch.to_be_bytes());
    h.update(sender_leaf_index.to_be_bytes());
    h.update(generation.to_be_bytes());
    h.update((ciphertext_bytes.len() as u32).to_be_bytes());
    h.update(ciphertext_bytes);
    h.finalize().into()
}

fn sign_bip340_raw<R: CryptoRng>(
    rng: &mut R,
    secret_bytes: &[u8; 32],
    digest: &[u8; 32],
) -> Result<String, MarmotMlsError> {
    let sk = SigningKey::from_slice(secret_bytes)
        .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;
    let mut aux = [0_u8; 32];
    rng.fill_bytes(&mut aux);
    let sig = sk
        .sign_raw(digest, &aux)
        .map_err(|_| MarmotMlsError::CryptoFailure("BIP-340 sign failed".to_string()))?;
    aux.zeroize();
    Ok(hex::encode(sig.to_bytes()))
}

fn verify_bip340_raw(
    xonly_pk_hex: &str,
    sig_hex: &str,
    digest: &[u8; 32],
) -> Result<(), MarmotMlsError> {
    let pk_bytes = hex::decode(xonly_pk_hex.trim())
        .map_err(|_| MarmotMlsError::CryptoFailure("invalid signer pubkey hex".to_string()))?;
    let sig_bytes = hex::decode(sig_hex.trim())
        .map_err(|_| MarmotMlsError::CryptoFailure("invalid signature hex".to_string()))?;
    if pk_bytes.len() != 32 || sig_bytes.len() != 64 {
        return Err(MarmotMlsError::CryptoFailure(
            "invalid signer pubkey or signature length".to_string(),
        ));
    }
    let vk = VerifyingKey::from_slice(&pk_bytes)
        .map_err(|_| MarmotMlsError::CryptoFailure("invalid BIP-340 verifying key".to_string()))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|_| MarmotMlsError::CryptoFailure("invalid BIP-340 signature".to_string()))?;
    vk.verify_raw(digest, &sig)
        .map_err(|_| MarmotMlsError::CryptoFailure("BIP-340 signature verification failed".to_string()))
}

fn dhkem_info(enc_pk: &PublicKey, recipient_pk: &PublicKey) -> Vec<u8> {
    let enc_pt = enc_pk.to_sec1_point(true);
    let rec_pt = recipient_pk.to_sec1_point(true);
    let mut info = Vec::with_capacity(29 + enc_pt.as_bytes().len() + rec_pt.as_bytes().len());
    info.extend_from_slice(b"marmot-dhkem-chacha20poly1305|");
    info.extend_from_slice(enc_pt.as_bytes());
    info.extend_from_slice(rec_pt.as_bytes());
    info
}

fn dhkem_seal<R: CryptoRng>(
    rng: &mut R,
    ephemeral_sk: &SecretKey,
    recipient_pk: &PublicKey,
    domain: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>), MarmotMlsError> {
    let shared = k256::ecdh::diffie_hellman(ephemeral_sk.to_nonzero_scalar(), recipient_pk.as_affine());
    let hk = Hkdf::<Sha256>::new(Some(domain), shared.raw_secret_bytes());
    let info = dhkem_info(&ephemeral_sk.public_key(), recipient_pk);
    let mut aead_key = [0_u8; 32];
    hk.expand(&info, &mut aead_key)
        .map_err(|_| MarmotMlsError::CryptoFailure("DHKEM expand".to_string()))?;

    let mut nonce = [0_u8; 12];
    rng.fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
    aead_key.zeroize();

    let ct = cipher
        .encrypt(&Nonce::from(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| MarmotMlsError::CryptoFailure("DHKEM encrypt".to_string()))?;
    Ok((nonce, ct))
}

fn dhkem_open(
    recipient_sk: &SecretKey,
    ephemeral_pk: &PublicKey,
    domain: &[u8],
    aad: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, MarmotMlsError> {
    let shared = k256::ecdh::diffie_hellman(recipient_sk.to_nonzero_scalar(), ephemeral_pk.as_affine());
    let hk = Hkdf::<Sha256>::new(Some(domain), shared.raw_secret_bytes());
    let info = dhkem_info(ephemeral_pk, &recipient_sk.public_key());
    let mut aead_key = [0_u8; 32];
    hk.expand(&info, &mut aead_key)
        .map_err(|_| MarmotMlsError::CryptoFailure("DHKEM expand".to_string()))?;

    let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
    aead_key.zeroize();

    cipher
        .decrypt(&Nonce::from(*nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| MarmotMlsError::CryptoFailure("DHKEM decrypt".to_string()))
}

/// Active client state for a Marmot MLS whistleblower / neighborhood council room.
pub struct MarmotWhistleblowerRoom {
    tree: RatchetTreeState,
    schedule: EpochSecretSchedule,
    local_leaf_index: u32,
    local_leaf_secret: [u8; 32],
    local_identity_secret: [u8; 32],
}

impl core::fmt::Debug for MarmotWhistleblowerRoom {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MarmotWhistleblowerRoom")
            .field("group_id", &self.tree.group_id)
            .field("epoch", &self.tree.epoch)
            .field("local_leaf_index", &self.local_leaf_index)
            .field("active_members", &self.tree.active_members().len())
            .finish()
    }
}

impl Drop for MarmotWhistleblowerRoom {
    fn drop(&mut self) {
        self.local_leaf_secret.zeroize();
        self.local_identity_secret.zeroize();
    }
}

impl MarmotWhistleblowerRoom {
    /// Creates a new epoch-0 Marmot room initialized by the founding citizen.
    pub fn create_room<R: CryptoRng>(
        rng: &mut R,
        group_id: String,
        ward_id: String,
        founder_kp_pub: &MarmotKeyPackagePublic,
        founder_kp_priv: &MarmotKeyPackagePrivate,
        now_utc: i64,
    ) -> Result<Self, MarmotMlsError> {
        let _ = founder_kp_pub.verify(now_utc)?;
        let tree = RatchetTreeState::new_with_founder(
            group_id,
            ward_id,
            founder_kp_pub.identity_xonly_pubkey_hex.clone(),
            founder_kp_pub.hpke_leaf_pubkey_sec1_hex.clone(),
        )?;

        let mut genesis_init = [0_u8; 32];
        let mut genesis_commit = [0_u8; 32];
        rng.fill_bytes(&mut genesis_init);
        rng.fill_bytes(&mut genesis_commit);

        let ctx_hash = tree.group_context_hash();
        let (schedule, mut joiner) =
            EpochSecretSchedule::derive_next_epoch(0, &genesis_init, &genesis_commit, &ctx_hash)?;
        genesis_init.zeroize();
        genesis_commit.zeroize();
        joiner.zeroize();

        Ok(Self {
            tree,
            schedule,
            local_leaf_index: 0,
            local_leaf_secret: *founder_kp_priv.leaf_secret_bytes(),
            local_identity_secret: *founder_kp_priv.identity_secret_bytes(),
        })
    }

    /// Joins an existing Marmot room by decrypting a `kind: 444` `MarmotWelcomeEnvelope`
    /// using the invitee's single-use `MarmotKeyPackagePrivate`.
    pub fn join_from_welcome(
        welcome: &MarmotWelcomeEnvelope,
        invitee_kp_priv: &MarmotKeyPackagePrivate,
    ) -> Result<Self, MarmotMlsError> {
        if welcome.target_key_package_id != invitee_kp_priv.key_package_id {
            return Err(MarmotMlsError::InvalidKeyPackage(
                "Welcome target_key_package_id mismatch".to_string(),
            ));
        }
        let eph_pk = decode_sec1_pubkey(&welcome.ephemeral_kem_pubkey_sec1_hex)?;
        let init_sk = invitee_kp_priv.init_secret_key()?;
        let ct = hex::decode(&welcome.ciphertext_hex)
            .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;

        let mut pt = dhkem_open(
            &init_sk,
            &eph_pk,
            b"marmot-welcome-444",
            WELCOME_AAD,
            &welcome.nonce_12,
            &ct,
        )?;
        let mut inner: WelcomeInnerSecretPayload = serde_json::from_slice(&pt).map_err(|e| {
            pt.zeroize();
            MarmotMlsError::CryptoFailure(e.to_string())
        })?;
        pt.zeroize();

        let ctx_hash = inner.tree_snapshot.group_context_hash();
        let schedule = EpochSecretSchedule::from_joiner_secret(
            inner.tree_snapshot.epoch,
            &inner.joiner_secret,
            &ctx_hash,
        )?;
        inner.joiner_secret.zeroize();

        let expected_mac = schedule.confirmation_mac(&ctx_hash)?;
        if !bool::from(expected_mac.ct_eq(&inner.confirmation_mac)) {
            return Err(MarmotMlsError::CryptoFailure(
                "Welcome epoch confirmation MAC mismatch".to_string(),
            ));
        }

        Ok(Self {
            tree: inner.tree_snapshot,
            schedule,
            local_leaf_index: inner.assigned_leaf_index,
            local_leaf_secret: *invitee_kp_priv.leaf_secret_bytes(),
            local_identity_secret: *invitee_kp_priv.identity_secret_bytes(),
        })
    }

    #[inline]
    pub fn epoch(&self) -> u64 {
        self.tree.epoch
    }

    #[inline]
    pub fn room_id(&self) -> &str {
        &self.tree.group_id
    }

    #[inline]
    pub fn local_leaf_index(&self) -> u32 {
        self.local_leaf_index
    }

    #[inline]
    pub fn active_member_count(&self) -> usize {
        self.tree.active_members().len()
    }

    pub fn current_blinded_h_tag(&self) -> Result<String, MarmotMlsError> {
        self.schedule.blinded_nostr_routing_tag_hex()
    }

    /// Commits one or more roster / self-heal operations (`AddMember`, `UpdateSelfLeafKey`,
    /// `RemoveMember`), advancing the room to `epoch + 1`, rotating the blinded `h` tag,
    /// returning the `kind: 445` `EpochCommit` frame for existing members AND `kind: 444`
    /// `MarmotWelcomeEnvelope` messages for newly added members.
    pub fn commit_operations<R: CryptoRng>(
        &mut self,
        rng: &mut R,
        operations: Vec<MarmotCommitOperation>,
        optional_new_self_leaf_secret: Option<[u8; 32]>,
        now_utc: i64,
    ) -> Result<(MarmotGroupFrame, Vec<MarmotWelcomeEnvelope>), MarmotMlsError> {
        if operations.is_empty() || operations.len() > MAX_COMMIT_OPERATIONS {
            return Err(MarmotMlsError::CryptoFailure(
                "commit requires 1..=64 operations".to_string(),
            ));
        }

        let prior_h_tag = self.schedule.blinded_nostr_routing_tag_hex()?;
        let prior_epoch = self.tree.epoch;
        let new_epoch = prior_epoch + 1;
        let mut next_tree = self.tree.clone();
        next_tree.epoch = new_epoch;

        let mut added_invitees: Vec<(u32, MarmotKeyPackagePublic, PublicKey)> = Vec::new();

        for op in &operations {
            match op {
                MarmotCommitOperation::AddMember { key_package } => {
                    let init_pk = key_package.verify(now_utc)?;
                    let assigned_leaf = next_tree.insert_member(
                        &key_package.identity_xonly_pubkey_hex,
                        &key_package.hpke_leaf_pubkey_sec1_hex,
                        new_epoch,
                    )?;
                    added_invitees.push((assigned_leaf, key_package.clone(), init_pk));
                }
                MarmotCommitOperation::UpdateSelfLeafKey {
                    leaf_index,
                    new_leaf_pubkey_sec1_hex,
                } => {
                    if *leaf_index != self.local_leaf_index {
                        return Err(MarmotMlsError::CryptoFailure(
                            "UpdateSelfLeafKey may only target committer's own leaf".to_string(),
                        ));
                    }
                    next_tree.update_member_leaf_key(*leaf_index, new_leaf_pubkey_sec1_hex)?;
                }
                MarmotCommitOperation::RemoveMember { leaf_index } => {
                    if *leaf_index == self.local_leaf_index {
                        return Err(MarmotMlsError::CryptoFailure(
                            "committer cannot self-evict in commit".to_string(),
                        ));
                    }
                    let _ = next_tree.blank_member_leaf(*leaf_index)?;
                }
            }
        }

        if let Some(new_sec) = optional_new_self_leaf_secret {
            let new_sk = SecretKey::from_slice(&new_sec)
                .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;
            let new_pub_hex = hex::encode(new_sk.public_key().to_sec1_point(true).as_bytes());
            let my_leaf = next_tree
                .leaves
                .get(self.local_leaf_index as usize)
                .and_then(Option::as_ref)
                .ok_or_else(|| MarmotMlsError::MemberNotFound("local leaf".to_string()))?;
            if my_leaf.hpke_leaf_pubkey_sec1_hex != new_pub_hex {
                return Err(MarmotMlsError::CryptoFailure(
                    "new_self_leaf_secret does not match UpdateSelfLeafKey pubkey".to_string(),
                ));
            }
            self.local_leaf_secret.zeroize();
            self.local_leaf_secret = new_sec;
        }

        // Generate fresh 32-byte commit_secret & ephemeral DHKEM keypair
        let mut commit_secret = [0_u8; 32];
        rng.fill_bytes(&mut commit_secret);
        let eph_kem_sk = SecretKey::generate_from_rng(&mut *rng);
        let ephemeral_kem_pubkey_sec1_hex =
            hex::encode(eph_kem_sk.public_key().to_sec1_point(true).as_bytes());

        let new_ctx_hash = next_tree.group_context_hash();
        let (next_schedule, mut joiner_secret) = EpochSecretSchedule::derive_next_epoch(
            new_epoch,
            self.schedule.init_secret(),
            &commit_secret,
            &new_ctx_hash,
        )?;
        let confirm_mac = next_schedule.confirmation_mac(&new_ctx_hash)?;

        // Encrypt commit_secret ONLY to pre-existing surviving leaves (evicted leaves get NOTHING!)
        let added_leaf_set: Vec<u32> = added_invitees.iter().map(|(idx, _, _)| *idx).collect();
        let mut encrypted_commit_secrets = BTreeMap::new();
        for member in next_tree.active_members() {
            if member.leaf_index == self.local_leaf_index
                || added_leaf_set.contains(&member.leaf_index)
            {
                continue;
            }
            let member_leaf_pk = decode_sec1_pubkey(&member.hpke_leaf_pubkey_sec1_hex)?;
            let aad = commit_secret_aad(&next_tree.group_id, new_epoch, member.leaf_index);
            let (nonce_12, ct) = dhkem_seal(
                rng,
                &eph_kem_sk,
                &member_leaf_pk,
                b"marmot-commit-445",
                &aad,
                &commit_secret,
            )?;
            encrypted_commit_secrets.insert(
                member.leaf_index,
                EncryptedLeafCommitSecret {
                    recipient_leaf_index: member.leaf_index,
                    nonce_12,
                    ciphertext_hex: hex::encode(ct),
                },
            );
        }
        commit_secret.zeroize();

        // Build `kind: 444` Welcome envelopes for newly added members
        let mut welcomes = Vec::with_capacity(added_invitees.len());
        for (assigned_leaf_index, kp, init_pk) in added_invitees {
            let inner = WelcomeInnerSecretPayload {
                tree_snapshot: next_tree.clone(),
                joiner_secret,
                assigned_leaf_index,
                confirmation_mac: confirm_mac,
            };
            let mut inner_bytes = serde_json::to_vec(&inner)
                .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;
            let (nonce_12, ct) = dhkem_seal(
                rng,
                &eph_kem_sk,
                &init_pk,
                b"marmot-welcome-444",
                WELCOME_AAD,
                &inner_bytes,
            )?;
            inner_bytes.zeroize();

            welcomes.push(MarmotWelcomeEnvelope {
                target_key_package_id: kp.key_package_id,
                ephemeral_kem_pubkey_sec1_hex: ephemeral_kem_pubkey_sec1_hex.clone(),
                nonce_12,
                ciphertext_hex: hex::encode(ct),
            });
        }
        joiner_secret.zeroize();

        self.tree = next_tree;
        self.schedule = next_schedule;

        let confirmation_mac_hex = hex::encode(confirm_mac);
        let sig_digest = commit_signing_digest(
            &self.tree.group_id,
            prior_epoch,
            new_epoch,
            self.local_leaf_index,
            &ephemeral_kem_pubkey_sec1_hex,
            &operations,
            &encrypted_commit_secrets,
            &confirmation_mac_hex,
        )?;
        let committer_sig_hex = sign_bip340_raw(rng, &self.local_identity_secret, &sig_digest)?;

        let commit_frame = MarmotGroupFrame::EpochCommit {
            // Published on the PRIOR epoch's h-tag so existing members subscribed to prior_h_tag receive the transition!
            blinded_h_tag: prior_h_tag,
            commit: MarmotCommitBundle {
                prior_epoch,
                new_epoch,
                committer_leaf_index: self.local_leaf_index,
                ephemeral_kem_pubkey_sec1_hex,
                operations,
                encrypted_commit_secrets,
                confirmation_mac_hex,
                committer_sig_hex,
            },
        };
        Ok((commit_frame, welcomes))
    }

    /// Processes an incoming `MarmotGroupFrame::EpochCommit` from a peer, advancing local
    /// tree & epoch keys (or returning an error if this device was evicted).
    pub fn apply_incoming_commit(&mut self, frame: &MarmotGroupFrame, now_utc: i64) -> Result<u64, MarmotMlsError> {
        let MarmotGroupFrame::EpochCommit {
            blinded_h_tag,
            commit,
        } = frame
        else {
            return Err(MarmotMlsError::CryptoFailure(
                "expected EpochCommit frame".to_string(),
            ));
        };

        let expected_h = self.schedule.blinded_nostr_routing_tag_hex()?;
        if blinded_h_tag != &expected_h {
            return Err(MarmotMlsError::EpochRoutingTagMismatch);
        }
        if commit.prior_epoch != self.tree.epoch || commit.new_epoch != self.tree.epoch + 1 {
            return Err(MarmotMlsError::EpochMismatch {
                expected: self.tree.epoch,
                actual: commit.prior_epoch,
            });
        }
        if commit.operations.is_empty() || commit.operations.len() > MAX_COMMIT_OPERATIONS {
            return Err(MarmotMlsError::CryptoFailure(
                "commit requires 1..=64 operations".to_string(),
            ));
        }

        // Authenticate committer identity & BIP-340 signature BEFORE any tree mutation
        let committer_identity = self
            .tree
            .leaves
            .get(commit.committer_leaf_index as usize)
            .and_then(Option::as_ref)
            .map(|m| m.identity_xonly_pubkey_hex.clone())
            .ok_or_else(|| {
                MarmotMlsError::MemberNotFound(format!("committer leaf {}", commit.committer_leaf_index))
            })?;
        let sig_digest = commit_signing_digest(
            &self.tree.group_id,
            commit.prior_epoch,
            commit.new_epoch,
            commit.committer_leaf_index,
            &commit.ephemeral_kem_pubkey_sec1_hex,
            &commit.operations,
            &commit.encrypted_commit_secrets,
            &commit.confirmation_mac_hex,
        )?;
        verify_bip340_raw(&committer_identity, &commit.committer_sig_hex, &sig_digest)?;

        let mut next_tree = self.tree.clone();
        next_tree.epoch = commit.new_epoch;
        for op in &commit.operations {
            match op {
                MarmotCommitOperation::AddMember { key_package } => {
                    let _ = key_package.verify(now_utc)?;
                    let _ = next_tree.insert_member(
                        &key_package.identity_xonly_pubkey_hex,
                        &key_package.hpke_leaf_pubkey_sec1_hex,
                        commit.new_epoch,
                    )?;
                }
                MarmotCommitOperation::UpdateSelfLeafKey {
                    leaf_index,
                    new_leaf_pubkey_sec1_hex,
                } => {
                    if *leaf_index != commit.committer_leaf_index {
                        return Err(MarmotMlsError::CryptoFailure(
                            "UpdateSelfLeafKey may only target committer's own leaf".to_string(),
                        ));
                    }
                    next_tree.update_member_leaf_key(*leaf_index, new_leaf_pubkey_sec1_hex)?;
                }
                MarmotCommitOperation::RemoveMember { leaf_index } => {
                    if *leaf_index == commit.committer_leaf_index {
                        return Err(MarmotMlsError::CryptoFailure(
                            "committer cannot self-evict in commit".to_string(),
                        ));
                    }
                    let _ = next_tree.blank_member_leaf(*leaf_index)?;
                }
            }
        }

        // Decrypt our leaf's `commit_secret` (fails cleanly if we were evicted!)
        let enc_slot = commit
            .encrypted_commit_secrets
            .get(&self.local_leaf_index)
            .ok_or_else(|| {
                MarmotMlsError::MemberNotFound(
                    "local leaf evicted or absent from commit secrets".to_string(),
                )
            })?;
        let eph_pk = decode_sec1_pubkey(&commit.ephemeral_kem_pubkey_sec1_hex)?;
        let my_leaf_sk = SecretKey::from_slice(&self.local_leaf_secret)
            .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;
        let ct = hex::decode(&enc_slot.ciphertext_hex)
            .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;

        let aad = commit_secret_aad(&self.tree.group_id, commit.new_epoch, self.local_leaf_index);
        let mut commit_secret_vec = dhkem_open(
            &my_leaf_sk,
            &eph_pk,
            b"marmot-commit-445",
            &aad,
            &enc_slot.nonce_12,
            &ct,
        )?;
        if commit_secret_vec.len() != 32 {
            commit_secret_vec.zeroize();
            return Err(MarmotMlsError::CryptoFailure(
                "invalid 32-byte commit_secret".to_string(),
            ));
        }
        let mut commit_secret = [0_u8; 32];
        commit_secret.copy_from_slice(&commit_secret_vec);
        commit_secret_vec.zeroize();

        let new_ctx_hash = next_tree.group_context_hash();
        let (next_schedule, mut joiner) = EpochSecretSchedule::derive_next_epoch(
            commit.new_epoch,
            self.schedule.init_secret(),
            &commit_secret,
            &new_ctx_hash,
        )?;
        commit_secret.zeroize();
        joiner.zeroize();

        let expected_mac = next_schedule.confirmation_mac(&new_ctx_hash)?;
        let actual_mac_bytes = hex::decode(&commit.confirmation_mac_hex)
            .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;
        if actual_mac_bytes.len() != 32
            || !bool::from(expected_mac.ct_eq(&actual_mac_bytes))
        {
            return Err(MarmotMlsError::CryptoFailure(
                "commit confirmation MAC mismatch".to_string(),
            ));
        }

        self.tree = next_tree;
        self.schedule = next_schedule;
        Ok(self.tree.epoch)
    }

    /// Encrypts an application message under the current epoch's forward-secret sender ratchet,
    /// immediately erasing the single-use generation key after sealing.
    pub fn encrypt_application_message(
        &mut self,
        plaintext: &[u8],
    ) -> Result<MarmotGroupFrame, MarmotMlsError> {
        let blinded_h_tag = self.schedule.blinded_nostr_routing_tag_hex()?;
        let (generation, mut msg_key, mut msg_nonce) = self
            .schedule
            .next_outbound_message_key(self.local_leaf_index)?;

        let mut aad = Vec::with_capacity(APP_MSG_AAD_PREFIX.len() + 16);
        aad.extend_from_slice(APP_MSG_AAD_PREFIX);
        aad.extend_from_slice(&self.tree.epoch.to_be_bytes());
        aad.extend_from_slice(&self.local_leaf_index.to_be_bytes());
        aad.extend_from_slice(&generation.to_be_bytes());

        let cipher = ChaCha20Poly1305::new(&Key::from(msg_key));
        let ct = cipher
            .encrypt(
                &Nonce::from(msg_nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| MarmotMlsError::CryptoFailure("app AEAD encrypt".to_string()));
        msg_key.zeroize();
        msg_nonce.zeroize();
        let ct = ct?;

        let ctx_hash = self.tree.group_context_hash();
        let sig_digest = app_msg_signing_digest(
            &ctx_hash,
            self.tree.epoch,
            self.local_leaf_index,
            generation,
            &ct,
        );
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let sender_sig_hex = sign_bip340_raw(&mut rng, &self.local_identity_secret, &sig_digest)?;

        Ok(MarmotGroupFrame::ApplicationMessage {
            blinded_h_tag,
            app: MarmotApplicationCiphertext {
                epoch: self.tree.epoch,
                sender_leaf_index: self.local_leaf_index,
                generation,
                ciphertext_hex: hex::encode(ct),
                sender_sig_hex,
            },
        })
    }

    /// Decrypts a `kind: 445` `ApplicationMessage`, authenticates the sender's active leaf
    /// identity, and irreversibly consumes the generation key (Forward Secrecy).
    pub fn decrypt_application_message(
        &mut self,
        frame: &MarmotGroupFrame,
    ) -> Result<(String, Vec<u8>), MarmotMlsError> {
        let MarmotGroupFrame::ApplicationMessage { blinded_h_tag, app } = frame else {
            return Err(MarmotMlsError::CryptoFailure(
                "expected ApplicationMessage frame".to_string(),
            ));
        };

        let expected_h = self.schedule.blinded_nostr_routing_tag_hex()?;
        if blinded_h_tag != &expected_h {
            return Err(MarmotMlsError::EpochRoutingTagMismatch);
        }
        if app.epoch != self.tree.epoch {
            return Err(MarmotMlsError::EpochMismatch {
                expected: self.tree.epoch,
                actual: app.epoch,
            });
        }

        let sender_identity = self
            .tree
            .leaves
            .get(app.sender_leaf_index as usize)
            .and_then(Option::as_ref)
            .map(|m| m.identity_xonly_pubkey_hex.clone())
            .ok_or_else(|| {
                MarmotMlsError::MemberNotFound(format!("sender leaf {}", app.sender_leaf_index))
            })?;

        let ct = hex::decode(&app.ciphertext_hex)
            .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;

        // Authenticate sender BIP-340 signature BEFORE touching the sender ratchet
        let ctx_hash = self.tree.group_context_hash();
        let sig_digest = app_msg_signing_digest(
            &ctx_hash,
            app.epoch,
            app.sender_leaf_index,
            app.generation,
            &ct,
        );
        verify_bip340_raw(&sender_identity, &app.sender_sig_hex, &sig_digest)?;

        // Preview key & verify AEAD tag BEFORE committing ratchet advance / skipped keys
        let (mut preview_key, mut preview_nonce) = self
            .schedule
            .preview_inbound_message_key(app.sender_leaf_index, app.generation)?;

        let mut aad = Vec::with_capacity(APP_MSG_AAD_PREFIX.len() + 16);
        aad.extend_from_slice(APP_MSG_AAD_PREFIX);
        aad.extend_from_slice(&app.epoch.to_be_bytes());
        aad.extend_from_slice(&app.sender_leaf_index.to_be_bytes());
        aad.extend_from_slice(&app.generation.to_be_bytes());

        let cipher = ChaCha20Poly1305::new(&Key::from(preview_key));
        let pt = cipher
            .decrypt(
                &Nonce::from(preview_nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| MarmotMlsError::CryptoFailure("app AEAD decrypt".to_string()));
        preview_key.zeroize();
        preview_nonce.zeroize();
        let pt = pt?;

        // Only advance & erase the generation key after BOTH signature and AEAD succeed!
        let (mut consumed_key, mut consumed_nonce) = self
            .schedule
            .consume_inbound_message_key(app.sender_leaf_index, app.generation)?;
        consumed_key.zeroize();
        consumed_nonce.zeroize();

        Ok((sender_identity, pt))
    }
}
