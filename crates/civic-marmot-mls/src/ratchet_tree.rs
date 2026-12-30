use crate::errors::MarmotMlsError;
use crate::key_package::decode_sec1_pubkey;
use core::fmt;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

/// Active member occupying a leaf slot in the room's binary ratchet tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafMemberNode {
    pub leaf_index: u32,
    pub identity_xonly_pubkey_hex: String,
    pub hpke_leaf_pubkey_sec1_hex: String,
    pub joined_at_epoch: u64,
}

/// Public group ratchet tree synchronized across all active room participants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetTreeState {
    pub group_id: String,
    pub ward_id: String,
    pub epoch: u64,
    /// `None` represents a blanked leaf slot left behind by an evicted member.
    pub leaves: Vec<Option<LeafMemberNode>>,
}

impl RatchetTreeState {
    pub fn new_with_founder(
        group_id: String,
        ward_id: String,
        founder_xonly_hex: String,
        founder_leaf_sec1_hex: String,
    ) -> Result<Self, MarmotMlsError> {
        let _ = decode_sec1_pubkey(&founder_leaf_sec1_hex)?;
        Ok(Self {
            group_id,
            ward_id,
            epoch: 0,
            leaves: vec![Some(LeafMemberNode {
                leaf_index: 0,
                identity_xonly_pubkey_hex: founder_xonly_pubkey_norm(&founder_xonly_hex),
                hpke_leaf_pubkey_sec1_hex: founder_leaf_sec1_hex.to_ascii_lowercase(),
                joined_at_epoch: 0,
            })],
        })
    }

    pub fn find_member_leaf(&self, identity_xonly_hex: &str) -> Option<&LeafMemberNode> {
        let target = founder_xonly_pubkey_norm(identity_xonly_hex);
        self.leaves
            .iter()
            .flatten()
            .find(|m| m.identity_xonly_pubkey_hex == target)
    }

    pub fn active_members(&self) -> Vec<&LeafMemberNode> {
        self.leaves.iter().flatten().collect()
    }

    /// Inserts a new member into the first blank leaf slot (or appends a new leaf).
    pub fn insert_member(
        &mut self,
        identity_xonly_hex: &str,
        leaf_sec1_hex: &str,
        next_epoch: u64,
    ) -> Result<u32, MarmotMlsError> {
        let norm_id = founder_xonly_pubkey_norm(identity_xonly_hex);
        if self.find_member_leaf(&norm_id).is_some() {
            return Err(MarmotMlsError::DuplicateGroupMember(norm_id));
        }
        let _ = decode_sec1_pubkey(leaf_sec1_hex)?;

        for (idx, slot) in self.leaves.iter_mut().enumerate() {
            if slot.is_none() {
                let leaf_index = idx as u32;
                *slot = Some(LeafMemberNode {
                    leaf_index,
                    identity_xonly_pubkey_hex: norm_id,
                    hpke_leaf_pubkey_sec1_hex: leaf_sec1_hex.to_ascii_lowercase(),
                    joined_at_epoch: next_epoch,
                });
                return Ok(leaf_index);
            }
        }

        let leaf_index = self.leaves.len() as u32;
        self.leaves.push(Some(LeafMemberNode {
            leaf_index,
            identity_xonly_pubkey_hex: norm_id,
            hpke_leaf_pubkey_sec1_hex: leaf_sec1_hex.to_ascii_lowercase(),
            joined_at_epoch: next_epoch,
        }));
        Ok(leaf_index)
    }

    /// Rotates a member's HPKE leaf public key (Post-Compromise Security self-healing update).
    pub fn update_member_leaf_key(
        &mut self,
        leaf_index: u32,
        new_leaf_sec1_hex: &str,
    ) -> Result<(), MarmotMlsError> {
        let _ = decode_sec1_pubkey(new_leaf_sec1_hex)?;
        let slot = self
            .leaves
            .get_mut(leaf_index as usize)
            .and_then(Option::as_mut)
            .ok_or_else(|| MarmotMlsError::MemberNotFound(format!("leaf:{leaf_index}")))?;
        slot.hpke_leaf_pubkey_sec1_hex = new_leaf_sec1_hex.to_ascii_lowercase();
        Ok(())
    }

    /// Blanks an evicted member's leaf slot so future epoch commits exclude their HPKE key.
    pub fn blank_member_leaf(&mut self, leaf_index: u32) -> Result<String, MarmotMlsError> {
        let slot = self
            .leaves
            .get_mut(leaf_index as usize)
            .ok_or_else(|| MarmotMlsError::MemberNotFound(format!("leaf:{leaf_index}")))?;
        let removed = slot
            .take()
            .ok_or_else(|| MarmotMlsError::MemberNotFound(format!("leaf:{leaf_index}")))?;
        Ok(removed.identity_xonly_pubkey_hex)
    }

    /// Computes a binary Merkle tree hash over all leaf slots (`0x00` blank leaf, `0x01` active leaf,
    /// `0x02` internal parent) binding the exact roster & public keys into the MLS `GroupContext`.
    pub fn compute_tree_hash(&self) -> [u8; 32] {
        let width = self.leaves.len().next_power_of_two().max(1);
        let mut layer = Vec::with_capacity(width);
        for idx in 0..width {
            let mut h = Sha256::new();
            match self.leaves.get(idx).and_then(Option::as_ref) {
                Some(node) => {
                    h.update([0x01]);
                    h.update(node.leaf_index.to_be_bytes());
                    h.update(node.identity_xonly_pubkey_hex.as_bytes());
                    h.update(node.hpke_leaf_pubkey_sec1_hex.as_bytes());
                }
                None => {
                    h.update([0x00]);
                    h.update((idx as u32).to_be_bytes());
                }
            }
            layer.push(h.finalize().into());
        }

        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len() / 2);
            for pair in layer.as_chunks::<2>().0 {
                let mut h = Sha256::new();
                h.update([0x02]);
                h.update(pair[0]);
                h.update(pair[1]);
                next.push(h.finalize().into());
            }
            layer = next;
        }
        layer[0]
    }

    /// Computes the canonical MLS `GroupContext` digest for `self.epoch`.
    pub fn group_context_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"CIVICv2-MARMOT-GROUP-CTX|");
        h.update((self.group_id.len() as u32).to_be_bytes());
        h.update(self.group_id.as_bytes());
        h.update((self.ward_id.len() as u32).to_be_bytes());
        h.update(self.ward_id.as_bytes());
        h.update(self.epoch.to_be_bytes());
        h.update(self.compute_tree_hash());
        h.finalize().into()
    }
}

fn founder_xonly_pubkey_norm(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

const MAX_SKIPPED_KEYS: usize = 64;

/// Per-member symmetric hash ratchet advancing with every sent/received application frame
/// so past message keys are irreversibly erased within the same epoch (**Forward Secrecy**).
#[derive(Clone)]
struct SenderChainRatchet {
    chain_secret: [u8; 32],
    next_generation: u32,
    /// Out-of-order skipped message keys (`generation -> (key_32, nonce_12)`), capped at 64.
    skipped_keys: BTreeMap<u32, ([u8; 32], [u8; 12])>,
}

impl Drop for SenderChainRatchet {
    fn drop(&mut self) {
        self.chain_secret.zeroize();
        for (k, n) in self.skipped_keys.values_mut() {
            k.zeroize();
            n.zeroize();
        }
        self.skipped_keys.clear();
    }
}

impl SenderChainRatchet {
    fn new(initial_chain_secret: [u8; 32]) -> Self {
        Self {
            chain_secret: initial_chain_secret,
            next_generation: 0,
            skipped_keys: BTreeMap::new(),
        }
    }

    fn step_one(&mut self) -> Result<(u32, [u8; 32], [u8; 12]), MarmotMlsError> {
        let gen_num = self.next_generation;
        let hk = Hkdf::<Sha256>::new(Some(&gen_num.to_be_bytes()), &self.chain_secret);
        let mut msg_key = [0_u8; 32];
        let mut msg_nonce = [0_u8; 12];
        let mut next_chain = [0_u8; 32];

        hk.expand(b"marmot-fs-msg-key", &mut msg_key)
            .map_err(|_| MarmotMlsError::CryptoFailure("ratchet msg_key".to_string()))?;
        hk.expand(b"marmot-fs-msg-nonce", &mut msg_nonce)
            .map_err(|_| MarmotMlsError::CryptoFailure("ratchet msg_nonce".to_string()))?;
        hk.expand(b"marmot-fs-next-chain", &mut next_chain)
            .map_err(|_| MarmotMlsError::CryptoFailure("ratchet next_chain".to_string()))?;

        // Overwrite and zeroize old chain secret immediately!
        self.chain_secret.zeroize();
        self.chain_secret = next_chain;
        self.next_generation = self.next_generation.saturating_add(1);
        Ok((gen_num, msg_key, msg_nonce))
    }

    fn insert_skipped(&mut self, gen_num: u32, key: [u8; 32], nonce: [u8; 12]) {
        while self.skipped_keys.len() >= MAX_SKIPPED_KEYS {
            if let Some(oldest) = self.skipped_keys.keys().next().copied() {
                if let Some(mut pair) = self.skipped_keys.remove(&oldest) {
                    pair.0.zeroize();
                    pair.1.zeroize();
                }
            } else {
                break;
            }
        }
        self.skipped_keys.insert(gen_num, (key, nonce));
    }

    fn consume_for_generation(
        &mut self,
        target_gen: u32,
    ) -> Result<([u8; 32], [u8; 12]), MarmotMlsError> {
        if let Some(mut pair) = self.skipped_keys.remove(&target_gen) {
            let out = pair;
            pair.0.zeroize();
            pair.1.zeroize();
            return Ok(out);
        }
        if target_gen < self.next_generation {
            return Err(MarmotMlsError::ReplayOrConsumedGeneration(target_gen));
        }
        if target_gen.saturating_sub(self.next_generation) > MAX_SKIPPED_KEYS as u32 {
            return Err(MarmotMlsError::ReplayOrConsumedGeneration(target_gen));
        }

        while self.next_generation < target_gen {
            let (g, k, n) = self.step_one()?;
            self.insert_skipped(g, k, n);
        }
        let (_, key, nonce) = self.step_one()?;
        Ok((key, nonce))
    }
}

/// RFC 9420-style Epoch Key Schedule holding `init_secret`, `application_secret`,
/// `exporter_secret`, and per-leaf forward-secret sender ratchets.
#[derive(Clone)]
pub struct EpochSecretSchedule {
    pub epoch: u64,
    init_secret: [u8; 32],
    application_secret: [u8; 32],
    exporter_secret: [u8; 32],
    commit_auth_key: [u8; 32],
    sender_chains: BTreeMap<u32, SenderChainRatchet>,
}

impl fmt::Debug for EpochSecretSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochSecretSchedule")
            .field("epoch", &self.epoch)
            .field("active_sender_chains", &self.sender_chains.len())
            .finish()
    }
}

impl Drop for EpochSecretSchedule {
    fn drop(&mut self) {
        self.init_secret.zeroize();
        self.application_secret.zeroize();
        self.exporter_secret.zeroize();
        self.commit_auth_key.zeroize();
    }
}

impl EpochSecretSchedule {
    /// Derives epoch secrets from `(prev_init_secret, fresh_commit_secret, group_context_hash)`.
    /// Returns `(Self, joiner_secret_for_welcome_envelopes)`.
    pub fn derive_next_epoch(
        epoch: u64,
        prev_init_secret: &[u8; 32],
        commit_secret: &[u8; 32],
        group_context_hash: &[u8; 32],
    ) -> Result<(Self, [u8; 32]), MarmotMlsError> {
        let hk_extract = Hkdf::<Sha256>::new(Some(prev_init_secret), commit_secret);
        let mut joiner_secret = [0_u8; 32];
        hk_extract
            .expand(group_context_hash, &mut joiner_secret)
            .map_err(|_| MarmotMlsError::CryptoFailure("joiner_secret expand".to_string()))?;

        let sched = Self::from_joiner_secret(epoch, &joiner_secret, group_context_hash)?;
        Ok((sched, joiner_secret))
    }

    /// Reconstructs the exact `EpochSecretSchedule` on a newly invited device receiving
    /// `joiner_secret` inside an encrypted `kind: 444` Welcome envelope.
    pub fn from_joiner_secret(
        epoch: u64,
        joiner_secret: &[u8; 32],
        group_context_hash: &[u8; 32],
    ) -> Result<Self, MarmotMlsError> {
        let hk = Hkdf::<Sha256>::new(Some(group_context_hash), joiner_secret);
        let mut init_secret = [0_u8; 32];
        let mut application_secret = [0_u8; 32];
        let mut exporter_secret = [0_u8; 32];
        let mut commit_auth_key = [0_u8; 32];

        hk.expand(b"marmot-epoch-next-init", &mut init_secret)
            .map_err(|_| MarmotMlsError::CryptoFailure("init_secret expand".to_string()))?;
        hk.expand(b"marmot-epoch-app-secret", &mut application_secret)
            .map_err(|_| MarmotMlsError::CryptoFailure("app_secret expand".to_string()))?;
        hk.expand(b"marmot-epoch-exporter", &mut exporter_secret)
            .map_err(|_| MarmotMlsError::CryptoFailure("exporter expand".to_string()))?;
        hk.expand(b"marmot-epoch-commit-mac", &mut commit_auth_key)
            .map_err(|_| MarmotMlsError::CryptoFailure("commit_mac expand".to_string()))?;

        Ok(Self {
            epoch,
            init_secret,
            application_secret,
            exporter_secret,
            commit_auth_key,
            sender_chains: BTreeMap::new(),
        })
    }

    pub fn init_secret(&self) -> &[u8; 32] {
        &self.init_secret
    }

    /// Computes the blinded Nostr `["h", <hex>]` routing tag for `kind: 445` group events.
    /// Rotates every epoch so public relays cannot link traffic across roster changes!
    pub fn blinded_nostr_routing_tag_hex(&self) -> Result<String, MarmotMlsError> {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&self.exporter_secret)
            .map_err(|_| MarmotMlsError::CryptoFailure("HMAC routing tag".to_string()))?;
        mac.update(b"marmot-v2-nostr-kind445-h-tag");
        mac.update(&self.epoch.to_be_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    /// Computes the epoch confirmation MAC verifying everyone derived identical tree & secrets.
    pub fn confirmation_mac(&self, group_context_hash: &[u8; 32]) -> Result<[u8; 32], MarmotMlsError> {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&self.commit_auth_key)
            .map_err(|_| MarmotMlsError::CryptoFailure("HMAC confirm".to_string()))?;
        mac.update(b"marmot-v2-epoch-confirm|");
        mac.update(group_context_hash);
        Ok(mac.finalize().into_bytes().into())
    }

    pub fn next_outbound_message_key(
        &mut self,
        sender_leaf: u32,
    ) -> Result<(u32, [u8; 32], [u8; 12]), MarmotMlsError> {
        self.ensure_leaf_chain(sender_leaf)?;
        let chain = self
            .sender_chains
            .get_mut(&sender_leaf)
            .ok_or_else(|| MarmotMlsError::MemberNotFound(format!("leaf:{sender_leaf}")))?;
        chain.step_one()
    }

    pub fn consume_inbound_message_key(
        &mut self,
        sender_leaf: u32,
        generation: u32,
    ) -> Result<([u8; 32], [u8; 12]), MarmotMlsError> {
        self.ensure_leaf_chain(sender_leaf)?;
        let chain = self
            .sender_chains
            .get_mut(&sender_leaf)
            .ok_or_else(|| MarmotMlsError::MemberNotFound(format!("leaf:{sender_leaf}")))?;
        chain.consume_for_generation(generation)
    }

    /// Non-mutating key derivation preview so AEAD decryption can be verified
    /// strictly before advancing or inserting skipped keys into the live ratchet.
    pub fn preview_inbound_message_key(
        &self,
        sender_leaf: u32,
        generation: u32,
    ) -> Result<([u8; 32], [u8; 12]), MarmotMlsError> {
        let mut chain = if let Some(existing) = self.sender_chains.get(&sender_leaf) {
            existing.clone()
        } else {
            let hk = Hkdf::<Sha256>::new(Some(&sender_leaf.to_be_bytes()), &self.application_secret);
            let mut leaf_chain_seed = [0_u8; 32];
            hk.expand(b"marmot-leaf-sender-tree-root", &mut leaf_chain_seed)
                .map_err(|_| MarmotMlsError::CryptoFailure("leaf chain seed".to_string()))?;
            let c = SenderChainRatchet::new(leaf_chain_seed);
            leaf_chain_seed.zeroize();
            c
        };
        chain.consume_for_generation(generation)
    }

    fn ensure_leaf_chain(&mut self, leaf_index: u32) -> Result<(), MarmotMlsError> {
        if !self.sender_chains.contains_key(&leaf_index) {
            let hk = Hkdf::<Sha256>::new(Some(&leaf_index.to_be_bytes()), &self.application_secret);
            let mut leaf_chain_seed = [0_u8; 32];
            hk.expand(b"marmot-leaf-sender-tree-root", &mut leaf_chain_seed)
                .map_err(|_| MarmotMlsError::CryptoFailure("leaf chain seed".to_string()))?;
            self.sender_chains
                .insert(leaf_index, SenderChainRatchet::new(leaf_chain_seed));
            leaf_chain_seed.zeroize();
        }
        Ok(())
    }
}
