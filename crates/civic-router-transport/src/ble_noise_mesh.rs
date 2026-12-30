use crate::errors::RouterTransportError;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use civic_types::geohash::validate_geohash;
use hkdf::Hkdf;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use k256::{AffinePoint, PublicKey, Sec1Point, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const BLE_MESH_AAD: &[u8] = b"CIVICv2-BITCHAT-NOISE-BLE-FRAME";

/// Hardened BitChat BLE / Wi-Fi Direct peer announcement fixing BitChat's original
/// key-binding vulnerability: every ephemeral `secp256k1` ECDH session key is explicitly
/// signed by the citizen's Nostr BIP-340 Schnorr identity key along with ward `geohash_7`
/// and timestamp, preventing silent active MitM key substitution during street protests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitChatHandshakeAnnouncement {
    pub nostr_identity_xonly_hex: String,
    pub ephemeral_ecdh_sec1_hex: String,
    pub geohash_7: String,
    pub announced_at_utc: i64,
    pub schnorr_binding_sig_hex: String,
}

impl BitChatHandshakeAnnouncement {
    fn binding_digest(
        nostr_identity_xonly_hex: &str,
        ephemeral_ecdh_sec1_hex: &str,
        geohash_7: &str,
        announced_at_utc: i64,
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"CIVICv2-BITCHAT-KEYBIND|");
        h.update(nostr_identity_xonly_hex.as_bytes());
        h.update(b"|");
        h.update(ephemeral_ecdh_sec1_hex.as_bytes());
        h.update(b"|");
        h.update(geohash_7.as_bytes());
        h.update(announced_at_utc.to_be_bytes());
        h.finalize().into()
    }

    pub fn sign_new(
        identity_sk: &SigningKey,
        ephemeral_ecdh_sk: &SecretKey,
        geohash_7: String,
        announced_at_utc: i64,
    ) -> Result<Self, RouterTransportError> {
        if geohash_7.len() != 7 {
            return Err(RouterTransportError::ProtocolError(
                civic_types::errors::CivicTypeError::InvalidGeohash(geohash_7),
            ));
        }
        validate_geohash(&geohash_7)?;

        let id_bytes: [u8; 32] = identity_sk.verifying_key().to_bytes().into();
        let nostr_identity_xonly_hex = hex::encode(id_bytes);
        let eph_ep = ephemeral_ecdh_sk.public_key().to_sec1_point(true);
        let ephemeral_ecdh_sec1_hex = hex::encode(eph_ep.as_bytes());

        let digest = Self::binding_digest(
            &nostr_identity_xonly_hex,
            &ephemeral_ecdh_sec1_hex,
            &geohash_7,
            announced_at_utc,
        );
        let sig: Signature = identity_sk.sign(&digest);

        Ok(Self {
            nostr_identity_xonly_hex,
            ephemeral_ecdh_sec1_hex,
            geohash_7,
            announced_at_utc,
            schnorr_binding_sig_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Verifies a peer's `BitChatHandshakeAnnouncement` BIP-340 identity binding and BLE RSSI plausibility.
pub fn verify_bitchat_handshake_announcement(
    ann: &BitChatHandshakeAnnouncement,
    observed_rssi_dbm: i8,
    now_utc: i64,
) -> Result<PublicKey, RouterTransportError> {
    if !(-100..=-20).contains(&observed_rssi_dbm) {
        return Err(RouterTransportError::BleHandshakeFailed(format!(
            "implausible BLE RSSI {observed_rssi_dbm} dBm"
        )));
    }
    if (now_utc - ann.announced_at_utc).abs() > 300 {
        return Err(RouterTransportError::BleHandshakeFailed(
            "stale BLE handshake timestamp (>300s skew)".to_string(),
        ));
    }
    if ann.geohash_7.len() != 7 {
        return Err(RouterTransportError::BleHandshakeFailed(
            "invalid 7-char geohash in announcement".to_string(),
        ));
    }
    validate_geohash(&ann.geohash_7)?;

    let id_pk_bytes = hex::decode(&ann.nostr_identity_xonly_hex)
        .map_err(|e| RouterTransportError::BleHandshakeFailed(e.to_string()))?;
    let vk = VerifyingKey::from_slice(id_pk_bytes.as_slice())
        .map_err(|e| RouterTransportError::BleHandshakeFailed(e.to_string()))?;

    let sig_bytes = hex::decode(&ann.schnorr_binding_sig_hex)
        .map_err(|e| RouterTransportError::BleHandshakeFailed(e.to_string()))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| RouterTransportError::BleHandshakeFailed(e.to_string()))?;

    let digest = BitChatHandshakeAnnouncement::binding_digest(
        &ann.nostr_identity_xonly_hex,
        &ann.ephemeral_ecdh_sec1_hex,
        &ann.geohash_7,
        ann.announced_at_utc,
    );
    vk.verify(&digest, &sig)
        .map_err(|e| RouterTransportError::BleHandshakeFailed(e.to_string()))?;

    let eph_bytes = hex::decode(&ann.ephemeral_ecdh_sec1_hex)
        .map_err(|e| RouterTransportError::BleHandshakeFailed(e.to_string()))?;
    let ep = Sec1Point::from_bytes(&eph_bytes)
        .map_err(|e| RouterTransportError::BleHandshakeFailed(e.to_string()))?;
    let affine = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep))
        .ok_or_else(|| RouterTransportError::BleHandshakeFailed("point off curve".to_string()))?;
    PublicKey::from_affine(affine)
        .map_err(|e| RouterTransportError::BleHandshakeFailed(e.to_string()))
}

/// Directional Noise-style AEAD transport session established between two nearby smartphones.
#[derive(Debug)]
pub struct BleNoiseSession {
    pub remote_nostr_pubkey_hex: String,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_counter: u64,
    rx_highest_counter: Option<u64>,
}

/// Establishes symmetrical directional `(tx_key, rx_key)` ChaCha20-Poly1305 channels after
/// cryptographically verifying the peer's Schnorr-bound `BitChatHandshakeAnnouncement`.
pub fn establish_bitchat_ble_session(
    local_ephemeral_sk: &SecretKey,
    local_announcement: &BitChatHandshakeAnnouncement,
    remote_announcement: &BitChatHandshakeAnnouncement,
    observed_rssi_dbm: i8,
    now_utc: i64,
) -> Result<BleNoiseSession, RouterTransportError> {
    let remote_eph_pk =
        verify_bitchat_handshake_announcement(remote_announcement, observed_rssi_dbm, now_utc)?;

    let shared = k256::ecdh::diffie_hellman(
        local_ephemeral_sk.to_nonzero_scalar(),
        remote_eph_pk.as_affine(),
    );

    // Lexicographical ordering of Nostr identity pubkeys assigns deterministic initiator/responder keys
    let local_is_lower =
        local_announcement.nostr_identity_xonly_hex < remote_announcement.nostr_identity_xonly_hex;
    let (low_id, high_id) = if local_is_lower {
        (
            local_announcement.nostr_identity_xonly_hex.as_str(),
            remote_announcement.nostr_identity_xonly_hex.as_str(),
        )
    } else {
        (
            remote_announcement.nostr_identity_xonly_hex.as_str(),
            local_announcement.nostr_identity_xonly_hex.as_str(),
        )
    };

    let salt_str = format!("CIVICv2-BLE-SESSION|{low_id}|{high_id}");
    let hk = Hkdf::<Sha256>::new(Some(salt_str.as_bytes()), shared.raw_secret_bytes());
    let mut k_low_to_high = [0_u8; 32];
    let mut k_high_to_low = [0_u8; 32];
    hk.expand(b"dir-low-to-high", &mut k_low_to_high)
        .map_err(|_| RouterTransportError::BleSessionCryptoError)?;
    hk.expand(b"dir-high-to-low", &mut k_high_to_low)
        .map_err(|_| RouterTransportError::BleSessionCryptoError)?;

    let (tx_key, rx_key) = if local_is_lower {
        (k_low_to_high, k_high_to_low)
    } else {
        (k_high_to_low, k_low_to_high)
    };

    Ok(BleNoiseSession {
        remote_nostr_pubkey_hex: remote_announcement.nostr_identity_xonly_hex.clone(),
        tx_key,
        rx_key,
        tx_counter: 0,
        rx_highest_counter: None,
    })
}

impl BleNoiseSession {
    /// Encrypts a BLE/Wi-Fi Direct mesh frame with a monotonic 64-bit counter nonce.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, RouterTransportError> {
        let counter = self.tx_counter;
        self.tx_counter = self.tx_counter.saturating_add(1);

        let mut nonce_12 = [0_u8; 12];
        nonce_12[4..12].copy_from_slice(&counter.to_be_bytes());

        let cipher = ChaCha20Poly1305::new(&Key::from(self.tx_key));
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce_12),
                Payload {
                    msg: plaintext,
                    aad: BLE_MESH_AAD,
                },
            )
            .map_err(|_| RouterTransportError::BleSessionCryptoError)?;

        let mut frame = Vec::with_capacity(8 + ct.len());
        frame.extend_from_slice(&counter.to_be_bytes());
        frame.extend_from_slice(&ct);
        Ok(frame)
    }

    /// Decrypts a BLE/Wi-Fi Direct mesh frame and enforces strict anti-replay counter monotonicity.
    pub fn decrypt_frame(&mut self, wire_frame: &[u8]) -> Result<Vec<u8>, RouterTransportError> {
        if wire_frame.len() < 8 + 16 {
            return Err(RouterTransportError::BleSessionCryptoError);
        }
        let counter = u64::from_be_bytes([
            wire_frame[0],
            wire_frame[1],
            wire_frame[2],
            wire_frame[3],
            wire_frame[4],
            wire_frame[5],
            wire_frame[6],
            wire_frame[7],
        ]);
        if let Some(prev) = self.rx_highest_counter {
            if counter <= prev {
                return Err(RouterTransportError::BleSessionCryptoError);
            }
        }

        let mut nonce_12 = [0_u8; 12];
        nonce_12[4..12].copy_from_slice(&counter.to_be_bytes());
        let cipher = ChaCha20Poly1305::new(&Key::from(self.rx_key));
        let pt = cipher
            .decrypt(
                &Nonce::from(nonce_12),
                Payload {
                    msg: &wire_frame[8..],
                    aad: BLE_MESH_AAD,
                },
            )
            .map_err(|_| RouterTransportError::BleSessionCryptoError)?;

        self.rx_highest_counter = Some(counter);
        Ok(pt)
    }
}

/// Compact 32-byte (`256-bit`, `k = 3` hash probes) Bloom filter exchanged when two
/// citizen phones pass within BLE range during an internet blackout so only missing
/// civic events are transmitted over the air.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleEventBloomFilter {
    pub bits: [u8; 32],
}

impl Default for BleEventBloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl BleEventBloomFilter {
    pub const fn new() -> Self {
        Self { bits: [0_u8; 32] }
    }

    pub fn insert_event_id(&mut self, event_id: &[u8; 32]) {
        for idx in Self::probe_indices(event_id) {
            self.bits[idx / 8] |= 1_u8 << (idx % 8);
        }
    }

    pub fn might_contain(&self, event_id: &[u8; 32]) -> bool {
        Self::probe_indices(event_id)
            .into_iter()
            .all(|idx| (self.bits[idx / 8] & (1_u8 << (idx % 8))) != 0)
    }

    const fn probe_indices(event_id: &[u8; 32]) -> [usize; 3] {
        // Event IDs are already uniform SHA-256 digests; draw 3 independent 8-bit positions (0..256)
        [
            event_id[0] as usize,
            event_id[11] as usize,
            event_id[23] as usize,
        ]
    }
}
