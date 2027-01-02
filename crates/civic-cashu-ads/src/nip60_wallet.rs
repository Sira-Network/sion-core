use crate::errors::CashuAdsError;
use crate::nut10_p2pk::{
    secret_to_compressed_sec1_hex, sign_nut11_p2pk_proof, verify_nut11_p2pk_proof, CashuProof,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use civic_storage_duress::vault::PrimarySecretsBundle;
use civic_types::ads_cvm::CurrencyUnit;
use civic_types::kinds::CivicEventKind;
use core::fmt;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Standard `NIP-60` / `NIP-61` Nostr event kinds.
pub const NIP60_WALLET_KIND: u16 = 17375;
pub const NIP60_TOKEN_KIND: u16 = 7375;
pub const NIP60_HISTORY_KIND: u16 = 7376;
pub const NIP61_INFO_KIND: u16 = 10019;

const NIP60_SELF_ENC_AAD: &[u8] = b"CIVICv2-NIP60-WALLET-SELF-AEAD";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Nip60SpendDirection {
    In,
    Out,
}

/// `NIP-61` (`kind: 10019`) public Nutzap receiving preferences event.
/// Tells local ad campaigns and ContextVM callers which mints and dedicated P2PK pubkey
/// (`02...`/`03...` compressed SEC1) this citizen wallet accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nip61NutzapInfoEvent {
    pub relays: Vec<String>,
    pub mints: Vec<(String, Vec<CurrencyUnit>)>,
    pub p2pk_compressed_pubkey_hex: String,
}

impl Nip61NutzapInfoEvent {
    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        let mut tags = Vec::new();
        for r in &self.relays {
            tags.push(vec!["relay".to_string(), r.clone()]);
        }
        for (mint_url, units) in &self.mints {
            let mut row = vec!["mint".to_string(), mint_url.clone()];
            for u in units {
                row.push(unit_to_nip60_slug(*u).to_string());
            }
            tags.push(row);
        }
        tags.push(vec![
            "pubkey".to_string(),
            self.p2pk_compressed_pubkey_hex.clone(),
        ]);
        tags
    }
}

/// `NIP-60` (`kind: 17375`) replaceable encrypted wallet configuration event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nip60EncryptedWalletEvent {
    pub kind: u16,
    pub nonce_12: [u8; 12],
    pub encrypted_content_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TokenPlaintextPayload {
    mint: String,
    unit: CurrencyUnit,
    proofs: Vec<CashuProof>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    del: Vec<String>,
}

/// `NIP-60` (`kind: 7375`) encrypted unspent proofs event with `del` rollover references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nip60EncryptedTokenEvent {
    pub token_event_id: String,
    pub kind: u16,
    pub nonce_12: [u8; 12],
    pub encrypted_content_base64: String,
}

/// `NIP-60` (`kind: 7376`) optional encrypted spending/redemption history event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nip60SpendHistoryEvent {
    pub kind: u16,
    pub nonce_12: [u8; 12],
    pub encrypted_content_base64: String,
    /// Public or inner references (`["e", "<event_id>", "", "created"|"destroyed"|"redeemed"]`).
    pub event_markers: Vec<(String, String)>,
}

/// `NIP-61` (`kind: 9321`) P2PK Nutzap event published on Nostr to pay mobile micro-relays,
/// active voters, or `NIP-75` street-repair Zap Goals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nip61NutzapEvent {
    pub nutzap_event_id_hex: String,
    pub mint_url: String,
    pub unit: CurrencyUnit,
    pub recipient_nostr_pubkey_hex: String,
    pub target_event_id_hex: Option<String>,
    pub comment: String,
    pub proofs: Vec<CashuProof>,
}

impl Nip61NutzapEvent {
    pub const KIND: CivicEventKind = CivicEventKind::CashuNutzap;

    pub fn total_amount(&self) -> u64 {
        self.proofs.iter().map(|p| p.amount).sum()
    }

    pub fn to_nostr_tags(&self) -> Result<Vec<Vec<String>>, CashuAdsError> {
        let mut tags = Vec::with_capacity(self.proofs.len() + 4);
        for p in &self.proofs {
            let p_json = serde_json::to_string(p)
                .map_err(|e| CashuAdsError::InvalidNutzap(e.to_string()))?;
            tags.push(vec!["proof".to_string(), p_json]);
        }
        tags.push(vec!["u".to_string(), self.mint_url.clone()]);
        tags.push(vec![
            "unit".to_string(),
            unit_to_nip60_slug(self.unit).to_string(),
        ]);
        if let Some(ev_id) = &self.target_event_id_hex {
            tags.push(vec!["e".to_string(), ev_id.clone()]);
        }
        tags.push(vec![
            "p".to_string(),
            self.recipient_nostr_pubkey_hex.clone(),
        ]);
        Ok(tags)
    }
}

pub const fn unit_to_nip60_slug(unit: CurrencyUnit) -> &'static str {
    match unit {
        CurrencyUnit::Sat => "sat",
        CurrencyUnit::Msat => "msat",
        CurrencyUnit::UsdCents => "usd",
        CurrencyUnit::InrPaise => "inr",
    }
}

/// Non-custodial `NIP-60` multi-unit Cashu wallet runtime.
///
/// Security isolation (per `NIP-60` spec): derives a dedicated `nutzap_p2pk_secret` completely
/// separate from the citizen's `FROSTR` Nostr identity key, plus a separate `wallet_aead_key`
/// for encrypting `kinds: 17375, 7375, 7376` relay backup events.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Nip60WalletState {
    nutzap_p2pk_secret: [u8; 32],
    wallet_aead_key: [u8; 32],
    #[zeroize(skip)]
    nutzap_p2pk_compressed_hex: String,
    #[zeroize(skip)]
    trusted_mints: Vec<String>,
    /// Active unspent token buckets keyed by `token_event_id -> (mint, unit, proofs)`.
    #[zeroize(skip)]
    unspent_buckets: BTreeMap<String, (String, CurrencyUnit, Vec<CashuProof>)>,
    /// Bounded SHA-256 registry of redeemed Nutzap proof secrets (prevents double-redeem).
    #[zeroize(skip)]
    spent_nutzap_secrets: std::collections::BTreeSet<String>,
}

impl fmt::Debug for Nip60WalletState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Nip60WalletState")
            .field("p2pk_pubkey", &self.nutzap_p2pk_compressed_hex)
            .field("trusted_mints", &self.trusted_mints)
            .field("active_token_buckets", &self.unspent_buckets.len())
            .finish()
    }
}

impl Nip60WalletState {
    /// Derives the citizen's `NIP-60` wallet keys from Module 2's duress-protected
    /// `PrimarySecretsBundle.cashu_wallet_seed`.
    pub fn from_duress_bundle(
        bundle: &PrimarySecretsBundle,
        trusted_mints: Vec<String>,
    ) -> Result<Self, CashuAdsError> {
        Self::from_raw_seed(&bundle.cashu_wallet_seed, trusted_mints)
    }

    pub fn from_raw_seed(
        wallet_seed: &[u8; 32],
        trusted_mints: Vec<String>,
    ) -> Result<Self, CashuAdsError> {
        let hk = Hkdf::<Sha256>::new(Some(b"CIVICv2-NIP60-WALLET-KDF"), wallet_seed);
        let mut nutzap_p2pk_secret = [0_u8; 32];
        let mut wallet_aead_key = [0_u8; 32];
        hk.expand(b"nip60-dedicated-p2pk-privkey", &mut nutzap_p2pk_secret)
            .map_err(|_| CashuAdsError::WalletCryptoError("HKDF p2pk".to_string()))?;
        hk.expand(b"nip60-relay-state-aead-key", &mut wallet_aead_key)
            .map_err(|_| CashuAdsError::WalletCryptoError("HKDF aead".to_string()))?;

        let nutzap_p2pk_compressed_hex = secret_to_compressed_sec1_hex(&nutzap_p2pk_secret)?;
        Ok(Self {
            nutzap_p2pk_secret,
            wallet_aead_key,
            nutzap_p2pk_compressed_hex,
            trusted_mints,
            unspent_buckets: BTreeMap::new(),
            spent_nutzap_secrets: std::collections::BTreeSet::new(),
        })
    }

    #[inline]
    pub fn nutzap_p2pk_pubkey_hex(&self) -> &str {
        &self.nutzap_p2pk_compressed_hex
    }

    /// Publishes `NIP-61` (`kind: 10019`) Nutzap discovery info.
    pub fn export_nutzap_info_event(&self, relays: Vec<String>) -> Nip61NutzapInfoEvent {
        let units = vec![
            CurrencyUnit::Sat,
            CurrencyUnit::UsdCents,
            CurrencyUnit::InrPaise,
        ];
        let mints = self
            .trusted_mints
            .iter()
            .map(|m| (m.clone(), units.clone()))
            .collect();
        Nip61NutzapInfoEvent {
            relays,
            mints,
            p2pk_compressed_pubkey_hex: self.nutzap_p2pk_compressed_hex.clone(),
        }
    }

    /// Exports the `NIP-60` (`kind: 17375`) encrypted wallet metadata event containing
    /// `[["privkey", "<hex>"], ["mint", "..."]]`.
    pub fn export_encrypted_wallet_event(&self) -> Result<Nip60EncryptedWalletEvent, CashuAdsError> {
        let mut pairs = vec![vec![
            "privkey".to_string(),
            hex::encode(self.nutzap_p2pk_secret),
        ]];
        for m in &self.trusted_mints {
            pairs.push(vec!["mint".to_string(), m.clone()]);
        }
        let mut pt = serde_json::to_vec(&pairs)
            .map_err(|e| CashuAdsError::WalletCryptoError(e.to_string()))?;
        let (nonce_12, encrypted_content_base64) = self.encrypt_self(&pt)?;
        pt.zeroize();
        Ok(Nip60EncryptedWalletEvent {
            kind: NIP60_WALLET_KIND,
            nonce_12,
            encrypted_content_base64,
        })
    }

    /// Computes total unspent balance for `(mint_url, unit)`.
    pub fn balance(&self, mint_url: &str, unit: CurrencyUnit) -> u64 {
        self.unspent_buckets
            .values()
            .filter(|(m, u, _)| m == mint_url && *u == unit)
            .flat_map(|(_, _, proofs)| proofs.iter().map(|p| p.amount))
            .sum()
    }

    /// Credits freshly minted/swapped proofs as a new `NIP-60` (`kind: 7375`) encrypted token event.
    pub fn record_minted_proofs(
        &mut self,
        token_event_id: String,
        mint_url: String,
        unit: CurrencyUnit,
        proofs: Vec<CashuProof>,
        destroyed_token_event_ids: Vec<String>,
    ) -> Result<Nip60EncryptedTokenEvent, CashuAdsError> {
        let payload = TokenPlaintextPayload {
            mint: mint_url.clone(),
            unit,
            proofs: proofs.clone(),
            del: destroyed_token_event_ids,
        };
        let pt = serde_json::to_vec(&payload)
            .map_err(|e| CashuAdsError::WalletCryptoError(e.to_string()))?;
        let (nonce_12, encrypted_content_base64) = self.encrypt_self(&pt)?;

        self.unspent_buckets
            .insert(token_event_id.clone(), (mint_url, unit, proofs));

        Ok(Nip60EncryptedTokenEvent {
            token_event_id,
            kind: NIP60_TOKEN_KIND,
            nonce_12,
            encrypted_content_base64,
        })
    }

    /// Restores an unspent `kind: 7375` token bucket from relay backup into local memory.
    pub fn import_encrypted_token_event(
        &mut self,
        ev: &Nip60EncryptedTokenEvent,
    ) -> Result<u64, CashuAdsError> {
        let pt = self.decrypt_self(&ev.nonce_12, &ev.encrypted_content_base64)?;
        let parsed: TokenPlaintextPayload = serde_json::from_slice(&pt)
            .map_err(|e| CashuAdsError::WalletCryptoError(e.to_string()))?;
        for old_id in &parsed.del {
            self.unspent_buckets.remove(old_id);
        }
        let sum: u64 = parsed.proofs.iter().map(|p| p.amount).sum();
        self.unspent_buckets.insert(
            ev.token_event_id.clone(),
            (parsed.mint, parsed.unit, parsed.proofs),
        );
        Ok(sum)
    }

    /// Spends `spend_amount` from `(mint_url, unit)` following the exact `NIP-60` rollover flow:
    /// 1. Selects unspent `kind: 7375` buckets covering `spend_amount`.
    /// 2. Removes destroyed buckets, rolls over any unspent change proofs into a new `kind: 7375`
    ///    event referencing `del: [destroyed_ids...]`.
    /// 3. Emits a `kind: 7376` encrypted spend history event (`direction: "out"`).
    pub fn spend_with_rollover(
        &mut self,
        mint_url: &str,
        unit: CurrencyUnit,
        spend_amount: u64,
        rollover_token_event_id: String,
    ) -> Result<
        (
            Vec<CashuProof>,
            Option<Nip60EncryptedTokenEvent>,
            Nip60SpendHistoryEvent,
        ),
        CashuAdsError,
    > {
        let avail = self.balance(mint_url, unit);
        if avail < spend_amount {
            return Err(CashuAdsError::InsufficientWalletBalance {
                mint: mint_url.to_string(),
                unit,
                needed: spend_amount,
                available: avail,
            });
        }

        let matching_ids: Vec<String> = self
            .unspent_buckets
            .iter()
            .filter(|(_, (m, u, _))| m == mint_url && *u == unit)
            .map(|(k, _)| k.clone())
            .collect();

        let mut plan_buckets = Vec::new();
        let mut plan_acc = 0_u64;
        for bid in &matching_ids {
            if plan_acc >= spend_amount {
                break;
            }
            if let Some((_, _, proofs)) = self.unspent_buckets.get(bid) {
                plan_buckets.push(bid.clone());
                for p in proofs {
                    if plan_acc < spend_amount {
                        plan_acc = plan_acc.saturating_add(p.amount);
                    }
                }
            }
        }
        if plan_acc > spend_amount {
            return Err(CashuAdsError::WalletCryptoError(
                "exact proof denomination split required from mint before spend".to_string(),
            ));
        }

        let mut destroyed_ids = Vec::new();
        let mut selected_proofs = Vec::new();
        let mut change_proofs = Vec::new();
        let mut accumulated = 0_u64;

        for bid in plan_buckets {
            if let Some((_, _, proofs)) = self.unspent_buckets.remove(&bid) {
                destroyed_ids.push(bid);
                for p in proofs {
                    if accumulated < spend_amount {
                        accumulated += p.amount;
                        selected_proofs.push(p);
                    } else {
                        change_proofs.push(p);
                    }
                }
            }
        }

        let mut markers: Vec<(String, String)> = destroyed_ids
            .iter()
            .map(|id| (id.clone(), "destroyed".to_string()))
            .collect();

        let rollover_event = if !change_proofs.is_empty() {
            markers.push((rollover_token_event_id.clone(), "created".to_string()));
            Some(self.record_minted_proofs(
                rollover_token_event_id,
                mint_url.to_string(),
                unit,
                change_proofs,
                destroyed_ids,
            )?)
        } else {
            None
        };

        let history = self.build_history_event(
            Nip60SpendDirection::Out,
            spend_amount,
            unit,
            markers,
        )?;
        Ok((selected_proofs, rollover_event, history))
    }

    /// Redeems an incoming `NIP-61` (`kind: 9321`) P2PK Nutzap addressed to this citizen wallet:
    /// signs every `NUT-11` P2PK proof with `self.nutzap_p2pk_secret`, verifies the witness,
    /// stores the unlocked proofs in a new `kind: 7375` bucket, and emits a `kind: 7376`
    /// `redeemed` history event.
    pub fn redeem_incoming_nutzap(
        &mut self,
        nutzap: &Nip61NutzapEvent,
        new_token_event_id: String,
        now_utc: i64,
    ) -> Result<(Vec<CashuProof>, Nip60EncryptedTokenEvent, Nip60SpendHistoryEvent), CashuAdsError>
    {
        if !self.trusted_mints.iter().any(|m| m == &nutzap.mint_url) {
            return Err(CashuAdsError::InvalidNutzap(format!(
                "untrusted Nutzap mint '{}'",
                nutzap.mint_url
            )));
        }
        if nutzap.proofs.is_empty() {
            return Err(CashuAdsError::InvalidNutzap(
                "Nutzap contains zero proofs".to_string(),
            ));
        }

        let mut secret_hashes = Vec::with_capacity(nutzap.proofs.len());
        for p in &nutzap.proofs {
            let sh = p.secret_sha256_hex();
            if self.spent_nutzap_secrets.contains(&sh) {
                return Err(CashuAdsError::DuplicateSpendOrImpression(sh));
            }
            secret_hashes.push(sh);
        }
        let mut unlocked_proofs = nutzap.proofs.clone();
        for p in &mut unlocked_proofs {
            sign_nut11_p2pk_proof(p, &self.nutzap_p2pk_secret)?;
            verify_nut11_p2pk_proof(p, now_utc)?;
        }
        for sh in secret_hashes {
            if self.spent_nutzap_secrets.len() >= 65_536 {
                if let Some(oldest) = self.spent_nutzap_secrets.iter().next().cloned() {
                    self.spent_nutzap_secrets.remove(&oldest);
                }
            }
            self.spent_nutzap_secrets.insert(sh);
        }

        let amount = nutzap.total_amount();
        let token_ev = self.record_minted_proofs(
            new_token_event_id.clone(),
            nutzap.mint_url.clone(),
            nutzap.unit,
            unlocked_proofs.clone(),
            vec![],
        )?;

        let markers = vec![
            (nutzap.nutzap_event_id_hex.clone(), "redeemed".to_string()),
            (new_token_event_id, "created".to_string()),
        ];
        let history =
            self.build_history_event(Nip60SpendDirection::In, amount, nutzap.unit, markers)?;

        Ok((unlocked_proofs, token_ev, history))
    }

    fn build_history_event(
        &self,
        direction: Nip60SpendDirection,
        amount: u64,
        unit: CurrencyUnit,
        event_markers: Vec<(String, String)>,
    ) -> Result<Nip60SpendHistoryEvent, CashuAdsError> {
        let dir_str = match direction {
            Nip60SpendDirection::In => "in",
            Nip60SpendDirection::Out => "out",
        };
        let mut inner_tags = vec![
            vec!["direction".to_string(), dir_str.to_string()],
            vec!["amount".to_string(), amount.to_string()],
            vec!["unit".to_string(), unit_to_nip60_slug(unit).to_string()],
        ];
        for (ev_id, marker) in &event_markers {
            inner_tags.push(vec![
                "e".to_string(),
                ev_id.clone(),
                String::new(),
                marker.clone(),
            ]);
        }
        let pt = serde_json::to_vec(&inner_tags)
            .map_err(|e| CashuAdsError::WalletCryptoError(e.to_string()))?;
        let (nonce_12, encrypted_content_base64) = self.encrypt_self(&pt)?;

        Ok(Nip60SpendHistoryEvent {
            kind: NIP60_HISTORY_KIND,
            nonce_12,
            encrypted_content_base64,
            event_markers,
        })
    }

    fn encrypt_self(&self, plaintext: &[u8]) -> Result<([u8; 12], String), CashuAdsError> {
        let cipher = ChaCha20Poly1305::new(&Key::from(self.wallet_aead_key));
        let mut nonce = [0_u8; 12];
        getrandom::fill(&mut nonce)
            .map_err(|e| CashuAdsError::WalletCryptoError(e.to_string()))?;
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: NIP60_SELF_ENC_AAD,
                },
            )
            .map_err(|_| CashuAdsError::WalletCryptoError("AEAD seal".to_string()))?;
        Ok((nonce, STANDARD.encode(ct)))
    }

    fn decrypt_self(&self, nonce: &[u8; 12], ct_b64: &str) -> Result<Vec<u8>, CashuAdsError> {
        let ct = STANDARD
            .decode(ct_b64)
            .map_err(|e| CashuAdsError::WalletCryptoError(e.to_string()))?;
        let cipher = ChaCha20Poly1305::new(&Key::from(self.wallet_aead_key));
        cipher
            .decrypt(
                &Nonce::from(*nonce),
                Payload {
                    msg: &ct,
                    aad: NIP60_SELF_ENC_AAD,
                },
            )
            .map_err(|_| CashuAdsError::WalletCryptoError("AEAD open".to_string()))
    }
}
