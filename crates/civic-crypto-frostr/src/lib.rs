//! # `civic-crypto-frostr`
//!
//! Cryptographic identity, recovery, and anonymous Sybil-resistance engine for Nostr Civic V2:
//! - **Hierarchical FROSTR (`BIP-340`)**: Splits a citizen's Nostr identity across
//!   `Share #1` (Device Secure Enclave), `Share #2` (Encrypted Personal Cloud), and
//!   `Share #3` (never stored on one server—sub-split `3-of-5` across Citizen Guardian phones).
//! - **Encrypted `NIP-46` Guardian Co-Signing (`kind: 24133`)**: ECDH + ChaCha20-Poly1305
//!   blinded RPC envelopes so Guardians co-sign after verifying an OIDC `zkLogin` proof
//!   without ever seeing the user's email address or full `nsec`.
//! - **Offline `ZK-Residency` & Nullifiers**: Parses signed Electoral Roll / EPIC QR payloads
//!   strictly on-device, proves membership in a Ward Merkle Root, and derives deterministic
//!   per-issue/per-poll nullifiers for 1-person-1-vote accountability.

pub mod errors;
pub mod frost_bip340;
pub mod mnemonic;
pub mod nip44_v2;
pub mod nip46_guardian_rpc;
pub mod voter_qr_residency;
pub mod zk_login_verifier;
pub mod zk_sigma_proofs;
pub mod zk_unlinkable_v3;

pub mod prelude {
    pub use crate::errors::FrostrCryptoError;
    pub use crate::frost_bip340::{
        aggregate_bip340_signature, deal_hierarchical_frostr_keys,
        deal_hierarchical_frostr_keys_from_secret, frost_round1_commit, frost_round2_sign,
        proactive_refresh_guardian_shares, verify_bip340_raw, verify_partial_share,
        HierarchicalKeyDeal, KeySharePackage, NonceCommitment, PartialSignatureShare,
        ParticipantId, PublicVerificationPackage, SigningNoncePair, SigningPackage,
    };
    pub use crate::mnemonic::{
        derive_nostr_secret_from_words_12, entropy_16_to_words, generate_recovery_words_12,
        words_12_to_entropy,
    };
    pub use crate::nip44_v2::{
        nip44_conversation_key, nip44_decrypt, nip44_decrypt_with_conv_key, nip44_encrypt,
        nip44_encrypt_with_nonce,
    };
    pub use crate::nip46_guardian_rpc::{
        GuardianEncryptedEnvelope, GuardianRpcNode, GuardianRpcRequest, GuardianRpcResponse,
    };
    pub use crate::voter_qr_residency::{
        compute_scope_nullifier, generate_zk_residency_proof, verify_zk_residency_proof,
        NullifierRegistry, SignedElectoralQrCredential, WardMerkleProof, WardResidencyMerkleTree,
        ZkResidencyProofBundle, WARD_MERKLE_DEPTH,
    };
    pub use crate::zk_login_verifier::{
        compute_oidc_identity_commitment, compute_oidc_identity_commitment_from_c,
        compute_zklogin_session_nonce, produce_deterministic_zklogin_proof, verify_zklogin_proof,
        OidcProviderConfig, OidcPublicJwkRecord, ZkLoginPublicInputs, ZkLoginStatementProof,
        ZkLoginWitness,
    };
    pub use crate::zk_sigma_proofs::{
        compute_dleq_nullifier, derive_scope_nullifier_from_q, pedersen_commit_sec1,
        residency_commitment_sec1, residency_merkle_leaf_from_c, verify_residency_dleq_hex,
        verify_residency_merkle_dleq_hex, PedersenOpeningProof, ResidencyDleqProof,
        ResidencyMerkleDleqProof, RESIDENCY_MERKLE_DEPTH,
    };
    pub use crate::zk_unlinkable_v3::{
        compute_v3_nullifier, derive_resident_scalar_v3, derive_scope_nullifier_v3,
        hash_to_g1_scope_base, verify_residency_proof_for_circuit_hex, verify_residency_proof_hex,
        verify_residency_unlinkable_v3_hex, BlindIssuanceParamsV3, BlindIssuanceRequestV3,
        BlindIssuanceStateV3, BlindSignatureV3, ResidencyUnlinkableV3Proof, ResidentCredentialV3,
        WardIssuerKeypairV3, WardIssuerPublicKeyV3, CIRCUIT_ID_V2, CIRCUIT_ID_V2_LOCAL_DEV,
        CIRCUIT_ID_V3, CIRCUIT_ID_VMN_DEV,
    };
}
