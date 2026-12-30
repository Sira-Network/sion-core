//! # `civic-cashu-ads`
//!
//! Non-custodial ecash wallet (`NIP-60`), P2PK Nutzap micro-settlements (`NIP-61` / `NUT-10` / `NUT-11`),
//! zero-server privacy-preserving local ad escrow (`kind: 30405`), and neighborhood street-repair
//! crowdfunding (`NIP-75` `kind: 9041`) for Nostr Civic V2.

pub mod ad_escrow_bounties;
pub mod errors;
pub mod nip60_wallet;
pub mod nut10_p2pk;
pub mod settlement_rail;

pub mod prelude {
    pub use crate::ad_escrow_bounties::{
        AdEscrowPool, ImpressionNutzapBundle, WardZapGoalPool,
    };
    pub use crate::errors::CashuAdsError;
    pub use crate::nip60_wallet::{
        Nip60EncryptedTokenEvent, Nip60EncryptedWalletEvent, Nip60SpendDirection,
        Nip60SpendHistoryEvent, Nip60WalletState, Nip61NutzapEvent, Nip61NutzapInfoEvent,
        NIP60_HISTORY_KIND, NIP60_TOKEN_KIND, NIP60_WALLET_KIND, NIP61_INFO_KIND,
    };
    pub use crate::nut10_p2pk::{
        sign_nut11_p2pk_proof, sign_nut11_sig_all_swap, verify_nut11_p2pk_proof,
        verify_nut11_sig_all_swap, CashuProof, Nut10SecretData, Nut11SigFlag, P2pkWitness,
    };
    pub use crate::settlement_rail::{
        CashuHttpMintRail, JurisdictionRailGate, PayoutInstruction, PayoutReceipt,
        PayoutSettlementRail, PayuInrRail, SettlementRegion,
    };
}
