//! # `civic-marmot-mls`
//!
//! Marmot Protocol (IETF RFC 9420 MLS semantics mapped to Nostr `kinds: 443, 444, 445, 10051`,
//! replacing deprecated `NIP-EE`) for forward-secret and post-compromise secure civic
//! whistleblower investigations and Resident Welfare Association (RWA) councils.

pub mod errors;
pub mod group_room;
pub mod key_package;
pub mod ratchet_tree;

pub mod prelude {
    pub use crate::errors::MarmotMlsError;
    pub use crate::group_room::{
        MarmotApplicationCiphertext, MarmotCommitBundle, MarmotCommitOperation, MarmotGroupFrame,
        MarmotWelcomeEnvelope, MarmotWhistleblowerRoom,
    };
    pub use crate::key_package::{
        MarmotKeyPackagePrivate, MarmotKeyPackagePublic, MarmotRelayListRecord,
        MARMOT_CIPHERSUITE_SECP256K1_CHACHA20_SHA256,
    };
    pub use crate::ratchet_tree::{EpochSecretSchedule, LeafMemberNode, RatchetTreeState};
}
