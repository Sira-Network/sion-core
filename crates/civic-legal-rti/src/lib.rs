//! # `civic-legal-rti`
//!
//! Statutory legal mapping, deterministic constituency health scoring, automated
//! Right to Information (RTI Act, 2005 Section 6 & Section 4(1)(d)) PDF generation,
//! and press/opposition RSS 2.0 + ActivityPub syndication engine.

pub mod chi_cascade;
pub mod errors;
pub mod register_verifier;
pub mod rti_generator;
pub mod syndicator;

pub mod prelude {
    pub use crate::chi_cascade::{
        compile_constituency_scorecard, detect_spatial_escalation_cascades, ConstituencyScorecard,
        EntityLiabilityScore, SystemicFailureAlert, SPATIAL_CASCADE_THRESHOLD,
    };
    pub use crate::errors::LegalRtiError;
    pub use crate::register_verifier::{
        sign_legal_register_approval, verify_multisig_legal_register, MaintainerSignature,
        SignedLegalRegisterEnvelope,
    };
    pub use crate::rti_generator::{
        draft_statutory_rti_application, render_minimal_pdf_bytes, RtiApplicantMode,
        StatutoryRtiDraft,
    };
    pub use crate::syndicator::{
        build_civic_failure_brief, render_activitypub_create_article_json, render_rss20_feed,
        CivicFailureBrief,
    };
}
