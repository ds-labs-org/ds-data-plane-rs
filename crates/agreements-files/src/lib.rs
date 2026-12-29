//! Agreements from one file, signed by the deployment pipeline: no trust service is needed.
//!
//! The file names the callers with their keys, the assets, and the policy of each caller on an
//! asset. A caller signs a short token itself, for one asset. The design is *The signed files* in
//! `docs/architecture/connectors/runtime.md` of `contreforts-architecture`.
//!
//! **A refused file doesn't replace the one in use,** which goes on until it expires.

mod file;
mod source;

pub use file::{
    Agreement, AgreementsFile, AssetEntry, CallerEntry, EventsEntry, FileError, PublicKey, sign,
};
pub use source::{
    CheckAssets, Settings, SignedFiles, Status, caller_token, check_event_token, listing_token,
};
