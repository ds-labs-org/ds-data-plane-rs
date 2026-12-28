//! The part that every data plane shares: it serves the operations of a connector over HTTP,
//! checks each call, and remembers the writes so that none is made twice.
//!
//! It knows nothing of a given tool, of BPMN, or of how an access is granted:
//!
//! - the tool is behind [`Operation`](contreforts_core::operations::Operation), registered in
//!   [`Operations`];
//! - who may call what comes from an [`AgreementSource`], and [`OdrlPolicy`] decides on its policy.
//!
//! The protocol is *The call*, and the design is *The proxy runtime*, both in
//! `docs/architecture/connectors` of `contreforts-architecture`.

mod agreements;
mod call;
mod description;
mod http;
mod memory;
mod operations;
mod policy;
mod problem;

pub use agreements::{
    Access, AgreementSource, Asset, OperationRef, Policy, PolicyRequest, Refusal,
};
pub use call::DataPlane;
pub use memory::{Memory, MemoryError, RETENTION};
pub use operations::{NotRegistered, Operations, RegistrationError};
pub use policy::OdrlPolicy;
