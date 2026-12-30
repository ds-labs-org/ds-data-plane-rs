//! The part that every data plane shares: it serves the operations of a connector over HTTP,
//! checks each call, and remembers the writes so that none is made twice.
//!
//! It knows nothing of a given tool, of BPMN, or of how an access is granted:
//!
//! - the tool is behind [`Operation`](contreforts_core::operations::Operation), registered in
//!   [`Operations`];
//! - who may call what comes from an [`AgreementSource`], and [`OdrlPolicy`] decides on its policy;
//! - who may see an asset before that comes from its [`Visibility`].
//!
//! [`Events`] goes the other way: it keeps what happens in the tool until each consumer has it.
//!
//! The protocol is *The call*, and the design is *The proxy runtime*, both in
//! `docs/architecture/connectors` of `contreforts-architecture`.

mod agreements;
mod call;
mod catalog;
mod description;
mod events;
mod http;
mod memory;
mod operations;
mod policy;
mod problem;

pub use agreements::{
    Access, AgreementSource, Asset, Listing, OperationRef, Policy, PolicyRequest, Refusal,
};
pub use call::DataPlane;
pub use catalog::{Catalog, Shown, Visibility};
pub use events::{
    EVENT_ACTION, EVENT_LIMIT, Events, NewEvent, NotAccepted, QueueStatus, Recipient, Subscription,
    Subscriptions,
};
pub use memory::notes::Notes;
pub use memory::{Memory, MemoryError, RETENTION};
pub use operations::{EventMeta, NotRegistered, Operations, RegistrationError};
pub use policy::OdrlPolicy;
