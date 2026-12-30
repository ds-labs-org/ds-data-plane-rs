//! Who may call what: given by a source, such as signed files or the dataspace.

use std::fmt;
use std::str::FromStr;

use serde_json::{Map, Value};

/// Finds the access behind a token.
#[async_trait::async_trait]
pub trait AgreementSource: Send + Sync + 'static {
    /// Checks 1 and 2 of *The call*: the token is valid, and its policy is on the list of this
    /// data plane.
    async fn access(&self, token: &str) -> Result<Access, Refusal>;

    /// What the caller of this token may use now. Here the asset of the token: a source whose callers
    /// can ask before they name one gives the others too.
    async fn accesses_of(&self, token: &str) -> Result<Vec<Access>, Refusal> {
        Ok(vec![self.access(token).await?])
    }

    /// Who asks, and what there is to show, for the catalog. Here the asset of the token: a source
    /// whose callers can ask before they name one gives all those of the data plane, also those that
    /// this caller has no agreement on.
    async fn listing(&self, token: &str) -> Result<Listing, Refusal> {
        let access = self.access(token).await?;
        Ok(Listing {
            caller: access.caller,
            assets: vec![access.asset],
        })
    }
}

/// Decides on one call. Check 5 of *The call*, made again at every call.
#[async_trait::async_trait]
pub trait Policy: Send + Sync + 'static {
    async fn decide(&self, request: PolicyRequest<'_>) -> Result<(), Refusal>;
}

/// What an access token opens.
#[derive(Debug, Clone, PartialEq)]
pub struct Access {
    /// The memory of calls belongs to it, so it stays the same when the token is renewed.
    pub caller: String,
    pub asset: Asset,
    /// The ODRL policy of the agreement.
    pub policy: Value,
}

/// Assets, of which [`Visibility`](crate::Visibility) says which ones `caller` is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub caller: String,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub id: String,
    /// What the asset is in the tool, such as a room. Never told to the caller.
    pub target: String,
    pub operations: Vec<OperationRef>,
    /// The kinds of events that it gives, each written like an operation: `matrix.message@1`.
    pub events: Vec<OperationRef>,
    /// For the connector, which reads them. No secret here: an error may show one of them to the caller.
    pub settings: Map<String, Value>,
}

/// An operation in one version, written `matrix.notify@1`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OperationRef {
    pub name: String,
    pub version: u32,
}

impl FromStr for OperationRef {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        text.split_once('@')
            .and_then(|(name, version)| {
                Some(Self {
                    name: Some(name).filter(|n| !n.is_empty())?.into(),
                    version: version.parse().ok()?,
                })
            })
            .ok_or_else(|| format!("{text:?} isn't an operation such as matrix.notify@1"))
    }
}

impl fmt::Display for OperationRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.version)
    }
}

pub struct PolicyRequest<'a> {
    pub access: &'a Access,
    pub operation: &'a str,
    /// The ODRL action of the operation.
    pub action: &'a str,
    pub input: &'a Value,
    /// The chain as received, oldest first, not verified.
    pub mandates: &'a [String],
}

/// A refusal of the trust part. The texts are for the log: the caller only gets the code, and
/// `needs`.
#[derive(Debug, Clone, PartialEq)]
pub enum Refusal {
    /// Unknown, expired or closed.
    Token(String),
    Policy(String),
    MandateRequired {
        needs: Value,
        reason: String,
    },
    Mandate(String),
    /// What is needed to check can't be reached.
    CannotVerify(String),
}
