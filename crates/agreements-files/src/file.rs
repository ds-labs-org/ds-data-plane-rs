use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, TimeDelta, Utc};
use data_plane_runtime::{Access, Asset, OdrlPolicy, OperationRef, Subscription};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

/// In the header of the signature, so that nothing else signed with this key passes for a file.
const TYPE: &str = "contreforts-agreements";
/// How far ahead the clock of the pipeline may be.
const MAX_CLOCK_AHEAD: TimeDelta = TimeDelta::minutes(5);

#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("the file can't be read: {0}")]
    Read(#[from] std::io::Error),
    #[error("no known key signed this file")]
    Signature,
    #[error("the content can't be read: {0}")]
    Content(String),
    #[error("it is for {0:?}, another data plane")]
    OtherDataPlane(String),
    #[error("it expired on {0}")]
    Expired(DateTime<Utc>),
    #[error("it is dated in the future, {0}")]
    Future(DateTime<Utc>),
    #[error(
        "number {0} is lower than the last one accepted, or was already used by another content"
    )]
    Number(u64),
    #[error(transparent)]
    Memory(#[from] data_plane_runtime::MemoryError),
}

/// What the pipeline signs. A field that isn't known is refused, not ignored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgreementsFile {
    /// The name of the data plane that it is for.
    pub proxy: String,
    /// Only grows.
    pub number: u64,
    pub issued: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub callers: Vec<CallerEntry>,
    pub assets: Vec<AssetEntry>,
    pub agreements: Vec<Agreement>,
    /// Who receives the events of an asset, and where.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<EventsEntry>,
}

/// Two entries with one name are one caller with two keys, while it changes its key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerEntry {
    pub name: String,
    pub key: PublicKey,
}

/// An Ed25519 public key as a JWK. A private one, with `d`, is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    kty: String,
    crv: String,
    x: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetEntry {
    pub id: String,
    pub target: String,
    /// Each as `matrix.notify@1`.
    pub operations: Vec<String>,
    /// The kinds of events that it gives, each as `matrix.message@1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<String>,
    /// For the connector. Only signed, not encrypted: no secret here.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub settings: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    /// The name of a caller.
    pub caller: String,
    /// The id of an asset.
    pub asset: String,
    pub policy: Value,
}

/// The caller also needs an agreement on the asset, whose policy permits `read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsEntry {
    /// The name of a caller.
    pub caller: String,
    /// The id of an asset.
    pub asset: String,
    /// The address of the caller, which gets every event of this asset.
    pub push: String,
}

impl PublicKey {
    /// The public half of `key`.
    pub fn of(key: &EncodingKey) -> Result<Self, String> {
        let jwk = Jwk::from_encoding_key(key, Algorithm::EdDSA).map_err(|e| e.to_string())?;
        let mut jwk = serde_json::to_value(jwk).map_err(|e| e.to_string())?;
        let public = ["kty", "crv", "x"].map(|m| (m.to_owned(), jwk[m].take()));
        serde_json::from_value(Value::Object(public.into_iter().collect()))
            .map_err(|e| e.to_string())
    }

    pub(crate) fn decoding(&self) -> Result<DecodingKey, String> {
        if (self.kty.as_str(), self.crv.as_str()) != ("OKP", "Ed25519") {
            return Err(format!("a key is {} {}, not Ed25519", self.kty, self.crv));
        }
        let key = DecodingKey::from_ed_components(&self.x).map_err(|e| e.to_string())?;
        // 32 bytes, in 43 characters of base64 without padding.
        match self.x.len() {
            43 => Ok(key),
            _ => Err("a key isn't 32 bytes long".into()),
        }
    }
}

/// A file whose content is right, ready to answer.
pub(crate) struct Agreements {
    pub number: u64,
    pub expires: DateTime<Utc>,
    pub callers: HashMap<String, Vec<DecodingKey>>,
    /// Those without an agreement too.
    pub assets: Vec<Asset>,
    /// By caller, then asset.
    pub accesses: HashMap<(String, String), (Asset, Value)>,
    pub subscriptions: Vec<Subscription>,
}

/// The content of a signed file, if one of `keys` signed it.
pub(crate) fn verify(signed: &str, keys: &[DecodingKey]) -> Result<AgreementsFile, FileError> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    // It has dates of its own, and no claim of a JWT.
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    for key in keys {
        // As `Value` first: a wrong content isn't a wrong signature.
        let Ok(data) = jsonwebtoken::decode::<Value>(signed, key, &validation) else {
            continue;
        };
        if data.header.typ.as_deref() != Some(TYPE) {
            return Err(FileError::Content("it isn't a file of agreements".into()));
        }
        return serde_json::from_value(data.claims).map_err(|e| FileError::Content(e.to_string()));
    }
    Err(FileError::Signature)
}

impl AgreementsFile {
    /// Checks all but the signature and the number.
    pub(crate) fn check(
        self,
        data_plane: &str,
        now: DateTime<Utc>,
    ) -> Result<Agreements, FileError> {
        if self.proxy != data_plane {
            return Err(FileError::OtherDataPlane(self.proxy));
        }
        if self.issued > now + MAX_CLOCK_AHEAD {
            return Err(FileError::Future(self.issued));
        }
        if self.expires <= now {
            return Err(FileError::Expired(self.expires));
        }
        self.content().map_err(FileError::Content)
    }

    fn content(self) -> Result<Agreements, String> {
        let mut callers: HashMap<String, Vec<DecodingKey>> = HashMap::new();
        for caller in &self.callers {
            if caller.name.is_empty() {
                return Err("a caller has no name".into());
            }
            // Its name would prove nothing.
            let shared =
                |other: &&CallerEntry| other.key == caller.key && other.name != caller.name;
            if let Some(other) = self.callers.iter().find(shared) {
                return Err(format!(
                    "{} and {} have the same key",
                    caller.name, other.name
                ));
            }
            let key = caller
                .key
                .decoding()
                .map_err(|e| format!("{}: {e}", caller.name))?;
            callers.entry(caller.name.clone()).or_default().push(key);
        }
        let mut assets: BTreeMap<String, Asset> = BTreeMap::new();
        for entry in self.assets {
            let read = |all: &[String]| -> Result<Vec<OperationRef>, String> {
                let all = all.iter().map(|o| o.parse());
                all.collect::<Result<_, _>>()
                    .map_err(|e: String| format!("{}: {e}", entry.id))
            };
            let (operations, events) = (read(&entry.operations)?, read(&entry.events)?);
            let asset = Asset {
                id: entry.id.clone(),
                target: entry.target,
                operations,
                events,
                settings: entry.settings,
            };
            if assets.insert(entry.id.clone(), asset).is_some() {
                return Err(format!("the asset {} is there twice", entry.id));
            }
        }
        let mut accesses = HashMap::new();
        for Agreement {
            caller,
            asset,
            policy,
        } in self.agreements
        {
            let what = format!("agreement of {caller} on {asset}");
            if !callers.contains_key(&caller) {
                return Err(format!("{what}: no such caller"));
            }
            let found = assets.get(&asset).ok_or(format!("{what}: no such asset"))?;
            OdrlPolicy::check(&policy).map_err(|e| format!("{what}: {e}"))?;
            let access = (found.clone(), policy);
            if accesses.insert((caller, asset), access).is_some() {
                return Err(format!("{what}: there are two"));
            }
        }
        let mut subscriptions: Vec<Subscription> = vec![];
        for EventsEntry {
            caller,
            asset,
            push,
        } in self.events
        {
            let what = format!("events of {asset} for {caller}");
            let key = (caller, asset);
            let access = accesses.get(&key);
            let (asset, policy) = access.ok_or(format!("{what}: no such agreement"))?;
            if asset.events.is_empty() {
                return Err(format!("{what}: the asset gives none"));
            }
            check_address(&push).map_err(|e| format!("{what}: {e}"))?;
            let access = Access {
                caller: key.0,
                asset: asset.clone(),
                policy: policy.clone(),
            };
            let same = |s: &Subscription| {
                (&s.access.caller, &s.access.asset.id) == (&access.caller, &access.asset.id)
            };
            if subscriptions.iter().any(same) {
                return Err(format!("{what}: there are two"));
            }
            subscriptions.push(Subscription { access, push });
        }
        Ok(Agreements {
            number: self.number,
            expires: self.expires,
            callers,
            assets: assets.into_values().collect(),
            accesses,
            subscriptions,
        })
    }
}

fn check_address(push: &str) -> Result<(), String> {
    let url = Url::parse(push).map_err(|e| format!("{push:?}: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return Err(format!("{push:?} isn't an http address"));
    }
    // The file isn't encrypted.
    match url.username().is_empty() && url.password().is_none() {
        true => Ok(()),
        false => Err("the address has a password in it".into()),
    }
}

/// Signs a file, as a compact JWS (Ed25519). Refuses one that its data plane would refuse, but for
/// its number, and for what its connector asks of the assets.
pub fn sign(file: &AgreementsFile, key: &EncodingKey) -> Result<String, FileError> {
    file.clone().check(&file.proxy, Utc::now())?;
    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some(TYPE.into());
    jsonwebtoken::encode(&header, file, key).map_err(|e| FileError::Content(e.to_string()))
}
