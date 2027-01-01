use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, TimeDelta, Utc};
use data_plane_runtime::{Access, Asset, OdrlPolicy, OperationRef, Subscription};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use url::Url;

#[cfg(feature = "security-key")]
use crate::security_key::{Assertion, SecurityKey};
#[cfg(feature = "security-key")]
use crate::unique;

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
    /// By a security key. With the reason.
    #[error("the approval of this file doesn't count: {0}")]
    Approval(String),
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

/// A key that signs the files: the one of a program, or the security key of a person, who signs in a
/// browser. As JSON, a JWK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Value", into = "Value")]
pub enum PipelineKey {
    Program(PublicKey),
    #[cfg(feature = "security-key")]
    Person(SecurityKey),
}

impl From<PublicKey> for PipelineKey {
    fn from(key: PublicKey) -> Self {
        Self::Program(key)
    }
}

impl TryFrom<Value> for PipelineKey {
    type Error = String;

    fn try_from(key: Value) -> Result<Self, String> {
        if key["kty"] != "EC" {
            let key = serde_json::from_value(key).map_err(|e| e.to_string())?;
            return Ok(Self::Program(key));
        }
        #[cfg(feature = "security-key")]
        return Ok(Self::Person(
            serde_json::from_value(key).map_err(|e| e.to_string())?,
        ));
        #[cfg(not(feature = "security-key"))]
        Err("a security key signs files only with the build feature security-key".into())
    }
}

impl From<PipelineKey> for Value {
    fn from(key: PipelineKey) -> Self {
        let value = match key {
            PipelineKey::Program(key) => serde_json::to_value(key),
            #[cfg(feature = "security-key")]
            PipelineKey::Person(key) => serde_json::to_value(key),
        };
        value.expect("a key is made of texts")
    }
}

impl PipelineKey {
    pub(crate) fn signer(&self) -> Result<SignerKey, String> {
        Ok(match self {
            Self::Program(key) => SignerKey::Program(Box::new(key.decoding()?)),
            #[cfg(feature = "security-key")]
            Self::Person(key) => SignerKey::Person(key.clone()),
        })
    }
}

/// A [`PipelineKey`], ready to check signatures.
pub(crate) enum SignerKey {
    Program(Box<DecodingKey>),
    #[cfg(feature = "security-key")]
    Person(SecurityKey),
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

/// The content of a signed file.
pub(crate) struct Verified {
    pub file: AgreementsFile,
    /// The same each time that this content is signed: the number of a file is for one content.
    pub digest: [u8; 32],
}

/// The content of a signed file, if one of `keys` signed it.
pub(crate) fn verify(signed: &str, keys: &[SignerKey]) -> Result<Verified, FileError> {
    #[cfg(feature = "security-key")]
    if signed.starts_with('{') {
        return verify_sealed(signed, keys);
    }
    let mut validation = Validation::new(Algorithm::EdDSA);
    // It has dates of its own, and no claim of a JWT.
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    for key in keys {
        #[cfg_attr(not(feature = "security-key"), allow(irrefutable_let_patterns))]
        let SignerKey::Program(key) = key else {
            continue;
        };
        // As `Value` first: a wrong content isn't a wrong signature.
        let Ok(data) = jsonwebtoken::decode::<Value>(signed, key, &validation) else {
            continue;
        };
        if data.header.typ.as_deref() != Some(TYPE) {
            return Err(FileError::Content("it isn't a file of agreements".into()));
        }
        let file = serde_json::from_value(data.claims);
        return Ok(Verified {
            file: file.map_err(|e| FileError::Content(e.to_string()))?,
            // Ed25519 always gives the same signature.
            digest: Sha256::digest(signed).into(),
        });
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

/// A file signed by a security key. A JWS can't be: its signature isn't of the content alone.
#[cfg(feature = "security-key")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Sealed {
    typ: String,
    /// The file as the person read it, in base64url.
    payload: String,
    assertion: Assertion,
}

/// What a person signs to approve `file`: the hash of its bytes, after what it is, so that nothing else
/// approved with this key passes for a file. Refuses what [`sign`] refuses, and a member that is there twice.
#[cfg(feature = "security-key")]
pub fn challenge(file: &str) -> Result<[u8; 32], FileError> {
    let content: AgreementsFile =
        unique::from_slice(file.as_bytes()).map_err(|e| FileError::Content(e.to_string()))?;
    let data_plane = content.proxy.clone();
    content.check(&data_plane, Utc::now())?;
    Ok(challenge_of(file.as_bytes()))
}

#[cfg(feature = "security-key")]
fn challenge_of(payload: &[u8]) -> [u8; 32] {
    let hash = Sha256::new().chain_update(TYPE).chain_update([0]);
    hash.chain_update(payload).finalize().into()
}

/// The signed file, from the answer of the browser to [`challenge`]. Refuses one for another file, or without the PIN.
/// Only a data plane, which knows the keys, checks the signature and the page.
#[cfg(feature = "security-key")]
pub fn seal(file: &str, assertion: Assertion) -> Result<String, FileError> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let challenge = challenge(file)?;
    assertion.check(&challenge).map_err(FileError::Approval)?;
    let sealed = Sealed {
        typ: TYPE.into(),
        payload: Base64UrlUnpadded::encode_string(file.as_bytes()),
        assertion,
    };
    serde_json::to_string(&sealed).map_err(|e| FileError::Content(e.to_string()))
}

#[cfg(feature = "security-key")]
fn verify_sealed(signed: &str, keys: &[SignerKey]) -> Result<Verified, FileError> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let content = |e: &dyn std::fmt::Display| FileError::Content(e.to_string());
    let sealed: Sealed = serde_json::from_str(signed).map_err(|e| content(&e))?;
    if sealed.typ != TYPE {
        return Err(FileError::Content("it isn't a file of agreements".into()));
    }
    let payload = Base64UrlUnpadded::decode_vec(&sealed.payload).map_err(|e| content(&e))?;
    let challenge = challenge_of(&payload);
    let mut refused: Vec<String> = vec![];
    for key in keys {
        let SignerKey::Person(key) = key else {
            continue;
        };
        match key.verify(&challenge, &sealed.assertion) {
            Ok(_) => {
                return Ok(Verified {
                    // The page may not have asked `challenge`, which refuses a member twice too.
                    file: unique::from_slice(&payload).map_err(|e| content(&e))?,
                    // Not of the signature, which is another one each time.
                    digest: challenge,
                });
            }
            Err(why) if refused.contains(&why) => {}
            Err(why) => refused.push(why),
        }
    }
    Err(match refused.is_empty() {
        true => FileError::Signature,
        false => FileError::Approval(refused.join("; ")),
    })
}
