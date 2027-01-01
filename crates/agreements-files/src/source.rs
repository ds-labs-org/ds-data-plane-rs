use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use data_plane_runtime::{
    Access, AgreementSource, Asset, Listing, Memory, Refusal, Subscription, Subscriptions,
};
use jsonwebtoken::dangerous::insecure_decode_claims;
use jsonwebtoken::{Algorithm, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

use crate::FileError;
use crate::file::{Agreements, PipelineKey, PublicKey, SignerKey, verify};

/// The longest life of a token that a caller signs, and the difference allowed between two clocks.
const MAX_TOKEN_LIFE: TimeDelta = TimeDelta::minutes(10);
const LEEWAY: TimeDelta = TimeDelta::minutes(1);
/// The pipeline renews a file every week: near its end, something is wrong.
const WARNING: TimeDelta = TimeDelta::days(7);

pub struct Settings {
    pub file: PathBuf,
    /// The name of this data plane, in the file and in the tokens of the callers.
    pub data_plane: String,
    /// The keys of the pipeline. Two while it changes its key.
    pub keys: Vec<PipelineKey>,
    /// The key of this data plane, Ed25519, which signs the tokens of the events that it pushes.
    /// Without it, a file with consumers of events is refused.
    pub event_key: Option<EncodingKey>,
    /// What the connector asks of all the assets of a file, of their targets and their settings.
    /// With an error, which goes in the log, the file is refused.
    pub check: Option<CheckAssets>,
}

pub type CheckAssets = fn(&[Asset]) -> Result<(), String>;

/// The agreements of the last good file.
#[derive(Clone)]
pub struct SignedFiles {
    inner: Arc<Inner>,
}

struct Inner {
    file: PathBuf,
    data_plane: String,
    keys: Vec<SignerKey>,
    event_key: Option<EncodingKey>,
    check: Option<CheckAssets>,
    memory: Arc<Memory>,
    current: RwLock<Arc<Current>>,
    /// One at a time: of two, the older file could be the one left in use.
    reloading: Mutex<()>,
}

struct Current {
    /// Of the file as signed.
    digest: [u8; 32],
    agreements: Agreements,
}

/// For the health page of a data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub number: u64,
    pub expires: DateTime<Utc>,
    /// Less than 7 days are left.
    pub expires_soon: bool,
}

/// In the header of a token of event, so that it doesn't pass for the one of a call.
const EVENT_TOKEN: &str = "contreforts-event";
const EVENT_TOKEN_LIFE: TimeDelta = TimeDelta::minutes(5);

/// What a caller signs, or this data plane for an event: `iss` is who signs, `aud` who receives. The
/// asset is in it because the file may open several to one caller. Without one, the token only lists them.
#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asset: Option<String>,
    exp: i64,
}

impl SignedFiles {
    /// Reads the file. Fails if it is refused: there is no earlier one to go on with.
    pub fn open(settings: Settings, memory: Arc<Memory>) -> Result<Self, FileError> {
        let keys = settings.keys.iter().map(PipelineKey::signer);
        let keys: Vec<SignerKey> = keys.collect::<Result<_, _>>().map_err(FileError::Content)?;
        let events = settings.event_key.is_some();
        let current = load(
            &settings.file,
            &settings.data_plane,
            &keys,
            events,
            settings.check,
            &memory,
            None,
        )?
        .ok_or(FileError::Signature)?;
        tracing::info!(number = current.agreements.number, expires = %current.agreements.expires, "agreements read");
        Ok(Self {
            inner: Arc::new(Inner {
                file: settings.file,
                data_plane: settings.data_plane,
                keys,
                event_key: settings.event_key,
                check: settings.check,
                memory,
                current: RwLock::new(Arc::new(current)),
                reloading: Mutex::new(()),
            }),
        })
    }

    /// Reads the file again. `true` if it has changed and replaces the one in use. An error leaves
    /// that one in use.
    pub fn reload(&self) -> Result<bool, FileError> {
        let inner = &self.inner;
        let _one = inner
            .reloading
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let known = Some(self.current().digest);
        let Some(new) = load(
            &inner.file,
            &inner.data_plane,
            &inner.keys,
            inner.event_key.is_some(),
            inner.check,
            &inner.memory,
            known,
        )?
        else {
            return Ok(false);
        };
        tracing::info!(number = new.agreements.number, expires = %new.agreements.expires, "new agreements");
        *inner
            .current
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(new);
        Ok(true)
    }

    /// Reads the file again from time to time, and warns in the log, once a day, before it expires.
    /// Reads its content each time: a date or a link of the file may say nothing of a change.
    pub fn watch(&self, every: Duration) -> JoinHandle<()> {
        let files = self.clone();
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(every);
            let mut refused = None;
            let mut warned = None;
            loop {
                ticks.tick().await;
                let reloaded = files.clone();
                let result = tokio::task::spawn_blocking(move || reloaded.reload()).await;
                let error = match result {
                    Ok(Ok(_)) => None,
                    Ok(Err(e)) => Some(e.to_string()),
                    Err(e) => Some(e.to_string()),
                };
                // Once for each reason, not at each tick.
                if let Some(error) = &error
                    && refused.as_ref() != Some(error)
                {
                    tracing::error!(
                        error,
                        "new agreements refused: the last good ones stay in use"
                    );
                }
                refused = error;
                let status = files.status();
                let today = Utc::now().date_naive();
                if status.expires_soon && warned != Some(today) {
                    warned = Some(today);
                    tracing::warn!(number = status.number, expires = %status.expires, "the agreements expire soon: the pipeline didn't renew them");
                }
            }
        })
    }

    pub fn status(&self) -> Status {
        let current = self.current();
        let expires = current.agreements.expires;
        Status {
            number: current.agreements.number,
            expires,
            expires_soon: expires - Utc::now() < WARNING,
        }
    }

    /// Every access in force now, for a connector that goes on with a call after its end. `None`: the
    /// agreements have expired.
    pub fn accesses(&self) -> Option<Vec<Access>> {
        let current = self.current();
        if current.agreements.expires <= Utc::now() {
            return None;
        }
        let access = |((caller, _), (asset, policy)): (&(String, String), &(Asset, _))| Access {
            caller: caller.clone(),
            asset: asset.clone(),
            policy: Clone::clone(policy),
        };
        Some(current.agreements.accesses.iter().map(access).collect())
    }

    fn current(&self) -> Arc<Current> {
        let current = self.inner.current.read();
        current.unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Who signed this token, for what, if it is a good one now.
    fn claims(
        &self,
        agreements: &Agreements,
        token: &str,
        now: DateTime<Utc>,
    ) -> Result<Claims, String> {
        if agreements.expires <= now {
            return Err(format!("the agreements expired on {}", agreements.expires));
        }
        // Not believed yet: it only says which keys to try.
        let claimed: Claims = insecure_decode_claims(token).map_err(|e| e.to_string())?;
        let keys = agreements.callers.get(&claimed.iss);
        let keys = keys.ok_or_else(|| format!("no caller {:?}", claimed.iss))?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_audience(&[&self.inner.data_plane]);
        validation.set_required_spec_claims(&["iss", "aud", "exp"]);
        validation.leeway = LEEWAY.num_seconds().unsigned_abs();
        validation.validate_nbf = true;
        let mut why = String::new();
        let mut verified = None;
        for key in keys {
            match jsonwebtoken::decode::<Claims>(token, key, &validation) {
                Ok(data) => verified = Some(data.claims),
                Err(e) => why = e.to_string(),
            }
        }
        let claims = verified.ok_or_else(|| format!("token of {:?}: {why}", claimed.iss))?;
        // A stolen token is of use for a few minutes only.
        if claims.exp > (now + MAX_TOKEN_LIFE + LEEWAY).timestamp() {
            return Err(format!("token of {:?}: it lasts too long", claims.iss));
        }
        Ok(claims)
    }

    /// The asset of the token, or all those of its caller when it names none. By their ids.
    fn find_all(&self, token: &str, now: DateTime<Utc>) -> Result<Vec<Access>, String> {
        let current = self.current();
        let claims = self.claims(&current.agreements, token, now)?;
        if claims.asset.is_some() {
            return Ok(vec![access(&current.agreements, claims)?]);
        }
        let all = current.agreements.accesses.iter();
        let mut own: Vec<Access> = all
            .filter(|((caller, _), _)| *caller == claims.iss)
            .map(|((caller, _), (asset, policy))| Access {
                caller: caller.clone(),
                asset: asset.clone(),
                policy: policy.clone(),
            })
            .collect();
        own.sort_by(|a, b| a.asset.id.cmp(&b.asset.id));
        Ok(own)
    }

    fn list(&self, token: &str, now: DateTime<Utc>) -> Result<Listing, String> {
        let current = self.current();
        let claims = self.claims(&current.agreements, token, now)?;
        let caller = claims.iss.clone();
        let assets = match claims.asset {
            Some(_) => vec![access(&current.agreements, claims)?.asset],
            // By their ids.
            None => current.agreements.assets.clone(),
        };
        Ok(Listing { caller, assets })
    }

    fn find(&self, token: &str, now: DateTime<Utc>) -> Result<Access, String> {
        let current = self.current();
        let claims = self.claims(&current.agreements, token, now)?;
        access(&current.agreements, claims)
    }
}

fn access(agreements: &Agreements, claims: Claims) -> Result<Access, String> {
    let Some(asset) = claims.asset else {
        return Err(format!("token of {:?}: it names no asset", claims.iss));
    };
    let key = (claims.iss, asset);
    let found = agreements.accesses.get(&key);
    let (asset, policy) =
        found.ok_or_else(|| format!("{:?} has no agreement on {:?}", key.0, key.1))?;
    Ok(Access {
        caller: key.0,
        asset: asset.clone(),
        policy: policy.clone(),
    })
}

#[async_trait::async_trait]
impl AgreementSource for SignedFiles {
    async fn access(&self, token: &str) -> Result<Access, Refusal> {
        self.find(token, Utc::now()).map_err(Refusal::Token)
    }

    async fn accesses_of(&self, token: &str) -> Result<Vec<Access>, Refusal> {
        self.find_all(token, Utc::now()).map_err(Refusal::Token)
    }

    async fn listing(&self, token: &str) -> Result<Listing, Refusal> {
        self.list(token, Utc::now()).map_err(Refusal::Token)
    }
}

impl Subscriptions for SignedFiles {
    fn subscriptions(&self) -> Option<Vec<Subscription>> {
        let current = self.current();
        // Expired, it says nothing of who has an access now.
        (current.agreements.expires > Utc::now()).then(|| current.agreements.subscriptions.clone())
    }

    fn token(&self, subscription: &Subscription) -> Result<String, String> {
        let key = self.inner.event_key.as_ref();
        let claims = Claims {
            iss: self.inner.data_plane.clone(),
            aud: subscription.access.caller.clone(),
            asset: Some(subscription.access.asset.id.clone()),
            exp: (Utc::now() + EVENT_TOKEN_LIFE).timestamp(),
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(EVENT_TOKEN.into());
        jsonwebtoken::encode(&header, &claims, key.ok_or("no key to sign with")?)
            .map_err(|e| e.to_string())
    }
}

/// For a consumer: checks the token of an event pushed by `data_plane`, whose key is `key`, and
/// gives the asset. It has to be the `asset` of the event.
pub fn check_event_token(
    token: &str,
    data_plane: &str,
    consumer: &str,
    key: &PublicKey,
) -> Result<String, String> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_audience(&[consumer]);
    validation.set_issuer(&[data_plane]);
    validation.set_required_spec_claims(&["iss", "aud", "exp"]);
    validation.leeway = LEEWAY.num_seconds().unsigned_abs();
    let data = jsonwebtoken::decode::<Claims>(token, &key.decoding()?, &validation)
        .map_err(|e| e.to_string())?;
    match data.header.typ.as_deref() {
        Some(EVENT_TOKEN) => data.claims.asset.ok_or("it names no asset".into()),
        _ => Err("it isn't the token of an event".into()),
    }
}

/// The agreements of the file, or `None` if it is the one `known`.
fn load(
    file: &PathBuf,
    data_plane: &str,
    keys: &[SignerKey],
    events: bool,
    check: Option<CheckAssets>,
    memory: &Memory,
    known: Option<[u8; 32]>,
) -> Result<Option<Current>, FileError> {
    let signed = std::fs::read_to_string(file)?;
    let signed = signed.trim();
    let digest: [u8; 32] = Sha256::digest(signed).into();
    if known == Some(digest) {
        return Ok(None);
    }
    let verified = verify(signed, keys)?;
    let agreements = verified.file.check(data_plane, Utc::now())?;
    if !events && !agreements.subscriptions.is_empty() {
        let missing = "it has consumers of events, and this data plane no key to sign them with";
        return Err(FileError::Content(missing.into()));
    }
    if let Some(check) = check {
        check(&agreements.assets).map_err(FileError::Content)?;
    }
    // Last: a file refused for another reason doesn't use its number.
    if !memory.accept_agreements(agreements.number, &verified.digest)? {
        return Err(FileError::Number(agreements.number));
    }
    Ok(Some(Current { digest, agreements }))
}

/// The token of one call, or of the calls of the next minutes. For the client of a data plane.
pub fn caller_token(
    caller: &str,
    data_plane: &str,
    asset: &str,
    life: TimeDelta,
    key: &EncodingKey,
) -> Result<String, String> {
    signed(caller, data_plane, Some(asset.into()), life, key)
}

/// The token that lists the assets of `caller`, and those that it may see. It calls nothing. For the client of a data plane.
pub fn listing_token(
    caller: &str,
    data_plane: &str,
    life: TimeDelta,
    key: &EncodingKey,
) -> Result<String, String> {
    signed(caller, data_plane, None, life, key)
}

fn signed(
    caller: &str,
    data_plane: &str,
    asset: Option<String>,
    life: TimeDelta,
    key: &EncodingKey,
) -> Result<String, String> {
    let claims = Claims {
        iss: caller.into(),
        aud: data_plane.into(),
        asset,
        exp: (Utc::now() + life).timestamp(),
    };
    jsonwebtoken::encode(&Header::new(Algorithm::EdDSA), &claims, key).map_err(|e| e.to_string())
}
