//! One call, check by check, in the order of *The call*.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use chrono::{DateTime, TimeDelta, Utc};
use contreforts_core::operations::{
    CallContext, Effect, OperationDocument, OperationError, Repeat,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::catalog::{Catalog, document};
use crate::memory::{Begin, Call, Running, blocking};
use crate::operations::{Prepared, Served};
use crate::problem::Problem;
use crate::{
    Access, AgreementSource, Memory, MemoryError, Operations, Policy, PolicyRequest, Refusal,
};

/// How far ahead the clock of a caller may be. Its `firstTried` decides if a write is new.
const MAX_CLOCK_AHEAD: TimeDelta = TimeDelta::minutes(5);
pub(crate) const MAX_KEY: usize = 200;

pub struct DataPlane {
    operations: Operations,
    source: Box<dyn AgreementSource>,
    policy: Box<dyn Policy>,
    memory: Arc<Memory>,
    /// `None`: nothing is shown.
    catalog: Option<Catalog>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    operation: String,
    version: u32,
    contract: String,
    key: String,
    first_tried: DateTime<Utc>,
    input: Value,
    #[serde(default)]
    mandates: Vec<String>,
}

pub(crate) struct Done {
    pub output: Value,
    /// It is the stored output of an earlier try.
    pub repeated: bool,
}

impl DataPlane {
    /// Its `GET /catalog` shows nothing to anyone.
    pub fn new(
        operations: Operations,
        source: impl AgreementSource,
        policy: impl Policy,
        memory: Arc<Memory>,
    ) -> Arc<Self> {
        Self::build(operations, source, policy, memory, None)
    }

    pub fn with_catalog(
        operations: Operations,
        source: impl AgreementSource,
        policy: impl Policy,
        memory: Arc<Memory>,
        catalog: Catalog,
    ) -> Arc<Self> {
        Self::build(operations, source, policy, memory, Some(catalog))
    }

    fn build(
        operations: Operations,
        source: impl AgreementSource,
        policy: impl Policy,
        memory: Arc<Memory>,
        catalog: Option<Catalog>,
    ) -> Arc<Self> {
        Arc::new(Self {
            operations,
            source: Box::new(source),
            policy: Box::new(policy),
            memory,
            catalog,
        })
    }

    pub(crate) async fn call(
        &self,
        token: Option<&str>,
        body: Result<Bytes, String>,
    ) -> Result<Done, Problem> {
        // 1 and 2. The access.
        let access = self.access(token).await?;
        let request = read(body)?;
        // 3. The operation belongs to the asset.
        let served = self.served(&access, &request)?;
        // 4. The input, then its target.
        let prepared = check_input(served, &access, &request.input)?;
        // 5. The policy.
        self.policy
            .decide(PolicyRequest {
                access: &access,
                operation: &request.operation,
                action: &served.document.action,
                input: &request.input,
                mandates: &request.mandates,
            })
            .await?;
        // 6 and 7. In a task of its own: a caller that hangs up doesn't stop a write halfway, and
        // its result is saved.
        let run = Run {
            document: served.document.clone(),
            prepared,
            context: CallContext {
                idempotency_key: key_for_the_tool(&access.caller, &request),
                caller: access.caller.clone(),
                asset: access.asset.id.clone(),
                target: access.asset.target.clone(),
                settings: access.asset.settings.clone(),
                deadline: Instant::now() + served.document.max_timeout,
            },
        };
        let task = match served.document.effect {
            Effect::Read => tokio::spawn(run.read()),
            Effect::Write => {
                let call = Call {
                    content: content(&access, &request),
                    caller: access.caller,
                    operation: request.operation,
                    key: request.key,
                    first_tried: request.first_tried,
                    safe_for: match served.document.repeat {
                        Some(Repeat::SafeFor(duration)) => duration,
                        Some(Repeat::Ask) | None => Duration::ZERO,
                    },
                };
                tokio::spawn(run.write(self.memory.clone(), call))
            }
        };
        task.await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "an operation panicked");
            Err(Problem::unknown("the data plane failed during the call"))
        })
    }

    pub(crate) async fn documents(
        &self,
        token: Option<&str>,
    ) -> Result<(String, Vec<OperationDocument>), Problem> {
        let access = self.access(token).await?;
        let documents = self.documents_of(&access);
        Ok((access.asset.id, documents))
    }

    /// Each asset that the caller may use, with its operations and the kinds of its events. Its target
    /// isn't told.
    pub(crate) async fn assets(&self, token: Option<&str>) -> Result<Vec<Value>, Problem> {
        let accesses = self.source.accesses_of(bearer(token)?).await?;
        let asset = |access: &Access| {
            let events: Vec<String> = access.asset.events.iter().map(|e| e.to_string()).collect();
            json!({ "asset": access.asset.id, "operations": self.documents_of(access), "events": events })
        };
        Ok(accesses.iter().map(asset).collect())
    }

    /// What the caller may see, whether or not it may use it.
    pub(crate) async fn catalog(&self, token: Option<&str>) -> Result<Value, Problem> {
        let listing = self.source.listing(bearer(token)?).await?;
        Ok(document(self.catalog.as_ref(), &listing, &self.operations))
    }

    /// As they are served now.
    fn documents_of(&self, access: &Access) -> Vec<OperationDocument> {
        let operations = access.asset.operations.iter();
        operations
            .filter_map(|o| self.operations.get(&o.name, o.version))
            .map(|served| served.document.clone())
            .collect()
    }

    /// Forgets the calls that are too old.
    pub async fn clean(&self) {
        let memory = self.memory.clone();
        match blocking(move || memory.clean(Utc::now())).await {
            Ok(0) => {}
            Ok(count) => tracing::info!(count, "calls forgotten"),
            Err(error) => tracing::error!(%error, "the memory of calls wasn't cleaned"),
        }
    }

    async fn access(&self, token: Option<&str>) -> Result<Access, Problem> {
        Ok(self.source.access(bearer(token)?).await?)
    }

    fn served(&self, access: &Access, request: &Request) -> Result<&Served, Problem> {
        let of_asset: Vec<&Served> = access
            .asset
            .operations
            .iter()
            .filter(|o| o.name == request.operation)
            .filter_map(|o| self.operations.get(&o.name, o.version))
            .map(Arc::as_ref)
            .collect();
        of_asset
            .iter()
            .find(|s| {
                s.document.version == request.version && s.document.contract == request.contract
            })
            .copied()
            .ok_or_else(|| {
                let one = |s: &&Served| {
                    json!({
                        "operation": s.document.name,
                        "version": s.document.version,
                        "contract": s.document.contract,
                    })
                };
                Problem::version_not_served(of_asset.iter().map(one).collect())
            })
    }
}

fn read(body: Result<Bytes, String>) -> Result<Request, Problem> {
    let body = body.map_err(Problem::request_invalid)?;
    let request: Request =
        serde_json::from_slice(&body).map_err(|e| Problem::request_invalid(e.to_string()))?;
    if request.key.is_empty() || request.key.len() > MAX_KEY {
        return Err(Problem::request_invalid(format!(
            "key has 1 to {MAX_KEY} bytes"
        )));
    }
    if request.first_tried > Utc::now() + MAX_CLOCK_AHEAD {
        return Err(Problem::request_invalid("firstTried is in the future"));
    }
    Ok(request)
}

fn check_input(served: &Served, access: &Access, input: &Value) -> Result<Prepared, Problem> {
    let error = |path: String, message: String| json!({ "path": path, "message": message });
    let errors: Vec<Value> = served
        .validator
        .iter_errors(input)
        .map(|e| error(e.instance_path().to_string(), e.to_string()))
        .collect();
    if !errors.is_empty() {
        return Err(Problem::input_refused(errors));
    }
    // A type may refuse what its schema can't say.
    let prepared = (served.prepare)(input.clone())
        .map_err(|e| Problem::input_refused(vec![error(String::new(), e)]))?;
    if prepared
        .target
        .as_ref()
        .is_some_and(|target| *target != access.asset.target)
    {
        let message = "the input names another target than the one of the asset";
        return Err(Problem::input_refused(vec![error(
            String::new(),
            message.into(),
        )]));
    }
    Ok(prepared)
}

fn bearer(token: Option<&str>) -> Result<&str, Refusal> {
    token.ok_or_else(|| Refusal::Token("no bearer token".into()))
}

struct Run {
    document: OperationDocument,
    prepared: Prepared,
    context: CallContext,
}

impl Run {
    async fn read(self) -> Result<Done, Problem> {
        let declared = self
            .document
            .errors
            .iter()
            .map(|e| e.code.clone())
            .collect();
        let result = self.tool().await;
        answer(result, declared)
    }

    async fn write(self, memory: Arc<Memory>, call: Call) -> Result<Done, Problem> {
        let begun = blocking(move || memory.begin(call, Utc::now())).await;
        let running = match begun {
            Ok(Begin::Run(running)) => running,
            Ok(Begin::Repeat(output)) => {
                return Ok(Done {
                    output,
                    repeated: true,
                });
            }
            Ok(Begin::InProgress) => return Err(Problem::in_progress()),
            Ok(Begin::KeyReused) => return Err(Problem::key_reused()),
            Ok(Begin::Unknown) => {
                return Err(Problem::unknown("an earlier try has an unknown outcome"));
            }
            // Without a memory, no write. The tool wasn't called.
            Err(error) => {
                tracing::error!(%error, "the memory of calls failed before a write");
                return Err(Problem::unavailable("the memory of calls failed"));
            }
        };
        let declared = self
            .document
            .errors
            .iter()
            .map(|e| e.code.clone())
            .collect();
        let result = self.tool().await;
        let saved = save(running, &result).await;
        if let Err(error) = saved {
            tracing::error!(%error, "the memory of calls failed after a write");
            if result.is_ok() {
                // *Started* is still there, so a new try would say the same.
                return Err(Problem::unknown("the result couldn't be saved"));
            }
        }
        answer(result, declared)
    }

    async fn tool(self) -> Result<Value, OperationError> {
        let deadline = self.context.deadline;
        let run = (self.prepared.run)(self.context);
        tokio::time::timeout_at(deadline.into(), run)
            .await
            .unwrap_or_else(|_| Err(OperationError::Unknown("no answer in time".into())))
    }
}

async fn save(running: Running, result: &Result<Value, OperationError>) -> Result<(), MemoryError> {
    match result {
        Ok(output) => {
            let output = output.clone();
            blocking(move || running.done(output)).await
        }
        Err(OperationError::Business { .. } | OperationError::Unavailable(_)) => {
            blocking(move || running.not_done()).await
        }
        // *Started* stays.
        Err(OperationError::Unknown(_)) => Ok(()),
    }
}

fn answer(result: Result<Value, OperationError>, declared: Vec<String>) -> Result<Done, Problem> {
    match result {
        Ok(output) => Ok(Done {
            output,
            repeated: false,
        }),
        Err(OperationError::Business { code, message }) if declared.contains(&code) => {
            Err(Problem::business(code, message))
        }
        // A fault of the connector: a caller only knows the declared codes.
        Err(OperationError::Business { code, message }) => {
            tracing::error!(code, message, "an operation used a code it doesn't declare");
            Err(Problem::unavailable(format!("{code}: {message}")))
        }
        Err(OperationError::Unavailable(detail)) => Err(Problem::unavailable(detail)),
        Err(OperationError::Unknown(detail)) => Err(Problem::unknown(detail)),
    }
}

/// The same at every try of one call, and of this call alone. The tool can't tell the callers and
/// the operations apart: with the key as received, it would take the calls of two for one, and the
/// second write would be lost.
fn key_for_the_tool(caller: &str, request: &Request) -> String {
    let mut hash = Sha256::new();
    feed(&mut hash, &json!([caller, request.operation, request.key]));
    format!("{:x}", hash.finalize())
}

/// What makes two calls with one key the same: everything but the mandates. The asset is in it,
/// because an input may name no target.
fn content(access: &Access, request: &Request) -> [u8; 32] {
    let mut hash = Sha256::new();
    feed(
        &mut hash,
        &json!([
            access.asset.id,
            request.operation,
            request.version,
            request.contract,
            request.input
        ]),
    );
    hash.finalize().into()
}

/// Feeds a value whatever the order of its fields. Not RFC 8785: it would round large integers,
/// and two inputs could pass for one.
fn feed(hash: &mut Sha256, value: &Value) {
    let mut text = |tag: u8, text: &str| {
        hash.update([tag]);
        hash.update((text.len() as u64).to_be_bytes());
        hash.update(text);
    };
    match value {
        Value::Null => text(b'n', ""),
        Value::Bool(b) => text(b'b', if *b { "true" } else { "false" }),
        Value::Number(n) => text(b'd', &n.to_string()),
        Value::String(s) => text(b's', s),
        Value::Array(items) => {
            text(b'a', &items.len().to_string());
            items.iter().for_each(|item| feed(hash, item));
        }
        Value::Object(fields) => {
            text(b'o', &fields.len().to_string());
            let mut fields: Vec<_> = fields.iter().collect();
            fields.sort_by_key(|(name, _)| *name);
            for (name, value) in fields {
                feed(hash, &Value::String(name.clone()));
                feed(hash, value);
            }
        }
    }
}
