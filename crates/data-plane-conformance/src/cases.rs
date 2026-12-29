use std::pin::Pin;
use std::time::Duration;

use chrono::{SecondsFormat, TimeDelta, Utc};
use reqwest::Client;
use serde_json::{Value, json};

use crate::Subject;
use crate::subject::Running;
use crate::tool::Order;

type Checked = Result<(), String>;
type Case = fn(Subject) -> Pin<Box<dyn Future<Output = Checked> + Send>>;

const WRITE: &str = "conformance.write";
const SAFE: &str = "conformance.write-safe";
const READ: &str = "conformance.read";
/// The `safeFor` of [`SAFE`].
const SAFE_FOR: Duration = Duration::from_secs(5);

macro_rules! cases {
    ($($name:ident),* $(,)?) => {
        pub fn all() -> Vec<(&'static str, Case)> {
            vec![$((stringify!($name), |subject| Box::pin($name(subject)))),*]
        }
    };
}

cases![
    the_documents_of_the_asset,
    the_description_is_what_is_served,
    the_description_of_some_operations,
    a_write_is_done_once,
    a_read_runs_again,
    a_second_call_during_the_first,
    a_caller_that_hangs_up,
    a_new_try_after_a_business_error,
    a_new_try_after_an_unavailable_tool,
    an_unknown_outcome_stays_unknown,
    a_tool_that_does_not_answer,
    a_key_used_for_another_call,
    a_key_of_another_caller,
    a_request_that_cannot_be_read,
    a_version_or_a_contract_not_served,
    an_input_refused,
    an_access_refused,
    killed_before_the_tool_acts,
    killed_after_the_tool_acted,
    killed_after_the_result_is_saved,
    safe_for_calls_the_tool_again,
    safe_for_after_a_kill,
    safe_for_ends,
    safe_for_keeps_an_unknown_outcome,
    a_restored_memory,
];

/// What a data plane answered.
struct Answer {
    status: u16,
    content_type: String,
    retry_after: Option<String>,
    body: Value,
}

struct Caller<'a> {
    running: Running<'a>,
    subject: &'a Subject,
    http: Client,
    contracts: Value,
}

/// One call, that a case can send several times.
#[derive(Clone)]
struct Call {
    token: String,
    body: Value,
}

impl Call {
    fn with(&self, field: &str, value: impl Into<Value>) -> Self {
        let mut call = self.clone();
        call.body[field] = value.into();
        call
    }

    fn by(&self, token: &str) -> Self {
        Self {
            token: token.into(),
            ..self.clone()
        }
    }
}

impl<'a> Caller<'a> {
    async fn start(subject: &'a Subject) -> Result<Self, String> {
        let mut caller = Self {
            running: Running::start(subject).await?,
            subject,
            http: Client::builder()
                .no_proxy()
                .build()
                .map_err(|e| e.to_string())?,
            contracts: json!({}),
        };
        for document in caller.documents().await? {
            let name = document["name"]
                .as_str()
                .ok_or("a document without a name")?;
            caller.contracts[name] = document["contract"].clone();
        }
        Ok(caller)
    }

    async fn documents(&self) -> Result<Vec<Value>, String> {
        let request = self
            .http
            .get(self.url())
            .bearer_auth(&self.subject.tokens.caller);
        let answer = send(request).await?;
        same("status", answer.status, 200)?;
        let documents = answer.body["operations"].as_array().cloned();
        documents.ok_or_else(|| "no `operations`".into())
    }

    fn url(&self) -> String {
        format!("{}/operations", self.running.address)
    }

    fn new_call(&self, operation: &str) -> Call {
        Call {
            token: self.subject.tokens.caller.clone(),
            body: json!({
                "operation": operation,
                "version": 1,
                "contract": self.contracts[operation],
                "key": "key-1",
                "firstTried": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                "input": { "text": "hello" }
            }),
        }
    }

    async fn call(&self, call: &Call) -> Result<Answer, String> {
        let request = self.http.post(self.url()).bearer_auth(&call.token);
        send(request.json(&call.body)).await
    }

    async fn done(&self, call: &Call, repeated: bool) -> Checked {
        let answer = self.call(call).await?;
        same("status", answer.status, 200)?;
        same("output", &answer.body["output"], &call_text(call))?;
        same("repeated", &answer.body["repeated"], &json!(repeated))
    }

    async fn refused(
        &self,
        call: &Call,
        code: &str,
        status: u16,
        outcome: &str,
    ) -> Result<Answer, String> {
        let answer = self.call(call).await?;
        problem(&answer, code, status, outcome)?;
        Ok(answer)
    }

    async fn unknown(&self, call: &Call) -> Checked {
        self.refused(call, "outcome-unknown", 504, "unknown")
            .await?;
        Ok(())
    }

    /// Sends the call, and kills the data plane once the tool has handled it.
    async fn kill_during(&mut self, call: &Call) -> Checked {
        {
            let sent = self.call(call);
            let reached = self.running.tool.reached();
            tokio::pin!(sent);
            tokio::select! {
                answer = &mut sent => {
                    let status = answer?.status;
                    return Err(format!("answered {status} before the tool did"));
                }
                () = reached => {}
            }
        }
        self.running.kill().await?;
        self.running.serve().await
    }

    fn acts(&self, expected: usize) -> Checked {
        same("acts of the tool", self.running.tool.acts(), expected)
    }

    fn requests(&self, expected: usize) -> Checked {
        same(
            "requests to the tool",
            self.running.tool.requests(),
            expected,
        )
    }
}

fn call_text(call: &Call) -> Value {
    json!({ "text": call.body["input"]["text"] })
}

async fn send(request: reqwest::RequestBuilder) -> Result<Answer, String> {
    let response = request
        .send()
        .await
        .map_err(|e| format!("no answer: {e}"))?;
    let header = |name| {
        let value = response.headers().get(name)?.to_str().ok()?;
        Some(value.to_owned())
    };
    Ok(Answer {
        status: response.status().as_u16(),
        content_type: header("content-type").unwrap_or_default(),
        retry_after: header("retry-after"),
        body: response
            .json()
            .await
            .map_err(|e| format!("the answer isn't JSON: {e}"))?,
    })
}

fn problem(answer: &Answer, code: &str, status: u16, outcome: &str) -> Checked {
    same("code", &answer.body["code"], &json!(code))?;
    same("status", answer.status, status)?;
    same("status in the body", &answer.body["status"], &json!(status))?;
    same("outcome", &answer.body["outcome"], &json!(outcome))?;
    if answer.body["title"].as_str().is_none_or(str::is_empty) {
        return Err(format!("{code} has no title"));
    }
    if !answer.content_type.starts_with("application/problem+json") {
        return Err(format!("{code} has the type {:?}", answer.content_type));
    }
    Ok(())
}

fn same<T: PartialEq + std::fmt::Debug>(what: &str, found: T, expected: T) -> Checked {
    if found == expected {
        return Ok(());
    }
    Err(format!("{what}: {found:?}, expected {expected:?}"))
}

async fn the_documents_of_the_asset(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let documents = caller.documents().await?;
    let mut names: Vec<_> = documents
        .iter()
        .filter_map(|d| d["name"].as_str())
        .collect();
    names.sort();
    same("operations", names, vec![READ, WRITE, SAFE])?;
    for document in &documents {
        let contract = document["contract"].as_str().unwrap_or_default();
        if !contract.starts_with("sha256:") {
            return Err(format!("{contract:?} isn't a digest"));
        }
        for member in ["version", "action", "effect", "inputSchema", "outputSchema"] {
            if document[member].is_null() {
                return Err(format!("a document has no {member}"));
            }
        }
    }
    let request = caller
        .http
        .get(caller.url())
        .bearer_auth(&subject.tokens.refused);
    problem(&send(request).await?, "token-refused", 401, "not-done")
}

async fn the_description_is_what_is_served(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let served = caller.documents().await?;
    let described = described(&subject, &[]).await?;
    for served in &served {
        if !described.contains(served) {
            return Err(format!("{} is served otherwise", served["name"]));
        }
    }
    Ok(())
}

async fn the_description_of_some_operations(subject: Subject) -> Checked {
    let read = format!("{READ}@1");
    let described = described(&subject, &[&read]).await?;
    let names: Vec<&Value> = described.iter().map(|d| &d["name"]).collect();
    if names != [READ] {
        return Err(format!("{names:?} described, expected {READ}"));
    }
    let unknown = format!("{READ}@99");
    match Running::describe(&subject, &[&read, &unknown]).await {
        Ok(_) => Err(format!("{unknown} is described")),
        Err(_) => Ok(()),
    }
}

/// The documents in what the program says of itself.
async fn described(subject: &Subject, only: &[&str]) -> Result<Vec<Value>, String> {
    let description = Running::describe(subject, only).await?;
    let mut description: Value =
        serde_json::from_slice(&description).map_err(|e| format!("`describe`: {e}"))?;
    let version = description["openapi"].as_str().unwrap_or_default();
    if !version.starts_with("3.1.") {
        return Err(format!("OpenAPI {version:?}, expected 3.1"));
    }
    for method in ["get", "post"] {
        if !description["paths"]["/operations"][method].is_object() {
            return Err(format!("{method} /operations isn't described"));
        }
    }
    match description["x-contreforts-operations"].take() {
        Value::Array(documents) => Ok(documents),
        _ => Err("no `x-contreforts-operations`".into()),
    }
}

async fn a_write_is_done_once(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.done(&call, false).await?;
    caller.done(&call, true).await?;
    // Mandates may change between two tries.
    caller
        .done(&call.with("mandates", json!(["x"])), true)
        .await?;
    caller.requests(1)?;
    caller.done(&call.with("key", "key-2"), false).await?;
    caller.acts(2)
}

async fn a_read_runs_again(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(READ);
    caller.done(&call, false).await?;
    caller.done(&call, false).await?;
    caller.requests(2)
}

async fn a_second_call_during_the_first(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    let slow = Order::ActSlowly(Duration::from_millis(1000));
    caller.running.tool.order(slow);
    let second = async {
        caller.running.tool.reached().await;
        let refused = caller.refused(&call, "in-progress", 409, "unknown").await?;
        let seconds = refused.retry_after.and_then(|r| r.parse::<u32>().ok());
        seconds
            .map(drop)
            .ok_or("in-progress has no Retry-After".to_owned())
    };
    let (first, second) = tokio::join!(caller.done(&call, false), second);
    first?;
    second?;
    caller.done(&call, true).await?;
    caller.requests(1)
}

async fn a_caller_that_hangs_up(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    let slow = Order::ActSlowly(Duration::from_millis(500));
    caller.running.tool.order(slow);
    tokio::select! {
        _ = caller.call(&call) => return Err("answered too early".into()),
        () = caller.running.tool.reached() => {}
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    caller.done(&call, true).await?;
    caller.requests(1)
}

async fn a_new_try_after_a_business_error(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.running.tool.order(Order::NotFound);
    let refused = caller
        .refused(&call, "business-error", 422, "not-done")
        .await?;
    same("error", &refused.body["error"]["code"], &json!("NOT_FOUND"))?;
    caller.done(&call, false).await?;
    caller.acts(1)
}

async fn a_new_try_after_an_unavailable_tool(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.running.tool.order(Order::Unavailable);
    caller
        .refused(&call, "tool-unavailable", 502, "not-done")
        .await?;
    caller.done(&call, false).await?;
    caller.acts(1)
}

async fn an_unknown_outcome_stays_unknown(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.running.tool.order(Order::ActThenFail);
    caller.unknown(&call).await?;
    caller.unknown(&call).await?;
    caller.requests(1)
}

async fn a_tool_that_does_not_answer(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.running.tool.order(Order::ActThenHold);
    caller.unknown(&call).await?;
    caller.unknown(&call).await?;
    caller.requests(1)
}

async fn a_key_used_for_another_call(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.done(&call, false).await?;
    let other = call.with("input", json!({ "text": "bye" }));
    caller
        .refused(&other, "key-reused", 422, "not-done")
        .await?;
    // Another operation has its own keys.
    let mut safe = caller.new_call(SAFE);
    safe.body["input"]["text"] = "bye".into();
    caller.done(&safe, false).await?;
    caller.requests(2)
}

async fn a_key_of_another_caller(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.done(&call, false).await?;
    let other = call.by(&subject.tokens.other_caller);
    caller.done(&other, false).await?;
    caller.done(&caller.new_call(SAFE), false).await?;
    caller.requests(3)?;
    // The tool knows a key, but nothing of the callers and operations: it must not get the same one.
    caller.acts(3)
}

async fn a_request_that_cannot_be_read(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    let mut wrong = vec![
        call.with("key", ""),
        call.with("version", "one"),
        call.with("firstTried", "yesterday"),
        call.with(
            "firstTried",
            (Utc::now() + TimeDelta::hours(1)).to_rfc3339(),
        ),
    ];
    for field in [
        "operation",
        "version",
        "contract",
        "key",
        "firstTried",
        "input",
    ] {
        let mut call = call.clone();
        call.body.as_object_mut().ok_or("no object")?.remove(field);
        wrong.push(call);
    }
    for call in &wrong {
        caller
            .refused(call, "request-invalid", 400, "not-done")
            .await
            .map_err(|e| format!("{}: {e}", call.body))?;
    }
    let request = caller.http.post(caller.url()).bearer_auth(&call.token);
    let answer = send(request.body("{ not JSON")).await?;
    problem(&answer, "request-invalid", 400, "not-done")?;
    caller.requests(0)
}

async fn a_version_or_a_contract_not_served(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    for wrong in [call.with("version", 2), call.with("contract", "sha256:00")] {
        let refused = caller
            .refused(&wrong, "version-not-served", 409, "not-done")
            .await?;
        let served = &refused.body["served"][0];
        same("served version", &served["version"], &json!(1))?;
        same(
            "served contract",
            &served["contract"],
            &call.body["contract"],
        )?;
    }
    let wrong = call.with("operation", "conformance.other");
    caller
        .refused(&wrong, "version-not-served", 409, "not-done")
        .await?;
    caller.requests(0)
}

async fn an_input_refused(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    for input in [
        json!({}),
        json!({ "text": 1 }),
        json!({ "text": "x".repeat(101) }),
        json!({ "text": "hello", "more": true }),
        json!({ "text": "hello", "target": "another" }),
    ] {
        let wrong = call.with("input", input.clone());
        let refused = caller
            .refused(&wrong, "input-refused", 422, "not-done")
            .await
            .map_err(|e| format!("{input}: {e}"))?;
        if refused.body["errors"].as_array().is_none_or(Vec::is_empty) {
            return Err(format!("{input}: no `errors`"));
        }
    }
    caller.requests(0)?;
    // A refusal keeps no key.
    let named = call.with("input", json!({ "text": "hello", "target": "the-target" }));
    caller.done(&named, false).await
}

async fn an_access_refused(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    let tokens = &subject.tokens;
    for (token, code, status) in [
        (Some(&tokens.refused), "token-refused", 401),
        (Some(&tokens.policy_refused), "policy-refused", 403),
        (tokens.mandate_required.as_ref(), "mandate-required", 403),
        (tokens.mandate_refused.as_ref(), "mandate-refused", 403),
        (tokens.cannot_verify.as_ref(), "cannot-verify", 503),
    ] {
        let Some(token) = token else { continue };
        let refused = caller
            .refused(&call.by(token), code, status, "not-done")
            .await?;
        if code == "mandate-required" && !refused.body["needs"].is_object() {
            return Err("mandate-required has no `needs`".into());
        }
    }
    // The access comes first: a stranger doesn't learn what is served.
    let stranger = call.with("version", 2).by(&tokens.refused);
    caller
        .refused(&stranger, "token-refused", 401, "not-done")
        .await?;
    let request = caller.http.post(caller.url()).json(&call.body);
    problem(&send(request).await?, "token-refused", 401, "not-done")?;
    caller.requests(0)
}

async fn killed_before_the_tool_acts(subject: Subject) -> Checked {
    let mut caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.running.tool.order(Order::Hold);
    caller.kill_during(&call).await?;
    caller.unknown(&call).await?;
    caller.requests(1)
}

async fn killed_after_the_tool_acted(subject: Subject) -> Checked {
    let mut caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.running.tool.order(Order::ActThenHold);
    caller.kill_during(&call).await?;
    caller.unknown(&call).await?;
    caller.requests(1)
}

async fn killed_after_the_result_is_saved(subject: Subject) -> Checked {
    let mut caller = Caller::start(&subject).await?;
    let call = caller.new_call(WRITE);
    caller.done(&call, false).await?;
    caller.running.kill().await?;
    caller.running.serve().await?;
    caller.done(&call, true).await?;
    caller.requests(1)
}

async fn safe_for_calls_the_tool_again(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(SAFE);
    caller.running.tool.order(Order::ActThenFail);
    caller.unknown(&call).await?;
    caller.done(&call, false).await?;
    caller.requests(2)?;
    // The tool recognised the key.
    caller.acts(1)?;
    caller.done(&call, true).await
}

async fn safe_for_after_a_kill(subject: Subject) -> Checked {
    let mut caller = Caller::start(&subject).await?;
    let call = caller.new_call(SAFE);
    caller.running.tool.order(Order::ActThenHold);
    caller.kill_during(&call).await?;
    caller.done(&call, false).await?;
    caller.requests(2)?;
    caller.acts(1)
}

async fn safe_for_ends(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(SAFE);
    caller.running.tool.order(Order::ActThenFail);
    caller.unknown(&call).await?;
    tokio::time::sleep(SAFE_FOR).await;
    caller.unknown(&call).await?;
    caller.requests(1)
}

async fn safe_for_keeps_an_unknown_outcome(subject: Subject) -> Checked {
    let caller = Caller::start(&subject).await?;
    let call = caller.new_call(SAFE);
    caller.running.tool.order(Order::ActThenFail);
    caller.running.tool.order(Order::NotFound);
    caller.unknown(&call).await?;
    // This try did nothing. The first one may have.
    caller
        .refused(&call, "business-error", 422, "not-done")
        .await?;
    tokio::time::sleep(SAFE_FOR).await;
    caller.unknown(&call).await?;
    caller.requests(2)
}

async fn a_restored_memory(subject: Subject) -> Checked {
    let mut caller = Caller::start(&subject).await?;
    let kept = caller.new_call(WRITE);
    caller.done(&kept, false).await?;
    caller.running.kill().await?;
    let backup = caller.running.file("backup");
    caller.running.maintain("backup", &backup).await?;
    caller.running.serve().await?;
    let lost = caller.new_call(WRITE).with("key", "key-2");
    caller.done(&lost, false).await?;
    caller.running.kill().await?;
    caller.running.maintain("restore", &backup).await?;
    caller.running.serve().await?;
    caller.done(&kept, true).await?;
    // Not in the memory, but not new.
    caller.unknown(&lost).await?;
    caller.requests(2)?;
    let new = caller.new_call(WRITE).with("key", "key-3");
    caller.done(&new, false).await
}
