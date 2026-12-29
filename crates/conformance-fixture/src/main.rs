//! The program under test in `tests/conformance.rs`. What it has to do is in the README of
//! `data-plane-conformance`. **Not a data plane to deploy:** its tokens are plain names.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agreements_files::{Settings, SignedFiles};
use contreforts_core::operations::{
    CallContext, Effect, ErrorSpec, Operation, OperationError, OperationMeta, Repeat,
};
use data_plane_runtime::{
    Access, AgreementSource, Asset, DataPlane, Memory, OdrlPolicy, Operations, Policy,
    PolicyRequest, Refusal,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const KEY: [u8; 32] = [42; 32];
const TARGET: &str = "the-target";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Input {
    #[schemars(length(max = 100))]
    text: String,
    target: Option<String>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct Output {
    text: String,
}

struct Act {
    meta: OperationMeta,
    tool: String,
    http: reqwest::Client,
}

#[async_trait::async_trait]
impl Operation for Act {
    type Input = Input;
    type Output = Output;

    fn meta(&self) -> OperationMeta {
        self.meta
    }

    fn target(&self, input: &Input) -> Option<String> {
        input.target.clone()
    }

    async fn run(&self, cx: &CallContext, input: Input) -> Result<Output, OperationError> {
        let response = self
            .http
            .post(format!("{}/act", self.tool))
            .json(&json!({ "key": cx.idempotency_key, "text": input.text }))
            .send()
            .await
            .map_err(|e| match e.is_connect() {
                true => OperationError::Unavailable(e.to_string()),
                false => OperationError::Unknown(e.to_string()),
            })?;
        match response.status().as_u16() {
            200 => response
                .json()
                .await
                .map_err(|e| OperationError::Unknown(e.to_string())),
            404 => Err(OperationError::business("NOT_FOUND", "the tool says 404")),
            503 => Err(OperationError::Unavailable("the tool says 503".into())),
            status => Err(OperationError::Unknown(format!("the tool says {status}"))),
        }
    }
}

const WRITE: OperationMeta = OperationMeta {
    errors: &[ErrorSpec {
        code: "NOT_FOUND",
        description: "The tool doesn't have it.",
    }],
    max_timeout: Duration::from_secs(2),
    ..OperationMeta::new("conformance.write", 1, "use")
};
const OPERATIONS: [OperationMeta; 3] = [
    WRITE,
    OperationMeta {
        name: "conformance.write-safe",
        repeat: Repeat::SafeFor(Duration::from_secs(5)),
        ..WRITE
    },
    OperationMeta {
        name: "conformance.read",
        effect: Effect::Read,
        ..WRITE
    },
];

/// The token is the name of the caller, and of what its policy answers.
struct Names;

#[async_trait::async_trait]
impl AgreementSource for Names {
    async fn access(&self, token: &str) -> Result<Access, Refusal> {
        if token == "refused" {
            return Err(Refusal::Token("the token of the test".into()));
        }
        Ok(Access {
            caller: token.into(),
            asset: Asset {
                id: "urn:conformance:asset".into(),
                target: TARGET.into(),
                operations: OPERATIONS
                    .iter()
                    .map(|m| format!("{}@{}", m.name, m.version).parse())
                    .collect::<Result<_, _>>()
                    .map_err(Refusal::CannotVerify)?,
                events: vec![],
                settings: Default::default(),
            },
            policy: Value::Null,
        })
    }
}

#[async_trait::async_trait]
impl Policy for Names {
    async fn decide(&self, request: PolicyRequest<'_>) -> Result<(), Refusal> {
        let reason = "the policy of the test".to_owned();
        match request.access.caller.as_str() {
            "caller" | "other-caller" => Ok(()),
            "mandate-required" => Err(Refusal::MandateRequired {
                needs: json!({ "action": request.action }),
                reason,
            }),
            "mandate-refused" => Err(Refusal::Mandate(reason)),
            "cannot-verify" => Err(Refusal::CannotVerify(reason)),
            _ => Err(Refusal::Policy(reason)),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (signed, arguments) = match &arguments[..] {
        ["--signed-files", file, public, rest @ ..] => (Some((*file, *public)), rest),
        all => (None, all),
    };
    if let ["describe", only @ ..] = arguments {
        // No setting is read.
        let mut operations = operations("")?;
        if !only.is_empty() {
            let only = only.iter().map(|o| o.parse());
            operations = operations.only(&only.collect::<Result<Vec<_>, _>>()?)?;
        }
        let description = operations.describe("Conformance", env!("CARGO_PKG_VERSION"));
        println!("{description:#}");
        return Ok(());
    }
    let dir = PathBuf::from(std::env::var("CONFORMANCE_DIR")?);
    std::fs::create_dir_all(&dir)?;
    let memory = dir.join("memory.redb");
    match arguments {
        ["serve"] => serve(&memory, signed).await,
        ["backup", to] => Ok(Memory::open(memory, &KEY)?.backup(to)?),
        ["restore", from] => {
            std::fs::copy(from, &memory)?;
            Memory::accept_restored(memory, &KEY)?;
            Ok(())
        }
        _ => Err("describe, serve, backup <file> or restore <file>".into()),
    }
}

fn operations(tool: &str) -> Result<Operations, Box<dyn Error>> {
    let http = reqwest::Client::builder().no_proxy().build()?;
    let mut operations = Operations::new();
    for meta in OPERATIONS {
        operations.register(Act {
            meta,
            tool: tool.into(),
            http: http.clone(),
        })?;
    }
    Ok(operations)
}

/// With `signed`, a file and the public key of its pipeline, the source and the policy are the real ones.
async fn serve(memory: &Path, signed: Option<(&str, &str)>) -> Result<(), Box<dyn Error>> {
    let operations = operations(&std::env::var("CONFORMANCE_TOOL")?)?;
    let memory = Arc::new(Memory::open(memory, &KEY)?);
    let data_plane = match signed {
        None => DataPlane::new(operations, Names, Names, memory),
        Some((file, public)) => {
            let settings = Settings {
                file: file.into(),
                data_plane: "conformance".into(),
                keys: vec![serde_json::from_str(public)?],
                event_key: None,
                check: None,
            };
            let files = SignedFiles::open(settings, memory.clone())?;
            DataPlane::new(operations, files, OdrlPolicy, memory)
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    println!("http://{}", listener.local_addr()?);
    Ok(data_plane.serve(listener, std::future::pending()).await?)
}
