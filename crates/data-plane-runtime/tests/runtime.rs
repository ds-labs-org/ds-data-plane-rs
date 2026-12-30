//! What the conformance test can't see from outside: the registration, an access that is lost, and
//! the faults of a connector.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use contreforts_core::operations::{
    CallContext, ErrorSpec, Operation, OperationError, OperationMeta,
};
use data_plane_runtime::{
    Access, AgreementSource, Asset, Catalog, DataPlane, EventMeta, Listing, Memory, OperationRef,
    Operations, Policy, PolicyRequest, Refusal, RegistrationError, Shown, Visibility,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Deserialize, JsonSchema)]
struct Input {
    order: Value,
}

#[derive(Serialize, JsonSchema)]
struct Output {
    target: String,
}

struct Fake {
    meta: OperationMeta,
    runs: Arc<AtomicUsize>,
}

const META: OperationMeta = OperationMeta {
    errors: &[ErrorSpec {
        code: "DECLARED",
        description: "",
    }],
    ..OperationMeta::new("fake.write", 1, "use")
};

#[async_trait::async_trait]
impl Operation for Fake {
    type Input = Input;
    type Output = Output;

    fn meta(&self) -> OperationMeta {
        self.meta
    }

    fn target(&self, _: &Input) -> Option<String> {
        None
    }

    async fn run(&self, cx: &CallContext, input: Input) -> Result<Output, OperationError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        match input.order.as_str() {
            Some("panic") => panic!("a fault of the connector"),
            Some("undeclared") => Err(OperationError::business("OTHER", "text")),
            _ => {
                assert_eq!(cx.settings["room"], cx.target);
                Ok(Output {
                    target: cx.target.clone(),
                })
            }
        }
    }
}

/// The token is the name of the asset. The caller is always the same.
struct Source {
    open: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl AgreementSource for Source {
    async fn access(&self, token: &str) -> Result<Access, Refusal> {
        Ok(Access {
            caller: "engine".into(),
            asset: Asset {
                id: format!("urn:{token}"),
                target: format!("target of {token}"),
                operations: vec!["fake.write@1".parse().map_err(Refusal::CannotVerify)?],
                events: vec!["fake.message@1".parse().map_err(Refusal::CannotVerify)?],
                settings: [("room".to_owned(), json!(format!("target of {token}")))]
                    .into_iter()
                    .collect(),
            },
            policy: Value::Null,
        })
    }

    /// `engine` asks. It has an agreement on `urn:a` only.
    async fn listing(&self, token: &str) -> Result<Listing, Refusal> {
        let mut assets = vec![];
        for asset in ["a", "b", "hidden", "a room"] {
            let mut asset = self.access(asset).await?.asset;
            if asset.id == "urn:a room" {
                asset.id = "a room".into();
                asset.operations.push("fake.gone@1".parse().unwrap());
            }
            assets.push(asset);
        }
        Ok(Listing {
            caller: token.into(),
            assets,
        })
    }
}

/// `engine` sees all but one, and nobody else sees anything.
struct Shows;

impl Visibility for Shows {
    fn shown(&self, caller: &str, asset: &Asset) -> Option<Shown> {
        let seen = caller == "engine" && asset.id != "urn:hidden";
        seen.then(|| Shown {
            title: (asset.id == "urn:a").then(|| "Support".into()),
        })
    }
}

#[async_trait::async_trait]
impl Policy for Source {
    async fn decide(&self, _: PolicyRequest<'_>) -> Result<(), Refusal> {
        match self.open.load(Ordering::SeqCst) {
            true => Ok(()),
            false => Err(Refusal::Policy("closed: a private reason".into())),
        }
    }
}

struct Server {
    url: String,
    contract: String,
    runs: Arc<AtomicUsize>,
    open: Arc<AtomicBool>,
    _dir: TempDir,
}

impl Server {
    async fn start() -> Self {
        Self::start_with(None).await
    }

    async fn start_with(catalog: Option<Catalog>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (runs, open) = (Arc::default(), Arc::new(AtomicBool::new(true)));
        let mut operations = Operations::new();
        let fake = |meta| Fake {
            meta,
            runs: Arc::clone(&runs),
        };
        operations.register(fake(META)).unwrap();
        // Served, but not of the asset.
        let other = OperationMeta { version: 2, ..META };
        operations.register(fake(other)).unwrap();
        let event = EventMeta {
            name: "fake.message",
            version: 1,
            label: "",
            description: "",
        };
        operations.register_event::<Input>(event).unwrap();
        let contract = operations.documents().next().unwrap().contract.clone();
        let source = || Source { open: open.clone() };
        let memory = Memory::open(dir.path().join("memory"), &[1; 32]).unwrap();
        let data_plane = match catalog {
            None => DataPlane::new(operations, source(), source(), Arc::new(memory)),
            Some(catalog) => {
                DataPlane::with_catalog(operations, source(), source(), Arc::new(memory), catalog)
            }
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/operations", listener.local_addr().unwrap());
        tokio::spawn(data_plane.serve(listener, std::future::pending()));
        Self {
            url,
            contract,
            runs,
            open,
            _dir: dir,
        }
    }

    async fn call(&self, asset: &str, order: Value) -> (u16, Value) {
        let body = json!({
            "operation": "fake.write", "version": 1, "contract": self.contract,
            "key": "k", "firstTried": chrono::Utc::now(), "input": { "order": order },
        });
        self.send(asset, body).await
    }

    async fn send(&self, asset: &str, body: Value) -> (u16, Value) {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let request = client.post(&self.url).bearer_auth(asset).json(&body);
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    }

    async fn catalog(&self, token: Option<&str>) -> (u16, Value) {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut request = client.get(self.url.replace("/operations", "/catalog"));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    }

    fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn a_caller_who_lost_the_access_does_not_get_the_old_answer() {
    let server = Server::start().await;
    let (_, done) = server.call("a", json!(1)).await;
    assert_eq!(done["output"]["target"], "target of a");
    server.open.store(false, Ordering::SeqCst);
    let (status, refused) = server.call("a", json!(1)).await;
    assert_eq!((status, &refused["code"]), (403, &json!("policy-refused")));
    assert!(!refused.to_string().contains("private reason"));
    server.open.store(true, Ordering::SeqCst);
    let (_, repeated) = server.call("a", json!(1)).await;
    assert_eq!(repeated["repeated"], true);
}

#[tokio::test]
async fn the_assets_of_a_caller_come_with_their_operations_and_without_their_targets() {
    let server = Server::start().await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = server.url.replace("/operations", "/assets");
    let get = async |token: Option<&str>| {
        let request = client.get(&url);
        let request = match token {
            Some(token) => request.bearer_auth(token),
            None => request,
        };
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json::<Value>().await.unwrap())
    };
    let (status, listed) = get(Some("a")).await;
    assert_eq!(status, 200, "{listed}");
    let assets = listed["assets"].as_array().unwrap();
    assert_eq!(assets.len(), 1);
    assert_eq!(assets[0]["asset"], "urn:a");
    let operations = assets[0]["operations"].as_array().unwrap();
    assert_eq!(operations.len(), 1, "{listed}");
    assert_eq!(operations[0]["name"], "fake.write");
    assert_eq!(operations[0]["contract"], json!(server.contract));
    assert_eq!(assets[0]["events"], json!(["fake.message@1"]));
    assert!(!listed.to_string().contains("target of"), "{listed}");

    let (status, refused) = get(None).await;
    assert_eq!((status, &refused["code"]), (401, &json!("token-refused")));
}

fn catalog() -> Catalog {
    Catalog {
        data_plane: "fake plane".into(),
        title: "Fake".into(),
        version: "1.2.3".into(),
        visibility: Box::new(Shows),
    }
}

const DCAT: &str = "http://www.w3.org/ns/dcat#";
const DCTERMS: &str = "http://purl.org/dc/terms/";

#[tokio::test]
async fn the_catalog_has_what_the_caller_may_see_with_or_without_an_agreement() {
    let server = Server::start_with(Some(catalog())).await;
    let (status, seen) = server.catalog(Some("engine")).await;
    assert_eq!(status, 200, "{seen}");
    assert_eq!(seen["@id"], "urn:contreforts:catalog:fake%20plane");
    let datasets = seen["dataset"].as_array().unwrap();
    let ids: Vec<&Value> = datasets.iter().map(|d| &d["@id"]).collect();
    // An id that isn't an IRI is made one. The token of a call names the asset as `identifier` has it.
    let made = "urn:contreforts:asset:fake%20plane:a%20room";
    assert_eq!(ids, ["urn:a", "urn:b", made]);
    let identifiers: Vec<&Value> = datasets.iter().map(|d| &d["identifier"]).collect();
    assert_eq!(identifiers, ["urn:a", "urn:b", "a room"]);
    assert_eq!(datasets[0]["title"], "Support");
    assert!(datasets[1].get("title").is_none());
    // No offer is known here.
    assert_eq!(datasets[0]["hasPolicy"], json!([]));

    let service = &datasets[2][format!("{DCTERMS}relation")];
    assert_eq!(
        service[format!("{DCAT}servesDataset")],
        json!({ "@id": made })
    );
    let description = &service[format!("{DCAT}endpointDescription")];
    let document = description["https://w3id.org/gaia-x/2511#formalDescription"].as_str();
    let document: Value = serde_json::from_str(document.unwrap()).unwrap();
    assert_eq!(document["info"]["title"], "Fake");
    // Its own operations, as long as they are served.
    let operations = document["x-contreforts-operations"].as_array().unwrap();
    assert_eq!(operations.len(), 1, "{document}");
    assert_eq!(operations[0]["contract"], json!(server.contract));
    assert!(document["webhooks"]["fake.message@1"].is_object());

    let text = seen.to_string();
    for private in ["target of", "hidden", "fake.gone"] {
        assert!(!text.contains(private), "{private}: {text}");
    }
}

#[tokio::test]
async fn who_sees_nothing_gets_an_empty_catalog() {
    let server = Server::start_with(Some(catalog())).await;
    let (status, seen) = server.catalog(Some("other")).await;
    assert_eq!((status, &seen["dataset"]), (200, &json!([])));
    let (status, refused) = server.catalog(None).await;
    assert_eq!((status, &refused["code"]), (401, &json!("token-refused")));
    // A data plane that says nothing of who sees what shows nothing.
    let server = Server::start().await;
    let (status, seen) = server.catalog(Some("engine")).await;
    assert_eq!((status, &seen["dataset"]), (200, &json!([])));
}

/// It loads no context: whoever reads it as JSON-LD needs no network.
#[tokio::test]
async fn the_catalog_is_rdf() {
    let server = Server::start_with(Some(catalog())).await;
    let (_, seen) = server.catalog(Some("engine")).await;
    let text = seen.to_string();
    let triples: Vec<String> = oxjsonld::JsonLdParser::new()
        .for_slice(text.as_bytes())
        .map(|quad| quad.unwrap().to_string())
        .collect();
    let has = |triple: String| {
        assert!(
            triples.iter().any(|t| t.starts_with(&triple)),
            "{triple}: {triples:#?}"
        );
    };
    let catalog = "<urn:contreforts:catalog:fake%20plane>";
    let kind = "<http://www.w3.org/1999/02/22-rdf-syntax-ns#type>";
    has(format!("{catalog} {kind} <{DCAT}Catalog>"));
    has(format!("{catalog} <{DCAT}dataset> <urn:a>"));
    has(format!("<urn:a> {kind} <{DCAT}Dataset>"));
    has(format!("<urn:a> <{DCTERMS}title> \"Support\""));
    has(format!("<urn:a> <{DCTERMS}identifier> \"urn:a\""));
    has(format!("<urn:a> <{DCTERMS}relation> _:"));
    assert!(triples.iter().any(|t| t.contains("#DataService>")));
}

#[tokio::test]
async fn a_key_is_not_shared_by_two_assets() {
    let server = Server::start().await;
    server.call("a", json!(1)).await;
    // The input names no target, so only the asset differs.
    let (_, refused) = server.call("b", json!(1)).await;
    assert_eq!(refused["code"], "key-reused");
}

#[tokio::test]
async fn two_large_numbers_are_two_inputs() {
    let server = Server::start().await;
    server.call("a", json!(9_007_199_254_740_992_u64)).await;
    let (_, refused) = server.call("a", json!(9_007_199_254_740_993_u64)).await;
    assert_eq!(refused["code"], "key-reused");
}

#[tokio::test]
async fn an_operation_that_panics_has_an_unknown_outcome() {
    let server = Server::start().await;
    for _ in 0..2 {
        let (status, unknown) = server.call("a", json!("panic")).await;
        assert_eq!((status, &unknown["code"]), (504, &json!("outcome-unknown")));
    }
    assert_eq!(server.runs(), 1);
}

#[tokio::test]
async fn an_undeclared_code_is_not_given_as_a_business_error() {
    let server = Server::start().await;
    for _ in 0..2 {
        let (_, refused) = server.call("a", json!("undeclared")).await;
        assert_eq!(refused["code"], "tool-unavailable");
        assert_eq!(refused["outcome"], "not-done");
    }
    assert_eq!(server.runs(), 2);
}

#[tokio::test]
async fn a_version_of_another_asset_is_not_shown() {
    let server = Server::start().await;
    let body = json!({
        "operation": "fake.write", "version": 2, "contract": "x",
        "key": "k", "firstTried": chrono::Utc::now(), "input": {},
    });
    let (_, refused) = server.send("a", body).await;
    assert_eq!(refused["code"], "version-not-served");
    let served = refused["served"].as_array().unwrap();
    assert_eq!(served.len(), 1);
    assert_eq!(served[0]["version"], 1);
}

#[tokio::test]
async fn a_request_too_large_is_refused() {
    let server = Server::start().await;
    let (status, refused) = server.call("a", json!("x".repeat(1024 * 1024))).await;
    assert_eq!((status, &refused["code"]), (400, &json!("request-invalid")));
}

#[test]
fn what_cannot_be_registered() {
    #[derive(Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct Login {
        #[schemars(extend("x-contreforts-secret" = true))]
        password: String,
    }
    struct Secret;
    #[async_trait::async_trait]
    impl Operation for Secret {
        type Input = Login;
        type Output = ();
        fn meta(&self) -> OperationMeta {
            META
        }
        fn target(&self, _: &Login) -> Option<String> {
            None
        }
        async fn run(&self, _: &CallContext, _: Login) -> Result<(), OperationError> {
            Ok(())
        }
    }
    let fake = |name| Fake {
        meta: OperationMeta { name, ..META },
        runs: Arc::default(),
    };
    let mut operations = Operations::new();
    let secret = operations.register(Secret);
    assert!(matches!(secret, Err(RegistrationError::SecretInput(_))));
    operations.register(fake("fake.write")).unwrap();
    let again = operations.register(fake("fake.write"));
    assert!(matches!(again, Err(RegistrationError::Duplicate(_))));
    for name in ["write", "Fake.write", "fake.", "fake.a.b", "fake.wr ite"] {
        let refused = operations.register(fake(name));
        assert!(matches!(refused, Err(RegistrationError::Name(_))), "{name}");
    }
}

#[test]
fn an_operation_and_its_version() {
    let parsed: OperationRef = "matrix.notify@12".parse().unwrap();
    assert_eq!(parsed.to_string(), "matrix.notify@12");
    for wrong in ["matrix.notify", "matrix.notify@", "@1", "matrix.notify@one"] {
        assert!(wrong.parse::<OperationRef>().is_err(), "{wrong}");
    }
}

#[derive(Deserialize, JsonSchema)]
#[allow(dead_code)]
struct Nested {
    room: Room,
}

#[derive(Deserialize, JsonSchema)]
#[allow(dead_code)]
struct Room {
    name: String,
}

struct WithDefinitions;

#[async_trait::async_trait]
impl Operation for WithDefinitions {
    type Input = Nested;
    type Output = ();
    fn meta(&self) -> OperationMeta {
        OperationMeta::new("fake.nested", 1, "use")
    }
    fn target(&self, _: &Nested) -> Option<String> {
        None
    }
    async fn run(&self, _: &CallContext, _: Nested) -> Result<(), OperationError> {
        Ok(())
    }
}

#[test]
fn the_description_of_the_endpoint() {
    let mut operations = Operations::new();
    let fake = Fake {
        meta: META,
        runs: Arc::default(),
    };
    operations.register(fake).unwrap();
    operations.register(WithDefinitions).unwrap();
    let description = operations.describe("Fake", "1.2.3");
    let documents: Vec<_> = operations.documents().cloned().collect();
    assert_eq!(description["x-contreforts-operations"], json!(documents));

    assert!(description["paths"]["/assets"]["get"].is_object());
    assert!(description["paths"]["/catalog"]["get"].is_object());
    let post = &description["paths"]["/operations"]["post"];
    let body = &post["requestBody"]["content"]["application/json"]["schema"];
    let body = jsonschema::validator_for(body).unwrap();
    let call = |index: usize, input: Value| {
        json!({
            "operation": documents[index].name, "version": 1,
            "contract": documents[index].contract, "key": "k",
            "firstTried": "2026-12-29T10:00:00Z", "input": input,
        })
    };
    let nested = documents
        .iter()
        .position(|d| d.name == "fake.nested")
        .unwrap();
    assert!(body.is_valid(&call(1 - nested, json!({ "order": 1 }))));
    // Its schema has definitions of its own.
    assert!(body.is_valid(&call(nested, json!({ "room": { "name": "a" } }))));
    assert!(!body.is_valid(&call(nested, json!({ "room": { "name": 1 } }))));
    assert!(!body.is_valid(&call(nested, json!({ "order": 1 }))));
    let mut wrong = call(1 - nested, json!({ "order": 1 }));
    wrong["contract"] = "sha256:00".into();
    assert!(!body.is_valid(&wrong));

    let of_an_asset = ["fake.nested@1".parse().unwrap()];
    let of_an_asset = operations.only(&of_an_asset).unwrap().describe("Fake", "1");
    let expected = json!([documents[nested]]);
    assert_eq!(of_an_asset["x-contreforts-operations"], expected);
    assert!(
        !of_an_asset
            .to_string()
            .contains(&documents[1 - nested].name)
    );
    let unknown = ["fake.nested@2".parse().unwrap()];
    assert!(operations.only(&unknown).is_err());

    assert!(description.get("webhooks").is_none());
    #[derive(Serialize, JsonSchema)]
    struct Message {
        text: String,
    }
    let meta = EventMeta {
        name: "fake.message",
        version: 1,
        label: "",
        description: "",
    };
    operations.register_event::<Message>(meta).unwrap();
    assert!(operations.register_event::<Message>(meta).is_err());
    let of_an_asset = ["fake.message@1".parse().unwrap()];
    let events = operations.only(&of_an_asset).unwrap().describe("Fake", "1");
    assert_eq!(events["x-contreforts-operations"], json!([]));
    let body = &events["webhooks"]["fake.message@1"]["post"]["requestBody"];
    let body = jsonschema::validator_for(&body["content"]["application/json"]["schema"]).unwrap();
    let event = |data: Value| {
        json!({
            "id": "1", "asset": "a", "kind": "fake.message", "version": 1,
            "time": "2026-12-29T10:00:00Z", "data": data,
        })
    };
    assert!(body.is_valid(&event(json!({ "text": "a" }))));
    assert!(!body.is_valid(&event(json!({}))));

    let empty = Operations::new().describe("Empty", "1");
    let post = &empty["paths"]["/operations"]["post"];
    let body = &post["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(*body, json!(false));
}
