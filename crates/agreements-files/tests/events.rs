//! From the connector to a consumer, over HTTP, with real signed files.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agreements_files::{AgreementsFile, PublicKey, Settings, SignedFiles, check_event_token, sign};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{TimeDelta, Utc};
use data_plane_runtime::{
    Events, Memory, NewEvent, NotAccepted, OdrlPolicy, Recipient, Subscription, Subscriptions,
};
use jsonwebtoken::EncodingKey;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::task::JoinHandle;

const PIPELINE: u8 = 9;
const DATA_PLANE: u8 = 8;
const ROOM: &str = "!support";

fn key(byte: u8) -> EncodingKey {
    // A private key is its 32 bytes, after a fixed start (RFC 8410).
    let start = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
    EncodingKey::from_ed_der(&[start.as_slice(), &[byte; 32]].concat())
}

fn public(byte: u8) -> PublicKey {
    PublicKey::of(&key(byte)).unwrap()
}

/// The name of a consumer, its address, its key, and what its policy permits.
type Entry<'a> = (&'a str, &'a str, u8, &'a str);

/// A consumer. It answers what it is told, then 204.
#[derive(Clone, Default)]
struct Consumer {
    name: &'static str,
    received: Arc<Mutex<Vec<Value>>>,
    answers: Arc<Mutex<VecDeque<StatusCode>>>,
}

async fn receive(
    State(consumer): State<Consumer>,
    headers: HeaderMap,
    Json(event): Json<Value>,
) -> StatusCode {
    let token = headers["authorization"].to_str().unwrap();
    let token = token.strip_prefix("Bearer ").unwrap();
    let asset = check_event_token(token, "matrix", consumer.name, &public(DATA_PLANE));
    assert_eq!(json!(asset.unwrap()), event["asset"]);
    // Nor another consumer's, nor a token of call.
    assert!(check_event_token(token, "matrix", "other", &public(DATA_PLANE)).is_err());
    assert!(check_event_token(token, "matrix", consumer.name, &public(PIPELINE)).is_err());
    consumer.received.lock().unwrap().push(event);
    let answer = consumer.answers.lock().unwrap().pop_front();
    answer.unwrap_or(StatusCode::NO_CONTENT)
}

impl Consumer {
    async fn start(name: &'static str, answers: &[StatusCode]) -> (Self, String) {
        let consumer = Self {
            name,
            answers: Arc::new(Mutex::new(answers.iter().copied().collect())),
            ..Self::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}/events", listener.local_addr().unwrap());
        let router = Router::new().route("/events", post(receive));
        let router = router.with_state(consumer.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        (consumer, address)
    }

    async fn wait(&self, count: usize) -> Vec<Value> {
        for _ in 0..200 {
            let received = self.received.lock().unwrap().clone();
            if received.len() >= count {
                return received;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{}: {:?}", self.name, self.received.lock().unwrap());
    }

    fn count(&self) -> usize {
        self.received.lock().unwrap().len()
    }
}

struct Case {
    dir: TempDir,
}

impl Case {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self { dir }
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("agreements")
    }

    fn sign(&self, number: u64, expires: TimeDelta, consumers: &[Entry]) {
        let of = |f: &dyn Fn(&Entry) -> Value| -> Vec<Value> { consumers.iter().map(f).collect() };
        let content = json!({
            "proxy": "matrix", "number": number,
            "issued": Utc::now(), "expires": Utc::now() + expires,
            "callers": of(&|(name, _, key, _)| json!({ "name": name, "key": public(*key) })),
            "assets": [{
                "id": "support", "target": ROOM, "operations": [], "events": ["matrix.message@1"],
            }],
            "agreements": of(&|(name, _, _, action)| json!({
                "caller": name, "asset": "support",
                "policy": { "permission": [{ "action": action }] },
            })),
            "events": of(&|(name, push, _, _)| json!({
                "caller": name, "asset": "support", "push": push,
            })),
        });
        let file: AgreementsFile = serde_json::from_value(content).unwrap();
        std::fs::write(self.file(), sign(&file, &key(PIPELINE)).unwrap()).unwrap();
    }

    fn settings(&self) -> Settings {
        Settings {
            file: self.file(),
            data_plane: "matrix".into(),
            keys: vec![public(PIPELINE).into()],
            event_key: Some(key(DATA_PLANE)),
            check: None,
        }
    }

    fn open(&self) -> (Arc<Events>, SignedFiles, JoinHandle<()>) {
        // A delivery that was just stopped may still be writing. A real restart ends the process.
        let end = Instant::now() + Duration::from_secs(5);
        let memory = loop {
            match Memory::open(self.dir.path().join("memory"), &[1; 32]) {
                Ok(memory) => break memory,
                Err(e) if Instant::now() > end => panic!("{e}"),
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        let memory = Arc::new(memory);
        let files = SignedFiles::open(self.settings(), memory.clone()).unwrap();
        let events = Events::new(files.clone(), OdrlPolicy, memory).unwrap();
        let events = Arc::new(events.with_limit(3));
        let delivery = tokio::spawn(events.clone().deliver());
        (events, files, delivery)
    }
}

fn message(id: &str) -> NewEvent {
    NewEvent {
        kind: "matrix.message@1".parse().unwrap(),
        source_id: id.into(),
        time: Utc::now(),
        data: json!({ "text": id }),
        only_for: None,
    }
}

fn texts(events: &[Value]) -> Vec<&str> {
    let texts = events.iter().map(|e| e["data"]["text"].as_str().unwrap());
    texts.collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_event_is_sent_until_it_is_stored_with_the_same_id() {
    let case = Case::new();
    let wrong = [
        StatusCode::INTERNAL_SERVER_ERROR,
        // Not a confirmation, nor somewhere else to go.
        StatusCode::OK,
    ];
    let (engine, address) = Consumer::start("engine", &wrong).await;
    case.sign(1, TimeDelta::days(30), &[("engine", &address, 1, "read")]);
    let (events, _, _) = case.open();
    assert_eq!(events.targets().unwrap(), [ROOM.to_owned()].into());
    assert_eq!(events.position(ROOM).await.unwrap(), None);
    let mut other = message("other");
    other.kind = "matrix.reaction@1".parse().unwrap();
    let new = [message("a"), other, message("b")];
    events.accept(ROOM, &new, "p1").await.unwrap();
    assert_eq!(events.position(ROOM).await.unwrap().as_deref(), Some("p1"));

    let received = engine.wait(4).await;
    assert_eq!(texts(&received), ["a", "a", "a", "b"]);
    assert_eq!(received[0], received[1]);
    assert_eq!(received[0], received[2]);
    assert_ne!(received[2]["id"], received[3]["id"]);
    // Read again in the tool: the consumer sees that it has it.
    events.accept(ROOM, &[message("a")], "p2").await.unwrap();
    let received = engine.wait(5).await;
    assert_eq!(received[4]["id"], received[0]["id"]);
    // Nobody listens to this one.
    events.accept("!sales", &[message("c")], "p").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(engine.count(), 5);
    assert_eq!(events.status().await.unwrap()[0].waiting, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_consumer_that_is_down_loses_nothing_and_stops_no_other() {
    let case = Case::new();
    let (agent, of_agent) = Consumer::start("agent", &[]).await;
    // Nothing listens there.
    let nowhere = "http://127.0.0.1:1/events";
    let consumers = |engine: &str, number| {
        let both = [
            ("engine", engine, 1, "read"),
            ("agent", &of_agent, 2, "read"),
        ];
        case.sign(number, TimeDelta::days(30), &both);
    };
    consumers(nowhere, 1);
    let (events, _, delivery) = case.open();
    for id in ["a", "b", "c"] {
        events.accept(ROOM, &[message(id)], id).await.unwrap();
    }
    assert_eq!(texts(&agent.wait(3).await), ["a", "b", "c"]);
    // Full: the connector stops reading, and loses nothing.
    let refused = events.accept(ROOM, &[message("d")], "d").await;
    assert!(matches!(refused, Err(NotAccepted::Full { caller, .. }) if caller == "engine"));
    assert_eq!(events.position(ROOM).await.unwrap().as_deref(), Some("c"));
    let status = events.status().await.unwrap();
    let engine = status.iter().find(|s| s.caller == "engine").unwrap();
    assert_eq!(engine.waiting, 3);
    assert!(engine.since.is_some() && engine.error.as_ref().unwrap().contains("refused"));

    // The data plane restarts, and the consumer has moved.
    delivery.abort();
    let _ = delivery.await;
    drop(events);
    let (engine, address) = Consumer::start("engine", &[]).await;
    consumers(&address, 2);
    let (events, _, _) = case.open();
    assert_eq!(texts(&engine.wait(3).await), ["a", "b", "c"]);
    events.accept(ROOM, &[message("d")], "d").await.unwrap();
    assert_eq!(texts(&engine.wait(4).await)[3], "d");
    assert_eq!(agent.wait(4).await.len(), 4);
}

/// Such as the answer to its question.
#[tokio::test(flavor = "multi_thread")]
async fn an_event_can_be_for_one_consumer_only() {
    let case = Case::new();
    let (engine, of_engine) = Consumer::start("engine", &[]).await;
    let (agent, of_agent) = Consumer::start("agent", &[]).await;
    let consumers = [
        ("engine", &*of_engine, 1, "read"),
        ("agent", &*of_agent, 2, "read"),
    ];
    case.sign(1, TimeDelta::days(30), &consumers);
    let (events, _, _) = case.open();
    let of = |caller: &str, asset: &str| Recipient {
        caller: caller.into(),
        asset: asset.into(),
    };
    let mut answer = message("answer");
    answer.only_for = Some(of("agent", "support"));
    let mut elsewhere = message("elsewhere");
    elsewhere.only_for = Some(of("agent", "sales"));
    let new = [answer, elsewhere, message("all")];
    events.accept(ROOM, &new, "p").await.unwrap();
    assert_eq!(texts(&agent.wait(2).await), ["answer", "all"]);
    assert_eq!(texts(&engine.wait(1).await), ["all"]);

    let kind = |kind: &str| kind.parse().unwrap();
    let agent = of("agent", "support");
    let access = events.consumer(&agent, &kind("matrix.message@1")).unwrap();
    assert_eq!(
        (access.caller, access.asset.id),
        (agent.caller.clone(), agent.asset.clone())
    );
    assert!(events.consumer(&agent, &kind("matrix.other@1")).is_none());
    assert!(
        events
            .consumer(&of("agent", "sales"), &kind("matrix.message@1"))
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_agreement_nothing_is_sent() {
    let case = Case::new();
    let (engine, address) = Consumer::start("engine", &[]).await;
    // A right to post isn't a right to read.
    case.sign(1, TimeDelta::days(30), &[("engine", &address, 1, "create")]);
    let (events, files, _) = case.open();
    events.accept(ROOM, &[message("a")], "a").await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(events.status().await.unwrap()[0].waiting, 1);

    // Withdrawn, then given back: what waited is gone.
    case.sign(2, TimeDelta::days(30), &[]);
    files.reload().unwrap();
    assert!(events.status().await.unwrap().is_empty());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    case.sign(3, TimeDelta::seconds(4), &[("engine", &address, 1, "read")]);
    files.reload().unwrap();
    events.accept(ROOM, &[message("b")], "b").await.unwrap();
    assert_eq!(texts(&engine.wait(1).await), ["b"]);

    // Expired, the file says nothing of who has an access: the connector waits.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let refused = events.accept(ROOM, &[message("c")], "c").await;
    assert!(matches!(refused, Err(NotAccepted::Unknown)));
    assert_eq!((events.targets(), engine.count()), (None, 1));
    assert_eq!(files.accesses(), None);
}

/// Such as a room where people answer the connector itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_can_be_read_without_a_consumer() {
    let case = Case::new();
    case.sign(
        1,
        TimeDelta::days(30),
        &[("engine", "http://127.0.0.1:1", 1, "read")],
    );
    let memory = Memory::open(case.dir.path().join("memory"), &[1; 32]).unwrap();
    let memory = Arc::new(memory);
    let files = SignedFiles::open(case.settings(), memory.clone()).unwrap();
    let accesses = files.accesses().unwrap();
    assert_eq!(accesses.len(), 1);
    assert_eq!(
        (&*accesses[0].caller, &*accesses[0].asset.target),
        ("engine", ROOM)
    );

    let events = Events::new(files, OdrlPolicy, memory).unwrap();
    let events = Arc::new(events.with_targets(|| ["!tasks".to_owned()].into()));
    assert_eq!(
        events.targets().unwrap(),
        ["!tasks".to_owned(), ROOM.to_owned()].into()
    );
    for target in ["!tasks", "!sales"] {
        events.accept(target, &[], "p").await.unwrap();
    }
    // It first forgets what nobody reads.
    let delivery = tokio::spawn(events.clone().deliver());
    for _ in 0..100 {
        if events.position("!sales").await.unwrap().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(events.position("!sales").await.unwrap(), None);
    assert_eq!(
        events.position("!tasks").await.unwrap().as_deref(),
        Some("p")
    );
    delivery.abort();
}

/// Counts how often the agreements are looked at.
struct Counted(SignedFiles, Arc<AtomicUsize>);

impl Subscriptions for Counted {
    fn subscriptions(&self) -> Option<Vec<Subscription>> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.subscriptions()
    }

    fn token(&self, subscription: &Subscription) -> Result<String, String> {
        self.0.token(subscription)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn with_nothing_to_send_it_rests() {
    let case = Case::new();
    let (engine, address) = Consumer::start("engine", &[]).await;
    case.sign(1, TimeDelta::days(30), &[("engine", &address, 1, "read")]);
    let (_, files, _) = case.open();
    let memory = Memory::open(case.dir.path().join("other"), &[1; 32]).unwrap();
    let looks = Arc::new(AtomicUsize::new(0));
    let source = Counted(files, looks.clone());
    let events = Arc::new(Events::new(source, OdrlPolicy, Arc::new(memory)).unwrap());
    tokio::spawn(events.clone().deliver());
    events.accept(ROOM, &[message("a")], "a").await.unwrap();
    engine.wait(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(looks.load(Ordering::Relaxed) < 10, "{looks:?}");
}
