use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agreements_files::{
    AgreementsFile, CheckAssets, FileError, PublicKey, Settings, SignedFiles, caller_token,
    listing_token, sign,
};
use chrono::{TimeDelta, Utc};
use data_plane_runtime::{AgreementSource, Asset, Memory, Refusal};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use tempfile::TempDir;

const PIPELINE: u8 = 9;
const NEW_PIPELINE: u8 = 10;
const ENGINE: u8 = 1;
const AGENT: u8 = 2;

fn key(byte: u8) -> EncodingKey {
    // A private key is its 32 bytes, after a fixed start (RFC 8410).
    let start = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
    EncodingKey::from_ed_der(&[start.as_slice(), &[byte; 32]].concat())
}

fn public(byte: u8) -> Value {
    json!(PublicKey::of(&key(byte)).unwrap())
}

/// The engine may use both rooms, and the agent the first one.
fn content(number: u64) -> Value {
    let policy = json!({ "permission": [{ "action": "use" }] });
    let agreement = |caller, asset| json!({ "caller": caller, "asset": asset, "policy": policy });
    let asset = |id: &str| json!({ "id": id, "target": format!("!{id}"), "operations": ["matrix.notify@1"] });
    json!({
        "proxy": "matrix", "number": number,
        "issued": Utc::now(), "expires": Utc::now() + TimeDelta::days(30),
        "callers": [
            { "name": "engine", "key": public(ENGINE) },
            { "name": "agent", "key": public(AGENT) },
        ],
        "assets": [asset("support"), asset("sales")],
        "agreements": [
            agreement("engine", "support"), agreement("engine", "sales"),
            agreement("agent", "support"),
        ],
    })
}

fn listen(content: &mut Value, caller: &str, asset: &str, push: &str) {
    for asset in content["assets"].as_array_mut().unwrap() {
        asset["events"] = json!(["matrix.message@1"]);
    }
    content["events"] = json!([{ "caller": caller, "asset": asset, "push": push }]);
}

/// Signed without any check, as a faulty pipeline would.
fn signed_as(content: &Value, byte: u8, typ: &str) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some(typ.into());
    jsonwebtoken::encode(&header, content, &key(byte)).unwrap()
}

fn signed(content: &Value) -> String {
    signed_as(content, PIPELINE, "contreforts-agreements")
}

struct Case {
    dir: TempDir,
    memory: Arc<Memory>,
}

impl Case {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let memory = Memory::open(dir.path().join("memory"), &[1; 32]).unwrap();
        Self {
            dir,
            memory: Arc::new(memory),
        }
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("agreements")
    }

    fn write(&self, text: &str) {
        fs::write(self.file(), text).unwrap();
    }

    fn open(&self) -> Result<SignedFiles, FileError> {
        self.open_as(Some(key(8)))
    }

    fn open_as(&self, event_key: Option<EncodingKey>) -> Result<SignedFiles, FileError> {
        self.open_checked(event_key, None)
    }

    fn open_checked(
        &self,
        event_key: Option<EncodingKey>,
        check: Option<CheckAssets>,
    ) -> Result<SignedFiles, FileError> {
        let keys = [PIPELINE, NEW_PIPELINE].map(|k| serde_json::from_value(public(k)).unwrap());
        let settings = Settings {
            file: self.file(),
            data_plane: "matrix".into(),
            keys: keys.into(),
            event_key,
            check,
        };
        SignedFiles::open(settings, self.memory.clone())
    }

    fn open_with(&self, content: &Value) -> SignedFiles {
        self.write(&signed(content));
        self.open().unwrap()
    }
}

fn token(caller: &str, asset: &str, byte: u8) -> String {
    caller_token(caller, "matrix", asset, TimeDelta::minutes(5), &key(byte)).unwrap()
}

async fn opens(files: &SignedFiles, token: &str) -> bool {
    match files.access(token).await {
        Ok(_) => true,
        Err(Refusal::Token(_)) => false,
        Err(other) => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_token_opens_one_asset_of_its_caller() {
    let case = Case::new();
    let mut content = content(1);
    content["assets"][1]["settings"] = json!({ "language": "fr" });
    let files = case.open_with(&content);
    let access = files
        .access(&token("engine", "sales", ENGINE))
        .await
        .unwrap();
    assert_eq!(access.caller, "engine");
    assert_eq!(access.asset.id, "sales");
    assert_eq!(access.asset.target, "!sales");
    assert_eq!(access.asset.settings["language"], "fr");
    assert_eq!(access.asset.operations[0].to_string(), "matrix.notify@1");
    assert!(opens(&files, &token("agent", "support", AGENT)).await);

    // Another's asset, no asset, another's name, nobody.
    assert!(!opens(&files, &token("agent", "sales", AGENT)).await);
    assert!(!opens(&files, &token("engine", "none", ENGINE)).await);
    assert!(!opens(&files, &token("engine", "support", AGENT)).await);
    assert!(!opens(&files, &token("nobody", "support", ENGINE)).await);
    assert!(!opens(&files, "nothing").await);
}

/// It asks what it may use before it names one, and learns nothing of what others may.
#[tokio::test]
async fn a_caller_lists_its_own_assets_and_no_other() {
    let case = Case::new();
    let mut content = content(1);
    let files = case.open_with(&content);
    let list = |caller, byte| listing_token(caller, "matrix", TimeDelta::minutes(5), &key(byte));
    let ids = async |files: &SignedFiles, token: String| {
        let accesses = files.accesses_of(&token).await.ok()?;
        Some(accesses.into_iter().map(|a| a.asset.id).collect::<Vec<_>>())
    };
    let engine = list("engine", ENGINE).unwrap();
    let both = Some(vec!["sales".to_owned(), "support".to_owned()]);
    assert_eq!(ids(&files, engine.clone()).await, both);
    let one = Some(vec!["support".to_owned()]);
    assert_eq!(ids(&files, list("agent", AGENT).unwrap()).await, one);
    // The token of an asset lists this one only, and the one of a list calls nothing.
    assert_eq!(ids(&files, token("engine", "support", ENGINE)).await, one);
    assert!(!opens(&files, &engine).await);
    // Another's name, nobody.
    assert_eq!(ids(&files, list("engine", AGENT).unwrap()).await, None);
    assert_eq!(ids(&files, list("nobody", ENGINE).unwrap()).await, None);

    // Withdrawn, it isn't there any more. A caller without any has an empty list.
    content["number"] = json!(2);
    content["agreements"] = json!([]);
    case.write(&signed(&content));
    files.reload().unwrap();
    assert_eq!(ids(&files, engine).await, Some(vec![]));
}

/// For the catalog, which shows an asset before there is an agreement on it.
#[tokio::test]
async fn the_listing_token_says_who_asks_and_finds_every_asset() {
    let case = Case::new();
    let files = case.open_with(&content(1));
    let list = |caller, byte| listing_token(caller, "matrix", TimeDelta::minutes(5), &key(byte));
    let listing = async |token: String| {
        let listing = files.listing(&token).await.ok()?;
        let ids = listing.assets.into_iter().map(|a| a.id);
        Some((listing.caller, ids.collect::<Vec<_>>()))
    };
    let both = vec!["sales".to_owned(), "support".to_owned()];
    let agent = Some(("agent".to_owned(), both));
    assert_eq!(listing(list("agent", AGENT).unwrap()).await, agent);
    // The token of an asset says nothing of the others.
    let one = Some(("agent".to_owned(), vec!["support".to_owned()]));
    assert_eq!(listing(token("agent", "support", AGENT)).await, one);
    assert_eq!(listing(token("agent", "sales", AGENT)).await, None);
    assert_eq!(listing(list("engine", AGENT).unwrap()).await, None);
}

/// `sales` has no agreement here: it is checked too, and with the others.
#[tokio::test]
async fn the_connector_can_refuse_the_assets_of_a_file() {
    let one_language = |assets: &[Asset]| {
        let same = |pair: &[Asset]| pair[0].settings == pair[1].settings;
        let same = assets.len() == 2 && assets.windows(2).all(same);
        same.then_some(()).ok_or("two languages".to_owned())
    };
    let case = Case::new();
    let mut content = content(1);
    let agreements = content["agreements"].as_array_mut().unwrap();
    agreements.retain(|a| a["asset"] == "support");
    case.write(&signed(&content));
    let files = case.open_checked(None, Some(one_language)).unwrap();

    content["number"] = json!(2);
    content["assets"][1]["settings"] = json!({ "language": "fr" });
    case.write(&signed(&content));
    let refused = files.reload().unwrap_err().to_string();
    assert!(refused.contains("two languages"), "{refused}");
    assert_eq!(files.status().number, 1);
    assert!(opens(&files, &token("engine", "support", ENGINE)).await);

    // Its number wasn't used.
    content["assets"][0]["settings"] = json!({ "language": "fr" });
    case.write(&signed(&content));
    assert!(files.reload().unwrap());
}

#[tokio::test]
async fn a_token_is_for_one_data_plane_and_a_few_minutes() {
    let case = Case::new();
    let files = case.open_with(&content(1));
    let made = |data_plane, minutes| {
        let life = TimeDelta::minutes(minutes);
        caller_token("engine", data_plane, "support", life, &key(ENGINE)).unwrap()
    };
    assert!(opens(&files, &made("matrix", 10)).await);
    assert!(!opens(&files, &made("forgejo", 5)).await);
    assert!(!opens(&files, &made("matrix", -2)).await);
    assert!(!opens(&files, &made("matrix", 60)).await);

    let claims = |change: fn(&mut Value)| {
        let exp = (Utc::now() + TimeDelta::minutes(5)).timestamp();
        let mut claims =
            json!({ "iss": "engine", "aud": "matrix", "asset": "support", "exp": exp });
        change(&mut claims);
        claims
    };
    let with = |claims: &Value, header: &Header, key: &EncodingKey| {
        jsonwebtoken::encode(header, claims, key).unwrap()
    };
    let ed = Header::new(Algorithm::EdDSA);
    assert!(opens(&files, &with(&claims(|_| {}), &ed, &key(ENGINE))).await);
    for change in [
        (|c: &mut Value| drop(c.as_object_mut().unwrap().remove("exp"))) as fn(&mut Value),
        |c| drop(c.as_object_mut().unwrap().remove("aud")),
        |c| drop(c.as_object_mut().unwrap().remove("asset")),
        |c| c["nbf"] = (Utc::now() + TimeDelta::minutes(4)).timestamp().into(),
    ] {
        let claims = claims(change);
        assert!(
            !opens(&files, &with(&claims, &ed, &key(ENGINE))).await,
            "{claims}"
        );
    }
    // Signed with the public key as if it were a shared secret.
    let public = format!("{}=", public(ENGINE)["x"].as_str().unwrap());
    let secret = EncodingKey::from_urlsafe_base64_secret(&public).unwrap();
    let hmac = Header::new(Algorithm::HS256);
    assert!(!opens(&files, &with(&claims(|_| {}), &hmac, &secret)).await);
}

#[test]
fn a_file_that_is_refused() {
    let case = Case::new();
    let refused = |text: &str| {
        case.write(text);
        case.open()
            .err()
            .unwrap_or_else(|| panic!("accepted: {text}"))
    };
    assert!(matches!(case.open(), Err(FileError::Read(_))));
    assert!(matches!(refused("nothing"), FileError::Signature));
    let by_another = signed_as(&content(1), ENGINE, "contreforts-agreements");
    assert!(matches!(refused(&by_another), FileError::Signature));
    // The content of one, the signature of another.
    let (one, other) = (signed(&content(1)), signed(&content(2)));
    let parts = |t: &str| t.split('.').map(str::to_owned).collect::<Vec<_>>();
    let mixed = [&parts(&one)[..2], &parts(&other)[2..]].concat().join(".");
    assert!(matches!(refused(&mixed), FileError::Signature));
    let token = signed_as(&content(1), PIPELINE, "JWT");
    assert!(matches!(refused(&token), FileError::Content(_)));

    let with = |change: &dyn Fn(&mut Value)| {
        let mut content = content(1);
        change(&mut content);
        refused(&signed(&content))
    };
    let days = |d| json!(Utc::now() + TimeDelta::days(d));
    assert!(matches!(
        with(&|c| c["proxy"] = "forgejo".into()),
        FileError::OtherDataPlane(_)
    ));
    assert!(matches!(
        with(&|c| c["expires"] = days(-1)),
        FileError::Expired(_)
    ));
    assert!(matches!(
        with(&|c| c["issued"] = days(1)),
        FileError::Future(_)
    ));
    let changes: [&dyn Fn(&mut Value); 21] = [
        &|c| c["event"] = json!([]),
        &|c| c["assets"][0]["setings"] = json!({}),
        &|c| c["assets"][0]["settings"] = json!("fr"),
        &|c| c["assets"][0]["operations"] = json!(["matrix.notify"]),
        &|c| c["assets"][1]["id"] = "support".into(),
        &|c| c["callers"][0]["key"]["d"] = "AAAA".into(),
        &|c| c["callers"][0]["key"]["x"] = "AAAA".into(),
        &|c| c["callers"][0]["key"]["crv"] = "X25519".into(),
        &|c| c["callers"][0]["name"] = "".into(),
        // Two names for one key.
        &|c| c["callers"][0]["key"] = public(AGENT),
        &|c| c["agreements"][0]["caller"] = "nobody".into(),
        &|c| c["agreements"][0]["asset"] = "none".into(),
        &|c| c["agreements"][1]["asset"] = "support".into(),
        &|c| c["agreements"][0]["policy"]["permission"][0]["duty"] = json!([{ "action": "use" }]),
        &|c| c["assets"][0]["events"] = json!(["matrix.message"]),
        &|c| {
            listen(c, "engine", "support", "https://engine.example/events");
            let twice = c["events"][0].clone();
            c["events"].as_array_mut().unwrap().push(twice);
        },
        &|c| listen(c, "agent", "sales", "https://agent.example/events"),
        &|c| listen(c, "engine", "support", "ftp://engine.example/events"),
        &|c| {
            listen(
                c,
                "engine",
                "support",
                "https://me:secret@engine.example/events",
            )
        },
        &|c| {
            listen(c, "engine", "support", "https://engine.example/events");
            c["assets"][0]["events"] = json!([]);
        },
        // An action that needs a mandate.
        &|c| {
            c["agreements"][0]["policy"]["permission"][0]["constraint"] =
                json!([{ "leftOperand": "mandate", "operator": "eq", "rightOperand": "x" }]);
        },
    ];
    for (index, change) in changes.iter().enumerate() {
        assert!(
            matches!(with(change), FileError::Content(_)),
            "change {index}"
        );
    }
    // Right, but for a data plane that has no key to sign events with.
    let mut listened = content(1);
    listen(
        &mut listened,
        "engine",
        "support",
        "https://engine.example/events",
    );
    case.write(&signed(&listened));
    assert!(matches!(case.open_as(None), Err(FileError::Content(_))));
    // None of them used the number.
    case.open().unwrap();
}

#[tokio::test]
async fn a_new_file_replaces_the_old_one_and_a_refused_one_does_not() {
    let case = Case::new();
    let files = case.open_with(&content(5));
    let agent = token("agent", "support", AGENT);
    assert!(!files.reload().unwrap());

    // The agent is withdrawn.
    let mut without = content(6);
    without["agreements"].as_array_mut().unwrap().pop();
    case.write(&signed(&without));
    assert!(opens(&files, &agent).await);
    assert!(files.reload().unwrap());
    assert!(!opens(&files, &agent).await);

    // An older file, or another one with this number, would give it back.
    for back in [content(5), content(6)] {
        case.write(&signed(&back));
        assert!(matches!(files.reload(), Err(FileError::Number(_))));
        assert!(matches!(case.open(), Err(FileError::Number(_))));
        assert!(!opens(&files, &agent).await);
    }
    case.write("cut");
    assert!(files.reload().is_err());
    fs::remove_file(case.file()).unwrap();
    assert!(files.reload().is_err());
    assert!(opens(&files, &token("engine", "support", ENGINE)).await);
    assert_eq!(files.status().number, 6);

    // To give it back: a higher number, here with the new key of the pipeline.
    case.write(&signed_as(
        &content(7),
        NEW_PIPELINE,
        "contreforts-agreements",
    ));
    assert!(files.reload().unwrap());
    assert!(opens(&files, &agent).await);
}

#[tokio::test]
async fn an_expired_file_opens_nothing() {
    let case = Case::new();
    let mut short = content(1);
    short["expires"] = json!(Utc::now() + TimeDelta::seconds(1));
    let files = case.open_with(&short);
    let engine = token("engine", "support", ENGINE);
    assert!(opens(&files, &engine).await);
    assert!(files.status().expires_soon);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(!opens(&files, &engine).await);
    case.write(&signed(&content(2)));
    assert!(files.reload().unwrap());
    assert!(opens(&files, &engine).await);
    assert!(!files.status().expires_soon);
}

#[tokio::test]
async fn a_change_is_seen_without_a_restart() {
    let case = Case::new();
    let files = case.open_with(&content(1));
    let watch = files.watch(Duration::from_millis(20));
    case.write("cut");
    tokio::time::sleep(Duration::from_millis(100)).await;
    case.write(&signed(&content(2)));
    for _ in 0..100 {
        if files.status().number == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(files.status().number, 2);
    watch.abort();
}

#[tokio::test]
async fn a_caller_can_change_its_key() {
    let case = Case::new();
    let mut both = content(1);
    let new = json!({ "name": "engine", "key": public(3) });
    both["callers"].as_array_mut().unwrap().push(new);
    let files = case.open_with(&both);
    for byte in [ENGINE, 3] {
        assert!(opens(&files, &token("engine", "support", byte)).await);
    }
}

#[test]
fn the_pipeline_cannot_sign_what_would_be_refused() {
    let file = |change: fn(&mut Value)| -> AgreementsFile {
        let mut content = content(1);
        change(&mut content);
        serde_json::from_value(content).unwrap()
    };
    assert!(sign(&file(|_| {}), &key(PIPELINE)).is_ok());
    let wrong = file(|c| c["agreements"][0]["caller"] = "nobody".into());
    assert!(matches!(
        sign(&wrong, &key(PIPELINE)),
        Err(FileError::Content(_))
    ));
}

/// Or an installation would believe that its security key counts.
#[test]
#[cfg(not(feature = "security-key"))]
fn a_security_key_needs_its_build_feature() {
    let key = json!({ "kty": "EC", "crv": "P-256", "x": "", "y": "", "rpId": "", "origin": "" });
    let refused = serde_json::from_value::<agreements_files::PipelineKey>(key).unwrap_err();
    assert!(refused.to_string().contains("security-key"), "{refused}");
}
