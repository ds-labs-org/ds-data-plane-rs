use agreements_files::{
    Agreement, AgreementsFile, AssetEntry, CallerEntry, PublicKey, caller_token, sign,
};
use chrono::{TimeDelta, Utc};
use data_plane_conformance::{Subject, Tokens, run};
use jsonwebtoken::EncodingKey;
use serde_json::json;

const PROGRAM: &str = env!("CARGO_BIN_EXE_conformance-fixture");

async fn check(subject: Subject) {
    let results = run(subject).await;
    let failed: Vec<String> = results
        .iter()
        .filter_map(|(name, result)| Some(format!("{name}: {}", result.as_ref().err()?)))
        .collect();
    assert!(failed.is_empty(), "\n{}", failed.join("\n"));
    assert!(results.len() > 20);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_runtime_follows_the_call() {
    let subject = Subject {
        command: vec![PROGRAM.into()],
        tokens: Tokens {
            caller: "caller".into(),
            other_caller: "other-caller".into(),
            refused: "refused".into(),
            policy_refused: "policy-refused".into(),
            mandate_required: Some("mandate-required".into()),
            mandate_refused: Some("mandate-refused".into()),
            cannot_verify: Some("cannot-verify".into()),
        },
    };
    check(subject).await;
}

/// The same with the real source and the real policy decision.
#[tokio::test(flavor = "multi_thread")]
async fn the_signed_files_follow_the_call() {
    // A private key is its 32 bytes, after a fixed start (RFC 8410).
    let key = |byte: u8| {
        let start = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
        EncodingKey::from_ed_der(&[start.as_slice(), &[byte; 32]].concat())
    };
    let public = |byte| PublicKey::of(&key(byte)).unwrap();
    const ASSET: &str = "urn:conformance:asset";
    let callers = [("caller", 1), ("other-caller", 2), ("nothing-allowed", 3)];
    let everything = json!({ "permission": [{ "action": "use" }] });
    let nothing = json!({
        "permission": [{ "action": "use" }], "prohibition": [{ "action": "use" }],
    });
    let file = AgreementsFile {
        proxy: "conformance".into(),
        number: 1,
        issued: Utc::now(),
        expires: Utc::now() + TimeDelta::days(30),
        callers: callers
            .map(|(name, byte)| CallerEntry {
                name: name.into(),
                key: public(byte),
            })
            .into(),
        assets: vec![AssetEntry {
            id: ASSET.into(),
            target: "the-target".into(),
            operations: ["write", "write-safe", "read"]
                .map(|o| format!("conformance.{o}@1"))
                .into(),
            events: vec![],
            settings: Default::default(),
        }],
        agreements: callers
            .map(|(name, _)| Agreement {
                caller: name.into(),
                asset: ASSET.into(),
                policy: match name {
                    "nothing-allowed" => nothing.clone(),
                    _ => everything.clone(),
                },
            })
            .into(),
        events: vec![],
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agreements");
    std::fs::write(&path, sign(&file, &key(9)).unwrap()).unwrap();
    let token = |name, byte| {
        let life = TimeDelta::minutes(5);
        caller_token(name, "conformance", ASSET, life, &key(byte)).unwrap()
    };
    let subject = Subject {
        command: vec![
            PROGRAM.into(),
            "--signed-files".into(),
            path.to_str().unwrap().into(),
            serde_json::to_string(&public(9)).unwrap(),
        ],
        tokens: Tokens {
            caller: token("caller", 1),
            other_caller: token("other-caller", 2),
            // Signed with the key of another.
            refused: token("caller", 2),
            policy_refused: token("nothing-allowed", 3),
            mandate_required: None,
            mandate_refused: None,
            cannot_verify: None,
        },
    };
    check(subject).await;
}
