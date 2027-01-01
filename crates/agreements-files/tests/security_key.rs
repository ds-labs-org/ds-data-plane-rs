//! A file signed in a browser, by a security key. The key here is a program that answers as WebAuthn
//! says: https://www.w3.org/TR/webauthn-3/#sctn-op-get-assertion.
#![cfg(feature = "security-key")]

use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use agreements_files::security_key::{Assertion, SecurityKey};
use agreements_files::{FileError, PipelineKey, Settings, SignedFiles, challenge, seal};
use base64ct::{Base64UrlUnpadded as Base64, Encoding};
use chrono::{TimeDelta, Utc};
use data_plane_runtime::Memory;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://approve.example.org";
/// The person is there, and gave the PIN.
const VERIFIED: u8 = 0b101;

/// With its counter, so that it never signs the same thing twice.
struct Key(SigningKey, Cell<u32>);

impl Key {
    fn new(byte: u8) -> Self {
        Self(SigningKey::from_slice(&[byte; 32]).unwrap(), Cell::new(7))
    }

    fn public(&self) -> Value {
        let point = self.0.verifying_key().to_sec1_point(false);
        json!({
            "kty": "EC", "crv": "P-256",
            "x": Base64::encode_string(point.x().unwrap()),
            "y": Base64::encode_string(point.y().unwrap()),
            "rpId": "approve.example.org", "origin": ORIGIN,
        })
    }

    fn touch(&self, client: &Value, rp_id: &str, flags: u8) -> Assertion {
        let client = client.to_string();
        let mut data = Sha256::digest(rp_id).to_vec();
        data.push(flags);
        data.extend(self.1.replace(self.1.get() + 1).to_be_bytes());
        let signed = [data.as_slice(), &Sha256::digest(&client)].concat();
        let signature: Signature = self.0.sign(&signed);
        serde_json::from_value(json!({
            "authenticatorData": Base64::encode_string(&data),
            "clientDataJSON": Base64::encode_string(client.as_bytes()),
            "signature": Base64::encode_string(signature.to_der().as_bytes()),
        }))
        .unwrap()
    }

    fn sign(&self, file: &str) -> String {
        let touch = self.touch(
            &client(&challenge(file).unwrap()),
            "approve.example.org",
            VERIFIED,
        );
        seal(file, touch).unwrap()
    }

    /// For a page that does all itself, and checks nothing. The README gives it this challenge.
    fn sign_unchecked(&self, file: &str, change: impl Fn(&mut Value), flags: u8) -> String {
        let hash = Sha256::digest(format!("contreforts-agreements\0{file}"));
        let mut client = client(&hash.into());
        change(&mut client);
        json!({
            "typ": "contreforts-agreements",
            "payload": Base64::encode_string(file.as_bytes()),
            "assertion": self.touch(&client, "approve.example.org", flags),
        })
        .to_string()
    }
}

/// What the browser says of the page. It adds what it wants to.
fn client(challenge: &[u8; 32]) -> Value {
    json!({
        "type": "webauthn.get", "challenge": Base64::encode_string(challenge),
        "origin": ORIGIN, "crossOrigin": false, "other_keys_can_be_added_here": "",
    })
}

fn content(number: u64) -> Value {
    json!({
        "proxy": "identity", "number": number,
        "issued": Utc::now(), "expires": Utc::now() + TimeDelta::days(30),
        "callers": [], "assets": [], "agreements": [],
    })
}

fn open(signed: &str, keys: &[&Value]) -> Result<u64, FileError> {
    let dir = tempfile::tempdir().unwrap();
    Ok(open_in(dir.path(), signed, keys)?.status().number)
}

/// As a data plane that starts, with its memory in `dir`.
fn open_in(dir: &Path, signed: &str, keys: &[&Value]) -> Result<SignedFiles, FileError> {
    let file = dir.join("agreements");
    fs::write(&file, signed).unwrap();
    let keys = keys
        .iter()
        .map(|k| serde_json::from_value((*k).clone()).unwrap());
    let settings = Settings {
        file,
        data_plane: "identity".into(),
        keys: keys.collect(),
        event_key: None,
        check: None,
    };
    let memory = Memory::open(dir.join("memory"), &[1; 32]).unwrap();
    SignedFiles::open(settings, Arc::new(memory))
}

#[test]
fn a_file_is_signed_in_the_browser() {
    let key = Key::new(1);
    // As the person wrote it: its bytes are signed, not its meaning.
    let signed = key.sign(&format!("{:#}\n", content(3)));
    assert_eq!(open(&signed, &[&key.public()]).unwrap(), 3);
    // Beside another key, as while the keys change.
    assert_eq!(
        open(&signed, &[&Key::new(2).public(), &key.public()]).unwrap(),
        3
    );
    let refused = open(&signed, &[&Key::new(2).public()]).unwrap_err();
    assert!(refused.to_string().contains("another key"), "{refused}");
    // The one of a program.
    let program = json!({ "kty": "OKP", "crv": "Ed25519", "x": Base64::encode_string(&[1; 32]) });
    let refused = open(&signed, &[&program]);
    assert!(matches!(refused, Err(FileError::Signature)));
}

#[test]
fn the_signature_is_for_this_file() {
    let key = Key::new(1);
    let (one, other) = (key.sign(&content(1).to_string()), content(2).to_string());
    let mut mixed: Value = serde_json::from_str(&one).unwrap();
    mixed["payload"] = Base64::encode_string(other.as_bytes()).into();
    let refused = open(&mixed.to_string(), &[&key.public()]).unwrap_err();
    assert!(refused.to_string().contains("something else"), "{refused}");

    let mut unknown: Value = serde_json::from_str(&one).unwrap();
    unknown["more"] = true.into();
    assert!(open(&unknown.to_string(), &[&key.public()]).is_err());
}

/// A security key never gives the same signature twice, unlike Ed25519.
#[test]
fn a_file_can_be_signed_again() {
    let (key, dir) = (Key::new(1), tempfile::tempdir().unwrap());
    let file = content(5).to_string();
    let (one, again) = (key.sign(&file), key.sign(&file));
    assert_ne!(one, again);
    let files = open_in(dir.path(), &one, &[&key.public()]).unwrap();
    fs::write(dir.path().join("agreements"), &again).unwrap();
    files.reload().unwrap();
    drop(files);
    // After a restart too, and when a tool has written the JSON in its own way.
    let pretty = format!("{:#}", serde_json::from_str::<Value>(&again).unwrap());
    for same in [&one, &again, &pretty] {
        open_in(dir.path(), same, &[&key.public()]).unwrap();
    }

    let mut other = content(5);
    other["expires"] = json!(Utc::now() + TimeDelta::days(60));
    let refused = open_in(dir.path(), &key.sign(&other.to_string()), &[&key.public()]);
    assert!(matches!(refused, Err(FileError::Number(5))));
}

#[test]
fn what_would_be_refused_is_not_signed() {
    for (field, value) in [
        ("expires", json!("2020-01-01T00:00:00Z")),
        ("more", json!(1)),
    ] {
        let mut content = content(1);
        content[field] = value;
        assert!(challenge(&content.to_string()).is_err(), "{field}");
    }
}

/// With the reason, or nobody finds what is wrong in the page or in the settings.
#[test]
fn an_approval_that_does_not_count_says_why() {
    let (key, file) = (Key::new(1), content(1).to_string());
    let refused = |change: fn(&mut Value), flags| {
        let signed = key.sign_unchecked(&file, change, flags);
        // The same reason for two keys is there once.
        let keys = [&Key::new(2).public(), &key.public()];
        open(&signed, &keys).unwrap_err().to_string()
    };
    for (why, error) in [
        ("PIN", refused(|_| {}, 0b001)),
        (
            "https://example.org",
            refused(|c| c["origin"] = "https://example.org".into(), VERIFIED),
        ),
        (
            "frame",
            refused(|c| c["crossOrigin"] = true.into(), VERIFIED),
        ),
    ] {
        assert_eq!(error.matches(why).count(), 1, "{why}: {error}");
    }

    // Before the file goes anywhere, for what needs no key.
    let good = client(&challenge(&file).unwrap());
    for (why, client, flags) in [
        ("PIN", &good, 0b001),
        ("something else", &client(&[6; 32]), VERIFIED),
    ] {
        let error = seal(&file, key.touch(client, "approve.example.org", flags)).unwrap_err();
        assert!(error.to_string().contains(why), "{why}: {error}");
    }
}

/// The person may have read the first one, and JSON readers keep the last one.
#[test]
fn a_member_that_is_there_twice_is_refused() {
    let key = Key::new(1);
    let asset = |settings: &str| {
        let asset = format!(
            r#""assets":[{{"id":"a","target":"t","operations":["matrix.notify@1"],"settings":{settings}}}]"#
        );
        content(1).to_string().replace(r#""assets":[]"#, &asset)
    };
    let good = asset(r#"{"room":1,"in":[{"room":1.5},{"room":null}]}"#);
    assert_eq!(open(&key.sign(&good), &[&key.public()]).unwrap(), 1);
    let unchecked = key.sign_unchecked(&good, |_| {}, VERIFIED);
    assert_eq!(open(&unchecked, &[&key.public()]).unwrap(), 1);

    for twice in [
        r#"{"room":1,"room":2}"#,
        r#"{"in":[{"room":1,"other":true,"room":1}]}"#,
        // The same name, written in another way.
        r#"{"room":1,"r\u006fom":2}"#,
    ] {
        let file = asset(twice);
        let refused = challenge(&file).map(|_| ());
        assert!(
            matches!(&refused, Err(FileError::Content(why)) if why.contains("\"room\" is there twice")),
            "{twice}: {refused:?}"
        );
        let refused = open(
            &key.sign_unchecked(&file, |_| {}, VERIFIED),
            &[&key.public()],
        );
        assert!(matches!(refused, Err(FileError::Content(_))), "{twice}");
    }
}

#[test]
fn a_touch_counts_only_as_the_person_gave_it() {
    let key = Key::new(1);
    let public: SecurityKey = serde_json::from_value(key.public()).unwrap();
    let challenge = [5; 32];
    let good = client(&challenge);
    let touch = |client: &Value, rp_id: &str, flags| key.touch(client, rp_id, flags);
    let rp_id = "approve.example.org";
    // The counter of the key.
    assert_eq!(
        public.verify(&challenge, &touch(&good, rp_id, VERIFIED)),
        Ok(7)
    );

    let with = |field: &str, value: Value| {
        let mut client = good.clone();
        client[field] = value;
        touch(&client, rp_id, VERIFIED)
    };
    for (why, refused) in [
        ("another name", touch(&good, "example.org", VERIFIED)),
        ("no PIN", touch(&good, rp_id, 0b001)),
        ("nobody there", touch(&good, rp_id, 0b100)),
        // A passkey of a phone or of a password manager: who has the account has the key.
        ("may be copied", touch(&good, rp_id, 0b01101)),
        ("is copied", touch(&good, rp_id, 0b11101)),
        // The standard has no such key.
        ("copied, and can't be", touch(&good, rp_id, 0b10101)),
        ("a registration", with("type", json!("webauthn.create"))),
        ("another page", with("origin", json!("https://example.org"))),
        ("in a frame", with("crossOrigin", json!(true))),
        (
            "another challenge",
            with("challenge", json!(Base64::encode_string(&[6; 32]))),
        ),
        ("another key", Key::new(2).touch(&good, rp_id, VERIFIED)),
    ] {
        assert!(public.verify(&challenge, &refused).is_err(), "{why}");
    }
}

/// `response` of `PublicKeyCredential.toJSON()` in Chrome 159, with the virtual security key of its developer tools. The
/// key is a resident one, so the browser also gives the handle of its user.
#[test]
fn the_answer_of_a_browser_is_read_as_it_is() {
    let key: SecurityKey = serde_json::from_value(json!({
        "kty": "EC", "crv": "P-256",
        "x": "YQIr5edWyD3_25sbgMwCN3GpPDqJb6CcVUXwL-tuSlc",
        "y": "gnYvJrC9nRKJVtZC0KPG4TNoqkYiXkfrBs7-mu3Y94w",
        "rpId": "localhost", "origin": "http://localhost:33227",
    }))
    .unwrap();
    let client = concat!(
        r#"{"type":"webauthn.get","challenge":"Q7M6CDdLDJp_iYFls1NTcByEpFufsLvaKrpAt7WB2vk","#,
        r#""origin":"http://localhost:33227","crossOrigin":false,"other_keys_can_be_added_here":"#,
        r#""do not compare clientDataJSON against a template. See https://goo.gl/yabPex"}"#,
    );
    let answer = json!({
        "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAg",
        "clientDataJSON": Base64::encode_string(client.as_bytes()),
        "signature": "MEUCIB95l4w3XSjyFQrh-QqFyriEqGhT75sTQAgYTpS99cgsAiEAyuQvPi0F_73VN9XQXemk0mthPTsTcuYmS0G7szJcJcY",
        "userHandle": "AQID",
    });
    let assertion: Assertion = serde_json::from_value(answer).unwrap();
    let challenge = Base64::decode_vec("Q7M6CDdLDJp_iYFls1NTcByEpFufsLvaKrpAt7WB2vk").unwrap();
    let challenge: [u8; 32] = challenge.try_into().unwrap();
    assert_eq!(key.verify(&challenge, &assertion), Ok(2));
}

#[test]
fn a_wrong_key_is_refused_in_the_settings() {
    let wrong = |field: &str, value: Value| {
        let mut key = Key::new(1).public();
        key[field] = value;
        serde_json::from_value::<PipelineKey>(key).is_err()
    };
    assert!(wrong("d", json!("AAAA")));
    assert!(wrong("crv", json!("P-384")));
    assert!(wrong("x", json!("AAAA")));
    // Not on the curve.
    assert!(wrong("x", json!(Base64::encode_string(&[1; 32]))));
    assert!(wrong("origin", json!("http://approve.example.org")));
    assert!(wrong("origin", json!("https://approve.example.org/page")));
    assert!(wrong("origin", json!("https://example.net")));
    assert!(wrong("rpId", json!("")));
    assert!(!wrong("origin", json!("https://approve.example.org:8443")));
    // For a trial on one machine.
    let mut local = Key::new(1).public();
    (local["rpId"], local["origin"]) = ("localhost".into(), "http://localhost:8080".into());
    assert!(serde_json::from_value::<PipelineKey>(local).is_ok());
}
