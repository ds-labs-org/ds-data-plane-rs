//! What a person signs with a security key in a browser: an assertion of WebAuthn.
//!
//! The key signs a challenge with the address of the page, as the browser saw it. The challenge is the
//! hash of what the person approves.

use base64ct::{Base64UrlUnpadded as Base64, Encoding};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

/// A key registered for a page (ES256). As JSON, a JWK with `rpId` and `origin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Registered", into = "Registered")]
pub struct SecurityKey {
    key: VerifyingKey,
    rp_id: String,
    origin: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Registered {
    kty: String,
    crv: String,
    x: String,
    y: String,
    rp_id: String,
    origin: String,
}

/// The answer of the browser: `response` of `PublicKeyCredential.toJSON()`. Each part is in base64url, without padding.
/// Its other members, such as `userHandle`, aren't signed: they are ignored, and not kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assertion {
    pub authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data: String,
    /// In DER.
    pub signature: String,
}

/// The browser may add others.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    r#type: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
}

/// The name's hash, the flags and the counter.
const AUTHENTICATOR_DATA: usize = 32 + 1 + 4;
const PRESENT: u8 = 1;
/// By a PIN or a fingerprint.
const VERIFIED: u8 = 1 << 2;

impl SecurityKey {
    /// `x` and `y` in base64url. `origin` is the address of the page, without a path, on the host `rp_id` or below it.
    pub fn new(x: &str, y: &str, rp_id: &str, origin: &str) -> Result<Self, String> {
        let coordinate = |text: &str| -> Result<[u8; 32], String> {
            let bytes = Base64::decode_vec(text).map_err(|e| e.to_string())?;
            let bytes = bytes.try_into();
            bytes.map_err(|_| "a coordinate of the key isn't 32 bytes long".into())
        };
        let point = [&[4][..], &coordinate(x)?, &coordinate(y)?].concat();
        let key = VerifyingKey::from_sec1_bytes(&point).map_err(|e| e.to_string())?;
        let url = Url::parse(origin).map_err(|e| format!("{origin:?}: {e}"))?;
        if url.origin().ascii_serialization() != origin {
            return Err(format!(
                "{origin:?} isn't the address of a page without its path"
            ));
        }
        let host = url.host_str().unwrap_or_default();
        // As browsers do.
        if url.scheme() != "https" && host != "localhost" {
            return Err(format!("{origin:?} isn't an https address"));
        }
        let below = host.strip_suffix(rp_id).is_some_and(|h| h.ends_with('.'));
        if rp_id.is_empty() || !(host == rp_id || below) {
            return Err(format!("{origin:?} isn't on {rp_id:?}"));
        }
        Ok(Self {
            key,
            rp_id: rp_id.into(),
            origin: origin.into(),
        })
    }

    /// Checks that the person approved `challenge` on this page, with this key and its PIN. Returns the counter of the
    /// key, which only grows, or stays at 0 if it has none.
    pub fn verify(&self, challenge: &[u8; 32], assertion: &Assertion) -> Result<u32, String> {
        let bytes = |text: &str| Base64::decode_vec(text).map_err(|e| e.to_string());
        let data = bytes(&assertion.authenticator_data)?;
        let client_data = bytes(&assertion.client_data)?;
        let signature = bytes(&assertion.signature)?;

        let client: ClientData = serde_json::from_slice(&client_data).map_err(|e| e.to_string())?;
        if client.r#type != "webauthn.get" {
            return Err(format!("{:?} isn't an approval", client.r#type));
        }
        if client.challenge != Base64::encode_string(challenge) {
            return Err("it approves something else".into());
        }
        if client.origin != self.origin || client.cross_origin {
            return Err(format!(
                "it was given on {:?}, or in a frame",
                client.origin
            ));
        }
        let (head, _) = data
            .split_at_checked(AUTHENTICATOR_DATA)
            .ok_or("the data of the key is too short")?;
        if head[..32] != Sha256::digest(&self.rp_id)[..] {
            return Err(format!("it isn't for {:?}", self.rp_id));
        }
        if head[32] & (PRESENT | VERIFIED) != PRESENT | VERIFIED {
            return Err("the key asked for no PIN or fingerprint".into());
        }
        let signed = [data.as_slice(), &Sha256::digest(&client_data)].concat();
        let signature = Signature::from_der(&signature).map_err(|e| e.to_string())?;
        let verified = self.key.verify(&signed, &signature);
        verified.map_err(|_| "another key signed it")?;
        Ok(head[33..]
            .iter()
            .fold(0, |counter, byte| counter << 8 | u32::from(*byte)))
    }
}

impl TryFrom<Registered> for SecurityKey {
    type Error = String;

    fn try_from(key: Registered) -> Result<Self, String> {
        if (key.kty.as_str(), key.crv.as_str()) != ("EC", "P-256") {
            return Err(format!(
                "a security key is {} {}, not P-256",
                key.kty, key.crv
            ));
        }
        Self::new(&key.x, &key.y, &key.rp_id, &key.origin)
    }
}

impl From<SecurityKey> for Registered {
    fn from(key: SecurityKey) -> Self {
        let point = key.key.to_sec1_point(false);
        let bytes = point.as_bytes();
        Self {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: Base64::encode_string(&bytes[1..33]),
            y: Base64::encode_string(&bytes[33..]),
            rp_id: key.rp_id,
            origin: key.origin,
        }
    }
}
