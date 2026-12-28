//! What a manager signs for its gateways with its recovery key.
//!
//! A manager has one Ed25519 key. Its public half reaches every gateway it
//! adopts, in the adoption bundle, and the gateway keeps it as its trust
//! anchor for sign-in tokens, recovery challenges and offline bundles.
//!
//! The signature covers the base64 text, never the JSON: that text is the
//! byte string a gateway verifies before decoding. Each JSON payload
//! carries `typ`, so a token and a bundle can never be swapped.

use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
pub use ed25519_dalek::VerifyingKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::pyjson::{self, Separators};
use crate::values::EUI;

pub const MAX_TTL: i64 = 3600;
pub const DEFAULT_TTL: i64 = 300;
/// A gateway enforces ten minutes on its challenges itself; a manager
/// refuses only those far enough out to be hoarded, since a gateway that
/// never had NTP can be well off.
pub const CHALLENGE_MAX_AGE: f64 = 86400.0;
pub const CHALLENGE_MAX_AHEAD: f64 = 3600.0;

static NONCE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{24}$").unwrap());
static ISSUED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?[0-9]{1,12}$").unwrap());

/// A request to sign something that must not be signed. `status` is the
/// HTTP status to answer with: 410 for a challenge too old to sign.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct TokenError {
    pub message: String,
    pub status: u16,
}

impl TokenError {
    fn new(message: &str) -> Self {
        Self {
            message: message.into(),
            status: 400,
        }
    }
}

fn encode(payload: &Value) -> String {
    STANDARD.encode(pyjson::dumps(payload, Separators::Compact))
}

/// A manager's recovery key.
#[derive(Clone)]
pub struct Signer {
    key: SigningKey,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("public", &self.public_pem())
            .finish()
    }
}

/// What [`Signer::sign_in`] may add to a plain console sign-in.
#[derive(Clone, Debug, Default)]
pub struct SignInOptions<'a> {
    /// A token for one terminal sign-in the gateway is waiting on
    /// (`console-signin`), which its web console refuses.
    pub terminal_request: Option<&'a str>,
    /// Lets that terminal session drop to a root shell.
    pub shell: bool,
}

impl Signer {
    pub fn generate() -> Self {
        let seed: [u8; 32] = crate::random_bytes(32).try_into().expect("32 bytes");
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
        }
    }

    /// From PKCS#8 PEM, as `openssl genpkey -algorithm ed25519` writes it.
    pub fn from_pem(pem: &str) -> Result<Self, TokenError> {
        SigningKey::from_pkcs8_pem(pem)
            .map(|key| Self { key })
            .map_err(|_| TokenError::new("The recovery key must be an Ed25519 key."))
    }

    pub fn private_pem(&self) -> String {
        self.key
            .to_pkcs8_pem(LineEnding::LF)
            .expect("encodable")
            .to_string()
    }

    /// The public key as a gateway stores it, and as the bundle's
    /// `recoveryPublicKey` carries it: SubjectPublicKeyInfo PEM, which
    /// `openssl pkeyutl -verify -pubin -rawin` reads.
    pub fn public_pem(&self) -> String {
        self.key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("encodable")
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// The raw 64-byte signature of `message`.
    pub fn sign_raw(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }

    fn sign_b64(&self, text: &str) -> String {
        STANDARD.encode(self.sign_raw(text.as_bytes()))
    }

    /// A token that opens `gateway`'s console as `subject`, once, for `ttl`
    /// seconds (at most an hour).
    pub fn sign_in(
        &self,
        gateway: &str,
        subject: &str,
        ttl: i64,
        now: f64,
        options: &SignInOptions<'_>,
    ) -> Result<String, TokenError> {
        let gateway = gateway.to_lowercase();
        if !EUI.is_match(&gateway) {
            return Err(TokenError::new(
                "A sign-in token names one gateway by its EUI.",
            ));
        }
        if subject.is_empty() {
            return Err(TokenError::new(
                "A sign-in token names the person it signs in.",
            ));
        }
        if let Some(r) = options.terminal_request {
            if r.chars().count() > 32 {
                return Err(TokenError::new("Malformed request."));
            }
        }
        if options.shell && options.terminal_request.is_none() {
            return Err(TokenError::new("A shell is for a terminal sign-in."));
        }
        let mut claims = json!({
            "typ": "sso",
            "sub": subject,
            "device": gateway,
            "exp": now.trunc() as i64 + ttl.min(MAX_TTL),
        });
        if let Some(r) = options.terminal_request {
            claims["aud"] = json!("terminal");
            claims["req"] = json!(r);
        }
        if options.shell {
            claims["shell"] = json!(true);
        }
        let encoded = encode(&claims);
        Ok(format!("{encoded}.{}", self.sign_b64(&encoded)))
    }

    /// An adoption bundle signed for a gateway that cannot reach its
    /// manager: `(bundle, signature)`, pasted or scanned in at the gateway.
    pub fn bundle(&self, bundle: &Value) -> Result<(String, String), TokenError> {
        let Some(map) = bundle.as_object() else {
            return Err(TokenError::new("A bundle names its gateway."));
        };
        if !truthy(map.get("eui")) {
            return Err(TokenError::new("A bundle names its gateway."));
        }
        let mut payload: Map<String, Value> = map.clone();
        payload.insert("typ".into(), json!("bundle"));
        let encoded = encode(&Value::Object(payload));
        let signature = self.sign_b64(&encoded);
        Ok((encoded, signature))
    }

    /// The signature a gateway's recovery challenge asks for:
    /// `<eui>.<nonce>.<issued>`, or the same with `.shell` for one whose
    /// session may drop to a root shell. Whether this person may recover
    /// this gateway is the caller's to decide first.
    pub fn challenge(&self, challenge: &str, now: f64) -> Result<String, TokenError> {
        // A technician types this from the gateway's screen, so a refusal
        // names the part that is wrong.
        let lowered = challenge.trim().to_lowercase();
        let mut parts: Vec<&str> = lowered.split('.').collect();
        if parts.len() == 4 && parts[3] == "shell" {
            parts.truncate(3);
        }
        if parts.len() != 3 {
            return Err(TokenError::new("That is not a recovery challenge."));
        }
        let (eui, nonce, issued) = (parts[0], parts[1], parts[2]);
        if !EUI.is_match(eui) {
            return Err(TokenError::new("That challenge does not name a gateway."));
        }
        if !NONCE.is_match(nonce) {
            return Err(TokenError::new("Malformed challenge nonce."));
        }
        if !ISSUED.is_match(issued) {
            return Err(TokenError::new("Malformed challenge timestamp."));
        }
        let age = now - issued.parse::<i64>().unwrap_or(0) as f64;
        if age > CHALLENGE_MAX_AGE {
            return Err(TokenError {
                message:
                    "That challenge is more than a day old. Generate a fresh one on the gateway."
                        .into(),
                status: 410,
            });
        }
        if age < -CHALLENGE_MAX_AHEAD {
            return Err(TokenError::new(
                "That challenge is dated in the future. Check the gateway's clock.",
            ));
        }
        Ok(self.sign_b64(challenge.trim()))
    }
}

/// Python's truthiness, for the values a bundle's `eui` might hold.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// An Ed25519 public key from SubjectPublicKeyInfo PEM.
pub fn public_key(pem: &str) -> Result<VerifyingKey, TokenError> {
    VerifyingKey::from_public_key_pem(pem)
        .map_err(|_| TokenError::new("Not an Ed25519 public key."))
}

/// Whether `signature` is `key`'s over `message`.
pub fn verify_raw(key: &VerifyingKey, signature: &[u8], message: &[u8]) -> bool {
    ed25519_dalek::Signature::from_slice(signature).is_ok_and(|s| key.verify(message, &s).is_ok())
}

/// The payload of a token or bundle signed by `pem`'s key and of type
/// `typ`, or None. What a gateway checks; here for tests and tools.
pub fn verify(pem: &str, token: &str, typ: &str) -> Option<Map<String, Value>> {
    let (encoded, signature) = token.split_once('.').unwrap_or((token, ""));
    let key = public_key(pem).ok()?;
    let signature = STANDARD.decode(signature).ok()?;
    if !verify_raw(&key, &signature, encoded.as_bytes()) {
        return None;
    }
    let payload: Value = serde_json::from_slice(&STANDARD.decode(encoded).ok()?).ok()?;
    match payload {
        Value::Object(map) if map.get("typ").and_then(Value::as_str) == Some(typ) => Some(map),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_is_the_text_a_gateway_verifies() {
        let signer = Signer::generate();
        let token = signer
            .sign_in(
                "9483C4FFFE18A2B0",
                "pat@example.net",
                99999,
                1000.0,
                &SignInOptions::default(),
            )
            .unwrap();
        let encoded = token.split('.').next().unwrap();
        assert_eq!(
            STANDARD.decode(encoded).unwrap(),
            br#"{"device":"9483c4fffe18a2b0","exp":4600,"sub":"pat@example.net","typ":"sso"}"#
        );
        assert_eq!(
            verify(&signer.public_pem(), &token, "sso").unwrap()["exp"],
            json!(4600)
        );
        assert!(verify(&signer.public_pem(), &token, "bundle").is_none());
    }

    #[test]
    fn keys_round_trip() {
        let signer = Signer::generate();
        let again = Signer::from_pem(&signer.private_pem()).unwrap();
        assert_eq!(again.public_pem(), signer.public_pem());
    }

    #[test]
    fn challenges_name_what_is_wrong() {
        let signer = Signer::generate();
        let good = format!("9483c4fffe18a2b0.{}.1000", "a".repeat(24));
        assert!(signer.challenge(&good, 1000.0).is_ok());
        assert_eq!(
            signer
                .challenge(&good, 1000.0 + 86401.0)
                .unwrap_err()
                .status,
            410
        );
        assert_eq!(
            signer.challenge("x.y.z", 1000.0).unwrap_err().message,
            "That challenge does not name a gateway."
        );
    }
}
