//! Secrets kept to be used again, sealed at rest.
//!
//! A device's password, a webhook's signing secret, a Wi-Fi network's key:
//! a manager keeps these because it must hand them over in the clear later,
//! so they are encrypted rather than hashed. Fernet, so what every manager
//! already sealed opens here, and what is sealed here opens there.
//!
//! One key per kind of secret, held only by the processes that use that
//! kind: the key is the caller's to choose and to keep, never this crate's.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The key is missing or malformed, or does not open what was stored.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SealError(pub String);

/// One Fernet key: 32 bytes, URL-safe base64.
#[derive(Clone)]
pub struct Sealer {
    fernet: fernet::Fernet,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer")
    }
}

impl Sealer {
    pub fn new(key: &str) -> Result<Self, SealError> {
        let key = key.trim();
        if key.is_empty() {
            return Err(SealError("No sealing key is configured.".into()));
        }
        fernet::Fernet::new(key)
            .map(|fernet| Self { fernet })
            .ok_or_else(|| SealError("The sealing key is not a valid Fernet key.".into()))
    }

    /// A new random key.
    pub fn generate_key() -> String {
        fernet::Fernet::generate_key()
    }

    pub fn seal(&self, plaintext: &str) -> String {
        self.fernet.encrypt(plaintext.as_bytes())
    }

    /// What was sealed, or None for nothing stored.
    pub fn open(&self, sealed: Option<&str>) -> Result<Option<String>, SealError> {
        let Some(sealed) = sealed.filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let plain = self
            .fernet
            .decrypt(sealed)
            .map_err(|_| SealError("A stored secret does not open with this key.".into()))?;
        String::from_utf8(plain)
            .map(Some)
            .map_err(|_| SealError("A stored secret is not text.".into()))
    }

    /// A secret sealed for one record: an envelope naming it, because Fernet
    /// binds a token to nothing, and a secret copied onto another record's
    /// row must not open as that one's. `{"network": <id>, "key": <secret>}`,
    /// as Wi-Fi keys have always been sealed.
    pub fn seal_for(&self, record: &str, secret: &str) -> String {
        let envelope = json!({"network": record, "key": secret});
        // Compact and in this key order, as the envelopes already stored.
        let text = format!(
            "{{\"network\":{},\"key\":{}}}",
            crate::pyjson::dumps(&envelope["network"], crate::pyjson::Separators::Compact),
            crate::pyjson::dumps(&envelope["key"], crate::pyjson::Separators::Compact)
        );
        self.seal(&text)
    }

    /// The secret sealed for this record.
    pub fn open_for(
        &self,
        sealed: Option<&str>,
        record: &str,
    ) -> Result<Option<String>, SealError> {
        let Some(text) = self.open(sealed)? else {
            return Ok(None);
        };
        let envelope: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        match (
            envelope.get("network").and_then(Value::as_str),
            envelope.get("key").and_then(Value::as_str),
        ) {
            (Some(n), Some(k)) if n == record => Ok(Some(k.to_owned())),
            _ => Err(SealError("A secret is not sealed for this record.".into())),
        }
    }
}

/// Enough to tell two secrets apart; nowhere near enough to recover one.
pub fn fingerprint(plaintext: &str) -> String {
    hex::encode(Sha256::digest(plaintext.as_bytes()))[..16].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_opens() {
        let s = Sealer::new(&Sealer::generate_key()).unwrap();
        let sealed = s.seal("aB3dE5gH7jK9mN2p");
        assert!(!sealed.contains("aB3dE5"));
        assert_eq!(
            s.open(Some(&sealed)).unwrap().as_deref(),
            Some("aB3dE5gH7jK9mN2p")
        );
        assert_eq!(s.open(None).unwrap(), None);
        let other = Sealer::new(&Sealer::generate_key()).unwrap();
        assert!(other.open(Some(&sealed)).is_err());
    }

    #[test]
    fn bound_to_one_record() {
        let s = Sealer::new(&Sealer::generate_key()).unwrap();
        let w = s.seal_for("n1", "k3y-for-n1");
        assert_eq!(
            s.open_for(Some(&w), "n1").unwrap().as_deref(),
            Some("k3y-for-n1")
        );
        assert!(s.open_for(Some(&w), "n2").is_err());
    }
}
