//! SSH public keys: which are accepted, and proof that a client holds one.
//!
//! - [`parse`] turns a pasted `ssh-ed25519 AAAA... comment` into the
//!   normalized line, its type and its SHA256 fingerprint, and refuses what
//!   is not worth registering: DSA, RSA under 3072 bits, certificates,
//!   authorized_keys options.
//! - [`verify_userauth`] checks the signature an SSH client made to log in
//!   (RFC 4252 section 7), independently of whatever terminated the
//!   connection. The signature covers the SSH session identifier, which only
//!   the two ends of one real connection share, so a front door that relays
//!   a login cannot claim one it did not see: public keys are public, a
//!   signature over this session is not.
//!
//! Hardware keys (`sk-*`, FIDO) are accepted and must have been touched:
//! the user-presence flag is required in their signatures.

use base64::Engine;
use base64::alphabet::STANDARD as ALPHABET;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde::Serialize;
use sha2::{Digest, Sha256};
use signature::Verifier;

pub const ED25519: &str = "ssh-ed25519";
pub const RSA: &str = "ssh-rsa";
pub const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";
pub const SK_ECDSA: &str = "sk-ecdsa-sha2-nistp256@openssh.com";
pub const ECDSA_P256: &str = "ecdsa-sha2-nistp256";
pub const ECDSA_P384: &str = "ecdsa-sha2-nistp384";
pub const ECDSA_P521: &str = "ecdsa-sha2-nistp521";
/// Every key type accepted.
pub const TYPES: [&str; 7] = [
    ED25519, SK_ED25519, ECDSA_P256, ECDSA_P384, ECDSA_P521, SK_ECDSA, RSA,
];
pub const MIN_RSA_BITS: usize = 3072;
const CERT_SUFFIX: &str = "-cert-v01@openssh.com";
const USERAUTH_REQUEST: u8 = 50;
const USER_PRESENT: u8 = 0x01;

/// A key, or a proof, that is not accepted. The message says why.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct KeyRefused(pub String);

fn refused<T>(m: impl Into<String>) -> Result<T, KeyRefused> {
    Err(KeyRefused(m.into()))
}

/// Base64 as Python's `b64decode(validate=True)` reads it: padding required,
/// stray bits in the last character forgiven.
const PY_STRICT: GeneralPurpose = GeneralPurpose::new(
    &ALPHABET,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
        .with_decode_allow_trailing_bits(true),
);

/// Which signature algorithms each key type may sign a login with. RSA
/// only with SHA-2: `ssh-rsa` signatures are SHA-1.
pub fn signatures_for(kind: &str) -> &'static [&'static str] {
    match kind {
        ED25519 => &[ED25519],
        SK_ED25519 => &[SK_ED25519],
        SK_ECDSA => &[SK_ECDSA],
        RSA => &["rsa-sha2-256", "rsa-sha2-512"],
        ECDSA_P256 => &[ECDSA_P256],
        ECDSA_P384 => &[ECDSA_P384],
        ECDSA_P521 => &[ECDSA_P521],
        _ => &[],
    }
}

/// The SSH wire format (RFC 4251 section 5), read with the refusals a
/// person is shown.
struct Reader<'a> {
    blob: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(blob: &'a [u8]) -> Self {
        Self { blob, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], KeyRefused> {
        if self.at + n > self.blob.len() {
            return refused("Truncated.");
        }
        let out = &self.blob[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }
    fn uint32(&mut self) -> Result<u32, KeyRefused> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn string(&mut self) -> Result<&'a [u8], KeyRefused> {
        let n = self.uint32()? as usize;
        self.take(n)
    }
    fn text(&mut self) -> Result<String, KeyRefused> {
        let s = self.string()?;
        if !s.is_ascii() {
            return refused("Not ASCII.");
        }
        Ok(String::from_utf8(s.to_vec()).expect("ascii"))
    }
    fn byte(&mut self) -> Result<u8, KeyRefused> {
        Ok(self.take(1)?[0])
    }
    fn end(&self) -> Result<(), KeyRefused> {
        if self.at != self.blob.len() {
            return refused("Trailing bytes.");
        }
        Ok(())
    }
}

fn ssh_string(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

/// `SHA256:<base64, unpadded>`, as `ssh-keygen -l` prints it.
pub fn fingerprint(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    format!("SHA256:{}", STANDARD.encode(digest).trim_end_matches('='))
}

/// The bits of an mpint's magnitude.
fn mpint_bits(raw: &[u8]) -> usize {
    let negative = raw.first().is_some_and(|b| b & 0x80 != 0);
    let magnitude: Vec<u8> = if negative {
        // Two's complement, for Python's bit_length of a negative int.
        let mut m: Vec<u8> = raw.iter().map(|b| !b).collect();
        for b in m.iter_mut().rev() {
            let (v, carry) = b.overflowing_add(1);
            *b = v;
            if !carry {
                break;
            }
        }
        m
    } else {
        raw.to_vec()
    };
    let first = magnitude.iter().position(|b| *b != 0);
    match first {
        None => 0,
        Some(i) => (magnitude.len() - i - 1) * 8 + (8 - magnitude[i].leading_zeros() as usize),
    }
}

/// (type, sk application) for a key blob, or why it is refused.
fn load(blob: &[u8]) -> Result<(String, Option<String>), KeyRefused> {
    let mut r = Reader::new(blob);
    let kind = r.text()?;
    let mut application = None;
    match kind.as_str() {
        ED25519 | SK_ED25519 => {
            if r.string()?.len() != 32 {
                return refused("Not an Ed25519 key.");
            }
        }
        ECDSA_P256 | ECDSA_P384 | ECDSA_P521 | SK_ECDSA => {
            let curve = match kind.as_str() {
                ECDSA_P384 => "nistp384",
                ECDSA_P521 => "nistp521",
                _ => "nistp256",
            };
            if r.text()? != curve {
                return refused("The curve does not match the key type.");
            }
            let point = r.string()?;
            let ok = match curve {
                "nistp256" => p256::PublicKey::from_sec1_bytes(point).is_ok(),
                "nistp384" => p384::PublicKey::from_sec1_bytes(point).is_ok(),
                _ => p521::PublicKey::from_sec1_bytes(point).is_ok(),
            };
            if !ok {
                return refused("Not a point on the curve.");
            }
        }
        RSA => {
            let e = r.string()?;
            let n = r.string()?;
            if mpint_bits(n) < MIN_RSA_BITS {
                return refused(format!(
                    "RSA keys must be at least {MIN_RSA_BITS} bits. Make an Ed25519 key: ssh-keygen -t ed25519"
                ));
            }
            let positive = |m: &[u8]| m.first().is_some_and(|b| b & 0x80 == 0);
            let odd = |m: &[u8]| m.last().is_some_and(|b| b & 1 == 1);
            if !positive(n) || !positive(e) || !odd(n) || !odd(e) || mpint_bits(e) < 2 {
                return refused("Not an RSA key.");
            }
        }
        k if k.ends_with(CERT_SUFFIX) => {
            return refused("Add the key itself, not a certificate for it.");
        }
        k => {
            return refused(format!(
                "{k} keys are not accepted. Use ssh-ed25519, ECDSA, RSA of {MIN_RSA_BITS} bits or more, or a FIDO (sk-) key."
            ));
        }
    }
    if kind == SK_ED25519 || kind == SK_ECDSA {
        application = Some(r.text()?);
    }
    r.end()?;
    Ok((kind, application))
}

/// A pasted public key, accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedKey {
    #[serde(rename = "type")]
    pub kind: String,
    /// `<type> <base64>`, without the comment.
    pub public_key: String,
    pub fingerprint: String,
    pub comment: String,
    #[serde(skip)]
    pub blob: Vec<u8>,
}

/// A pasted public key line, or why it is refused.
pub fn parse(line: &str) -> Result<ParsedKey, KeyRefused> {
    let line = line.trim();
    let mut rest = line;
    let mut parts: Vec<&str> = Vec::new();
    while parts.len() < 2 {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        parts.push(&rest[..end]);
        rest = &rest[end..];
    }
    if parts.len() < 2 {
        return refused("Paste the whole public key: the line in your .pub file.");
    }
    let comment_text = rest.trim();
    let (kind, encoded) = (parts[0], parts[1]);
    if !TYPES.contains(&kind) && !kind.ends_with(CERT_SUFFIX) && kind.contains('=') {
        return refused("Paste the key without authorized_keys options.");
    }
    let Ok(blob) = PY_STRICT.decode(encoded) else {
        return refused("The key is not valid base64.");
    };
    let (actual, _) = load(&blob)?;
    if actual != kind {
        return refused("The key type does not match the key.");
    }
    Ok(ParsedKey {
        kind: kind.to_owned(),
        public_key: format!("{kind} {}", STANDARD.encode(&blob)),
        fingerprint: fingerprint(&blob),
        comment: comment_text.chars().take(200).collect(),
        blob,
    })
}

/// The blob of a stored `<type> <base64>` line, forgiving as
/// `base64.b64decode` is: characters outside the alphabet are skipped.
pub fn blob_of(public_key: &str) -> Vec<u8> {
    let encoded: String = public_key
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
        .collect();
    let lenient = GeneralPurpose::new(
        &ALPHABET,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    lenient.decode(encoded).unwrap_or_default()
}

fn verify_signature(
    kind: &str,
    blob: &[u8],
    algorithm: &str,
    signature: &[u8],
    data: &[u8],
) -> Result<(), KeyRefused> {
    let mut r = Reader::new(signature);
    if r.text()? != algorithm {
        return refused("The signature names another algorithm.");
    }
    r.string()?;
    if kind == SK_ED25519 || kind == SK_ECDSA {
        let flags = r.byte()?;
        r.uint32()?;
        r.end()?;
        if flags & USER_PRESENT == 0 {
            return refused("The security key was not touched.");
        }
    } else {
        r.end()?;
    }
    let does_not = || KeyRefused("The signature does not verify.".into());
    let key = ssh_key::PublicKey::from_bytes(blob).map_err(|_| does_not())?;
    let sig = ssh_key::Signature::try_from(signature).map_err(|_| does_not())?;
    key.key_data().verify(data, &sig).map_err(|_| does_not())
}

/// `Ok` only if `signature` is `public_key`'s signature over this login:
/// `request` is the userauth request as the client sent it (from its
/// message type to the key), for `username` on the ssh-connection service,
/// and `session_id` is the connection's exchange hash.
pub fn verify_userauth(
    public_key: &str,
    username: &str,
    session_id: &[u8],
    request: &[u8],
    signature: &[u8],
) -> Result<(), KeyRefused> {
    let blob = blob_of(public_key);
    let (kind, _) = load(&blob)?;
    let mut r = Reader::new(request);
    if r.byte()? != USERAUTH_REQUEST {
        return refused("Not a userauth request.");
    }
    let Ok(user) = std::str::from_utf8(r.string()?) else {
        return refused("The user name is not UTF-8.");
    };
    let service = r.text()?;
    let method = r.text()?;
    let signed = r.byte()?;
    let algorithm = r.text()?;
    let presented = r.string()?;
    r.end()?;
    if user != username {
        return refused("The login was for another user name.");
    }
    if (service.as_str(), method.as_str(), signed) != ("ssh-connection", "publickey", 1) {
        return refused("Not a signed public-key login.");
    }
    if presented != blob.as_slice() {
        return refused("The login was made with another key.");
    }
    if !signatures_for(&kind).contains(&algorithm.as_str()) {
        return refused(format!("{algorithm} is not accepted for {kind} keys."));
    }
    if session_id.is_empty() {
        return refused("No session identifier.");
    }
    let mut data = ssh_string(session_id);
    data.extend_from_slice(request);
    verify_signature(&kind, &blob, &algorithm, signature, &data)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb+3Fz7Jrc1u6uCeFj1zMqvGL4eQs3Ri1Ld4E3Cw0mY you@host";

    #[test]
    fn parse_normalizes() {
        let k = parse(&format!("  {ED}  ")).unwrap();
        assert_eq!(k.kind, ED25519);
        assert_eq!(k.comment, "you@host");
        assert!(k.fingerprint.starts_with("SHA256:"));
        assert_eq!(k.public_key, ED.rsplit_once(' ').unwrap().0);
    }

    #[test]
    fn refusals() {
        assert_eq!(
            parse("ssh-ed25519").unwrap_err().0,
            "Paste the whole public key: the line in your .pub file."
        );
        assert_eq!(
            parse("no-pty,command=\"x\" AAAA").unwrap_err().0,
            "Paste the key without authorized_keys options."
        );
        assert_eq!(
            parse("ssh-ed25519 !!!!").unwrap_err().0,
            "The key is not valid base64."
        );
        assert_eq!(
            parse("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIGb+3Fz7Jrc1u6uCeFj1zMqvGL4eQs3Ri1Ld4E3Cw0mY")
                .unwrap_err()
                .0,
            "The key type does not match the key."
        );
    }

    #[test]
    fn a_login_signed_by_the_key() {
        use ssh_key::private::Ed25519Keypair;
        let key = ssh_key::PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32]));
        let line = key.public_key().to_openssh().unwrap();
        let blob = key.public_key().to_bytes().unwrap();
        let mut request = vec![USERAUTH_REQUEST];
        for part in [&b"pat"[..], b"ssh-connection", b"publickey"] {
            request.extend(ssh_string(part));
        }
        request.push(1);
        request.extend(ssh_string(ED25519.as_bytes()));
        request.extend(ssh_string(&blob));
        let session = [9u8; 32];
        let mut data = ssh_string(&session);
        data.extend_from_slice(&request);
        let sig: ssh_key::Signature = signature::Signer::try_sign(&key, &data).unwrap();
        let sig_blob: Vec<u8> = sig.try_into().unwrap();
        verify_userauth(&line, "pat", &session, &request, &sig_blob).unwrap();
        assert!(verify_userauth(&line, "sam", &session, &request, &sig_blob).is_err());
        assert!(verify_userauth(&line, "pat", &[8u8; 32], &request, &sig_blob).is_err());
    }
}
