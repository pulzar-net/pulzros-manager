//! Claims: how a factory-fresh gateway proves it is itself.
//!
//! At first boot a PulzrOS gateway mints a claim id (shown on its QR code)
//! and a secret (never shown). It registers the id with its manager along
//! with the sha256 of the secret, the commitment. Whoever reads the QR can
//! claim the gateway, which a manager gates behind a sign-in; only the
//! gateway, holding the secret, can become it: collect its bundle, report,
//! enrol a tunnel key.
//!
//! Nothing here touches storage. A manager keeps claims however it likes and
//! asks these functions the questions whose answers must not vary between
//! managers.

use std::sync::LazyLock;

use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::values::EUI;

/// Crockford base32, no I, L, O or U: read off a label by a person.
pub const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// A claim made from a scanned offline QR knows only the commitment's first
/// 24 hex digits; stored padded with zeros to 64 until the gateway proves it.
pub const SCAN_PADDING: &str = "0000000000000000000000000000000000000000";
/// After a gateway collected its bundle, how long the secret still buys it
/// again, for a gateway whose first answer was lost on a bad link.
pub const COLLECT_RETRY: f64 = 600.0;
/// How old a signed hello may be.
pub const HELLO_SKEW: f64 = 120.0;
/// The exact refusals a gateway acts on: two of them a minute apart, and it
/// forgets its manager and goes back to waiting for a claim.
pub const NO_SUCH_GATEWAY: &str = "No such gateway.";
pub const NO_SUCH_CLAIM: &str = "No such claim.";
/// `reason` beside a 409's error, when another owner holds the hardware.
pub const HELD: &str = "held";

pub static CLAIM_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9A-HJ-NP-TV-Z]{4}-[0-9A-HJ-NP-TV-Z]{4}-[0-9A-HJ-NP-TV-Z]{4}$").unwrap()
});
pub static COMMITMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());
/// A gateway label's name, as a seed, an adoption code and a gateway give it.
pub static LABEL_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9._/-]{0,62}$").unwrap());
/// At most this many labels on a gateway.
pub const MAX_LABELS: usize = 32;
pub static PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{24}$").unwrap());
static MAC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{12}$").unwrap());
/// What MediaTek and Ralink boards answer when nobody gave them a MAC.
const DEFAULT_MAC: &str = "000c43";
static NONCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([0-9]{1,12})\.[A-Za-z0-9._-]{1,51}$").unwrap());
static BOARD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]{1,64}$").unwrap());

/// A claim id as typed or scanned, normalized, or None.
pub fn claim_id(value: &str) -> Option<String> {
    let v = value.trim().to_uppercase();
    CLAIM_ID.is_match(&v).then_some(v)
}

/// An EUI as typed, normalized, or None.
pub fn eui(value: &str) -> Option<String> {
    crate::values::eui(value)
}

/// The sha256 hex of the secret's text, as the gateway sends it.
pub fn commitment(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// (claim id, secret, commitment): what a gateway mints at first boot. For
/// tests and simulators; a real gateway mints its own.
pub fn new_claim() -> (String, String, String) {
    let alphabet = ALPHABET.as_bytes();
    // 256 is a multiple of 32, so a byte modulo 32 is uniform.
    let raw: String = crate::random_bytes(12)
        .iter()
        .map(|b| alphabet[(*b as usize) % 32] as char)
        .collect();
    let cid = format!("{}-{}-{}", &raw[..4], &raw[4..8], &raw[8..]);
    let secret = hex::encode(crate::random_bytes(32));
    let c = commitment(&secret);
    (cid, secret, c)
}

/// Whether a stored commitment is a scan's 24-digit prefix, padded.
pub fn from_scan(stored: &str) -> bool {
    stored.ends_with(SCAN_PADDING)
}

/// How to store the prefix an offline QR carried.
pub fn scan_commitment(prefix: &str) -> String {
    let p = prefix.to_lowercase();
    let n = p.chars().count();
    if n >= 64 {
        p
    } else {
        format!("{p}{}", "0".repeat(64 - n))
    }
}

/// Whether a commitment a gateway registers with is the stored one. A claim
/// made from a scan is compared by the 24 digits it has, and keeps only
/// those: registering proves nothing, so the rest waits for the secret.
pub fn same_commitment(stored: &str, presented: &str) -> bool {
    if from_scan(stored) {
        return stored.get(..24).is_some_and(|p| presented.starts_with(p));
    }
    stored == presented
}

/// The outcome of checking a presented secret against a stored commitment.
/// `upgrade`, when set, is the full commitment to store in place of a scan's
/// padded prefix: the gateway's first proof of a claim made from a scan
/// proves the prefix and supplies the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub ok: bool,
    pub upgrade: Option<String>,
}

/// Whether `secret` is the preimage of `stored`, in constant time.
///
/// `allow_prefix` is for a claim made from a scan, which stores 96 bits of
/// the commitment: the gateway's first proof matches those and hands over
/// the rest. That may be a poll, or, for a gateway adopted with a carried
/// bundle, a report or its tunnel's enrolment. Store `upgrade` when it comes.
pub fn prove(secret: Option<&str>, stored: &str, allow_prefix: bool) -> Proof {
    let no = Proof {
        ok: false,
        upgrade: None,
    };
    let Some(secret) = secret.map(str::trim).filter(|s| !s.is_empty()) else {
        return no;
    };
    let presented = commitment(secret);
    if allow_prefix && from_scan(stored) {
        let stored_prefix = stored.get(..24).unwrap_or(stored);
        if crate::constant_eq(&presented.as_bytes()[..24], stored_prefix.as_bytes()) {
            return Proof {
                ok: true,
                upgrade: Some(presented),
            };
        }
        return no;
    }
    Proof {
        ok: crate::constant_eq(presented.as_bytes(), stored.as_bytes()),
        upgrade: None,
    }
}

/// The word a gateway and a person see for a claim.
pub fn state(adopted: bool, collected: bool) -> &'static str {
    if collected {
        "collected"
    } else if adopted {
        "adopted"
    } else {
        "pending"
    }
}

/// A gateway's labels as given, checked: up to 32, each named by
/// `LABEL_KEY`, each text of up to 256 characters with no control
/// characters. Null is none. The error says why not.
pub fn labels(value: &Value) -> Result<Map<String, Value>, String> {
    let map = match value {
        Value::Null => return Ok(Map::new()),
        Value::Object(map) if map.len() <= MAX_LABELS => map,
        _ => return Err(format!("labels is an object of up to {MAX_LABELS} labels.")),
    };
    for (key, text) in map {
        if !LABEL_KEY.is_match(key) {
            let shown: String = key.chars().take(64).collect();
            return Err(format!("'{shown}' is not a label name."));
        }
        let text_ok = text.as_str().is_some_and(|t| {
            t.chars().count() <= 256 && !t.chars().any(|c| (c as u32) < 32 || c as u32 == 127)
        });
        if !text_ok {
            return Err(format!("The label {key} is text of up to 256 characters."));
        }
    }
    Ok(map.clone())
}

/// A gateway's hardware serial as it is compared, or None for one that names
/// no single unit: too short or long, one character repeated, or a MAC its
/// maker did not assign (a virtual machine's, a board's default).
///
/// A factory reset gives a gateway a new EUI and a new claim, and its serial
/// is what is left to say which hardware it is. It is the gateway's own word,
/// and nothing proves it: use it to refuse somebody else's hardware until its
/// owner lets it go, never to give a gateway anything.
pub fn hardware_key(serial: &str) -> Option<String> {
    let v = serial.trim().to_lowercase();
    let n = v.chars().count();
    let first = v.chars().next()?;
    if !(6..=64).contains(&n) || v.chars().all(|c| c == first) {
        return None;
    }
    if MAC.is_match(&v) {
        // Bit 0 of the first octet is multicast, bit 1 locally administered.
        let octet = u8::from_str_radix(&v[..2], 16).ok()?;
        if octet & 3 != 0 || v.starts_with(DEFAULT_MAC) {
            return None;
        }
    }
    Some(v)
}

/// A code a person made for gateways to join with, as a store keeps it: for
/// one gateway, or a setup key that several cards carry.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Code {
    /// How many gateways have spent it.
    pub uses: u32,
    /// How many may.
    pub max_uses: u32,
    pub expires_at: f64,
    pub revoked: bool,
}

/// Whether a gateway may spend a code now. `again` is whether this gateway
/// spent it before: with a setup key it is let in and not counted twice, so
/// one refused for something since put right can try again. Check it in the
/// statement that counts the use, or two gateways take the last one.
pub fn may_spend(code: &Code, again: bool, now: f64) -> bool {
    !code.revoked
        && now < code.expires_at
        && if again {
            code.max_uses > 1
        } else {
            code.uses < code.max_uses
        }
}

/// Whether a collected claim's retry window has passed.
pub fn collect_expired(collected_at: Option<f64>, now: f64) -> bool {
    match collected_at {
        None => false,
        Some(at) => now - at > COLLECT_RETRY,
    }
}

/// What a gateway's QR said. Offline QRs carry enough for the manager to
/// create the claim without the gateway ever having reached it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanned {
    pub manager: String,
    pub claim_id: String,
    pub offline: bool,
    pub eui: Option<String>,
    pub prefix: Option<String>,
    pub board: Option<String>,
}

/// The QR of a gateway that has registered.
pub fn qr(manager: &str, cid: &str) -> String {
    format!("{}/adopt#{cid}", manager.trim_end_matches('/'))
}

/// The QR of a gateway that never reached its manager.
pub fn offline_qr(
    manager: &str,
    cid: &str,
    gateway_eui: &str,
    stored: &str,
    board: &str,
) -> String {
    let prefix: String = stored.chars().take(24).collect();
    format!(
        "{}/adopt#o1.{cid}.{gateway_eui}.{prefix}.{board}",
        manager.trim_end_matches('/')
    )
}

/// `(scheme, netloc, path)` of an http(s) URL, as urllib's urlsplit reads it.
fn split_url(url: &str) -> Option<(String, &str, &str)> {
    let (scheme, rest) = url.split_once(':')?;
    let scheme = scheme.to_ascii_lowercase();
    let rest = rest.strip_prefix("//")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (netloc, after) = rest.split_at(end);
    let path_end = after.find(['?', '#']).unwrap_or(after.len());
    Some((scheme, netloc, &after[..path_end]))
}

/// A gateway's QR, or None for anything else.
pub fn parse_qr(text: &str) -> Option<Scanned> {
    let (url, fragment) = text.trim().split_once('#')?;
    let (scheme, netloc, path) = split_url(url)?;
    if !(scheme == "http" || scheme == "https") || netloc.is_empty() || !path.ends_with("/adopt") {
        return None;
    }
    let manager = format!(
        "{scheme}://{netloc}{}",
        &path[..path.len() - "/adopt".len()]
    );
    if let Some(rest) = fragment.strip_prefix("o1.") {
        let fields: Vec<&str> = rest.splitn(4, '.').collect();
        if fields.len() != 4 {
            return None;
        }
        let (cid, gateway_eui, prefix, board) = (fields[0], fields[1], fields[2], fields[3]);
        let cid = claim_id(cid)?;
        if !EUI.is_match(gateway_eui) || !PREFIX.is_match(prefix) || !BOARD.is_match(board) {
            return None;
        }
        return Some(Scanned {
            manager,
            claim_id: cid,
            offline: true,
            eui: Some(gateway_eui.into()),
            prefix: Some(prefix.into()),
            board: Some(board.into()),
        });
    }
    let cid = claim_id(fragment)?;
    Some(Scanned {
        manager,
        claim_id: cid,
        offline: false,
        eui: None,
        prefix: None,
        board: None,
    })
}

/// The bytes a hello signs.
pub fn hello_message(gateway_eui: &str, nonce: &str, cert_sha256: &str) -> Vec<u8> {
    format!("pulzar-hello\n{gateway_eui}\n{nonce}\n{cert_sha256}").into_bytes()
}

/// What `pulzr-claim hello` prints. For tests and simulators.
pub fn sign_hello(stored: &str, gateway_eui: &str, nonce: &str, cert_sha256: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(stored.as_bytes()).expect("any key length");
    mac.update(&hello_message(gateway_eui, nonce, cert_sha256));
    hex::encode(mac.finalize().into_bytes())
}

/// `(status, why)` a gateway's signed hello is refused, or None when good.
///
/// An app that found a gateway by Bluetooth or on its setup Wi-Fi asks it
/// for a hello: HMAC-SHA256 over `pulzar-hello\n<eui>\n<nonce>\n<cert>` keyed
/// by the commitment's hex, which only the gateway and its manager hold.
pub fn verify_hello(
    stored: &str,
    gateway_eui: &str,
    nonce: &str,
    cert_sha256: &str,
    sig: &str,
    now: f64,
) -> Option<(u16, &'static str)> {
    let Some(m) = NONCE.captures(nonce) else {
        return Some((400, "Malformed hello."));
    };
    if (!cert_sha256.is_empty() && !COMMITMENT.is_match(cert_sha256)) || !COMMITMENT.is_match(sig) {
        return Some((400, "Malformed hello."));
    }
    let issued: f64 = m[1].parse::<u64>().map(|n| n as f64).unwrap_or(f64::MAX);
    if (now - issued).abs() > HELLO_SKEW {
        return Some((400, "That hello is stale. Ask the gateway again."));
    }
    if from_scan(stored) {
        return Some((
            409,
            "The manager has not heard from this gateway yet. Scan its label.",
        ));
    }
    let want = sign_hello(stored, gateway_eui, nonce, cert_sha256);
    if !crate::constant_eq(want.as_bytes(), sig.as_bytes()) {
        return Some((403, "That hello was not signed by this gateway."));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_as_a_seed_gives_them() {
        use serde_json::json;
        assert_eq!(labels(&Value::Null).unwrap(), Map::new());
        let ok = json!({"site": "Lot 4", "fleet/zone": "north-2", "a.b_c-d": ""});
        assert_eq!(Value::Object(labels(&ok).unwrap()), ok);
        assert_eq!(
            labels(&json!([])).unwrap_err(),
            "labels is an object of up to 32 labels."
        );
        let many: Map<String, Value> = (0..33).map(|i| (format!("k{i}"), json!("v"))).collect();
        assert!(labels(&Value::Object(many)).is_err());
        assert_eq!(
            labels(&json!({"Site": "x"})).unwrap_err(),
            "'Site' is not a label name."
        );
        assert!(labels(&json!({"-a": "x"})).is_err());
        assert!(labels(&json!({"a": 5})).is_err());
        assert!(labels(&json!({"a": "line\nbreak"})).is_err());
        assert!(labels(&json!({"a": "x".repeat(257)})).is_err());
        assert!(labels(&json!({"a": "é".repeat(256)})).is_ok());
    }

    #[test]
    fn claim_ids() {
        assert_eq!(
            claim_id(" 7k3m-q9td-2xpv ").as_deref(),
            Some("7K3M-Q9TD-2XPV")
        );
        assert_eq!(claim_id("7K3M-Q9TD-2XPU"), None);
        let (cid, secret, c) = new_claim();
        assert!(CLAIM_ID.is_match(&cid));
        assert_eq!(commitment(&secret), c);
    }

    #[test]
    fn scans_upgrade() {
        let (_, secret, full) = new_claim();
        let stored = scan_commitment(&full[..24]);
        assert!(!prove(Some(&secret), &stored, false).ok);
        let p = prove(Some(&secret), &stored, true);
        assert!(p.ok && p.upgrade.as_deref() == Some(full.as_str()));
    }

    #[test]
    fn qr_round_trip() {
        let s = parse_qr("https://manager.example/adopt?x=1#7K3M-Q9TD-2XPV").unwrap();
        assert_eq!(s.manager, "https://manager.example");
        assert!(parse_qr("ftp://x/adopt#7K3M-Q9TD-2XPV").is_none());
    }
}
