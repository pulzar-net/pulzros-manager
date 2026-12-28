//! The management channel's documents and topics (spec/mgmt.yaml).
//!
//! A gateway holds one broker connection. Its agent answers a closed list of
//! operations, pushes documents when they change, and keeps a retained state
//! document:
//!
//! ```text
//! parkeze/gateway/<eui>/mgmt/request    the manager publishes {id, op, ...}
//! parkeze/gateway/<eui>/mgmt/response   the gateway answers {id, ok, result},
//!                                       and pushes {id: "push", push: kind}
//! parkeze/gateway/<eui>/mgmt/state      the gateway's `all`, retained
//! ```
//!
//! A broker should let a gateway publish only under its own EUI; then the EUI
//! in a topic is the gateway's own word, and that is all [`parse_push`]
//! trusts. Whatever carries the bytes (rumqttc here, paho in Python) calls
//! these functions for every decision.

use serde::Serialize;
use serde_json::{Map, Value};

pub const PREFIX: &str = "parkeze/gateway";

pub const READS: &[&str] = &[
    "addons",
    "all",
    "backhaul",
    "cellular",
    "dns",
    "firmware",
    "gps",
    "lan",
    "lorawan",
    "ports",
    "radios",
    "rak-power",
    "speedtest",
    "status",
    "storage",
    "thread",
    "uplinks",
    "wireless",
];
pub const ACTIONS: &[&str] = &[
    "broker-password",
    "detect-concentrator",
    "detect-gps",
    "lan-address",
    "lan-adopted",
    "lan-announce",
    "lan-forward",
    "lan-ignore",
    "lan-policy",
    "lan-reserve",
    "lan-tunnel",
    "lan-unforward",
    "place",
    "radio-assign",
    "radio-identify",
    "reboot",
    "restart-forwarder",
    "set-lora-cellular",
    "wifi-networks",
];
pub const PUSH_KINDS: &[&str] = &["lan", "uplinks", "dns", "wireless", "ports", "power"];
/// The agent's answers are capped at this; a larger one arrives as a refusal.
pub const MAX_ANSWER: usize = 8192;
pub const DEFAULT_TIMEOUT: u64 = 15;

pub const NOT_SUBSCRIBED: &str = "The broker did not take the subscription.";
pub const NO_ANSWER: &str = "The gateway did not answer. It may be offline, or on a cellular link slower than this was willing to wait.";
pub const REFUSED: &str = "The gateway refused that.";

pub fn is_op(op: &str) -> bool {
    READS.contains(&op) || ACTIONS.contains(&op)
}

pub fn request_topic(eui: &str) -> String {
    format!("{PREFIX}/{eui}/mgmt/request")
}

pub fn response_topic(eui: &str) -> String {
    format!("{PREFIX}/{eui}/mgmt/response")
}

pub fn state_topic(eui: &str) -> String {
    format!("{PREFIX}/{eui}/mgmt/state")
}

pub fn any_response() -> String {
    format!("{PREFIX}/+/mgmt/response")
}

pub fn any_state() -> String {
    format!("{PREFIX}/+/mgmt/state")
}

/// The gateway a request is for, lower-cased, or why not.
pub fn gateway(eui: &str) -> Result<String, String> {
    let eui = eui.to_ascii_lowercase();
    if eui.len() == 16 && eui.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(eui)
    } else {
        Err("A gateway is named by its 16-digit EUI.".into())
    }
}

/// The request document for `op`, with a fresh id.
pub fn request(op: &str, args: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    if !is_op(op) {
        return Err(format!(
            "{op} is not an operation a PulzrOS gateway performs."
        ));
    }
    if args.contains_key("id") || args.contains_key("op") {
        return Err("id and op are set here.".into());
    }
    let mut doc = Map::new();
    doc.insert(
        "id".into(),
        Value::String(hex::encode(crate::random_bytes(16))),
    );
    doc.insert("op".into(), Value::String(op.into()));
    doc.extend(args.iter().map(|(k, v)| (k.clone(), v.clone())));
    Ok(doc)
}

fn json(payload: &[u8]) -> Option<Value> {
    serde_json::from_str(&String::from_utf8_lossy(payload)).ok()
}

/// The answer to request `id`, if this message on its response topic is it.
pub fn answer_for(id: &str, payload: &[u8]) -> Option<Map<String, Value>> {
    match json(payload)? {
        Value::Object(doc) if doc.get("id").and_then(Value::as_str) == Some(id) => Some(doc),
        _ => None,
    }
}

/// An answer's `result`, or the gateway's sentence when it answered no.
pub fn outcome(answer: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let result = match answer.get("result") {
        Some(Value::Object(r)) => r.clone(),
        _ => Map::new(),
    };
    if answer.get("ok") == Some(&Value::Bool(true)) {
        return Ok(result);
    }
    Err(match result.get("error") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => REFUSED.into(),
    })
}

fn eui_of(topic: &str, leaf: &str) -> Option<String> {
    let parts: Vec<&str> = topic.split('/').collect();
    if parts.len() != 5
        || parts[0] != "parkeze"
        || parts[1] != "gateway"
        || parts[3] != "mgmt"
        || parts[4] != leaf
    {
        return None;
    }
    gateway(parts[2]).ok()
}

/// A document a gateway pushed when it changed.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Push {
    pub eui: String,
    pub kind: String,
    pub result: Map<String, Value>,
    pub at: Option<i64>,
}

/// A push, or None for anything else: an answer to a request, a refusal, or
/// a topic or document that is not one.
pub fn parse_push(topic: &str, payload: &[u8]) -> Option<Push> {
    let eui = eui_of(topic, "response")?;
    let Value::Object(doc) = json(payload)? else {
        return None;
    };
    if doc.get("id").and_then(Value::as_str) != Some("push")
        || doc.get("ok") != Some(&Value::Bool(true))
    {
        return None;
    }
    let kind = doc
        .get("push")
        .and_then(Value::as_str)
        .filter(|k| PUSH_KINDS.contains(k))?;
    let Some(Value::Object(result)) = doc.get("result") else {
        return None;
    };
    Some(Push {
        eui,
        kind: kind.into(),
        result: result.clone(),
        at: doc.get("at").and_then(Value::as_i64),
    })
}

/// (eui, state) for a retained state document; state None when it was
/// cleared (an empty retained message). None for anything else.
#[allow(clippy::type_complexity)]
pub fn parse_state(topic: &str, payload: &[u8]) -> Option<(String, Option<Map<String, Value>>)> {
    let eui = eui_of(topic, "state")?;
    if payload.is_empty() {
        return Some((eui, None));
    }
    match json(payload)? {
        Value::Object(doc) => Some((eui, Some(doc))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const EUI: &str = "a840411e5e4c4150";

    #[test]
    fn requests() {
        let doc = request("status", &Map::new()).unwrap();
        assert_eq!(doc["op"], "status");
        assert_eq!(doc["id"].as_str().unwrap().len(), 32);
        assert!(request("rm -rf", &Map::new()).is_err());
        let mut args = Map::new();
        args.insert("id".into(), json!(1));
        assert_eq!(
            request("status", &args).unwrap_err(),
            "id and op are set here."
        );
        assert_eq!(gateway("A840411E5E4C4150").unwrap(), EUI);
        assert!(gateway("a84041").is_err());
    }

    #[test]
    fn answers() {
        let a = answer_for("x", br#"{"id":"x","ok":true,"result":{"up":1}}"#).unwrap();
        assert_eq!(outcome(&a).unwrap()["up"], 1);
        assert!(answer_for("y", br#"{"id":"x"}"#).is_none());
        let no = answer_for("x", br#"{"id":"x","ok":false,"result":{"error":"Busy."}}"#).unwrap();
        assert_eq!(outcome(&no).unwrap_err(), "Busy.");
        let bare = answer_for("x", br#"{"id":"x"}"#).unwrap();
        assert_eq!(outcome(&bare).unwrap_err(), REFUSED);
    }

    #[test]
    fn pushes_and_state() {
        let topic = response_topic(EUI);
        let p = parse_push(
            &topic,
            br#"{"id":"push","ok":true,"push":"lan","result":{},"at":5}"#,
        )
        .unwrap();
        assert_eq!((p.kind.as_str(), p.at), ("lan", Some(5)));
        assert!(
            parse_push(
                &topic,
                br#"{"id":"push","ok":true,"push":"evil","result":{}}"#
            )
            .is_none()
        );
        assert!(parse_push("other/gateway/x/mgmt/response", b"{}").is_none());
        let t = parse_push(
            &topic,
            br#"{"id":"push","ok":true,"push":"dns","result":{},"at":true}"#,
        )
        .unwrap();
        assert_eq!(t.at, None);
        assert_eq!(
            parse_state(&state_topic(EUI), b""),
            Some((EUI.into(), None))
        );
        assert!(parse_state(&state_topic(EUI), b"[1]").is_none());
    }
}
