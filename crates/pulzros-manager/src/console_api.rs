//! The decisions in calling a gateway's console API as a person
//! (spec/gateway.yaml): the session a sign-in starts, the headers it is used
//! with, and what of a request body an audit log may keep. The `console`
//! feature (reqwest) and Python's console module both call these.

use regex::Regex;
use serde_json::{Map, Value};
use std::sync::LazyLock;

/// A session is reused for this long, inside the console's hour.
pub const SESSION_SECONDS: u64 = 50 * 60;
pub const SECRET_FIELDS: &[&str] = &["key", "password", "token"];
pub const SIGN_IN_PATH: &str = "/api/auth/sso";
pub const NOT_ALLOWED: &str = "Not available from this manager.";

static SESSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:pulzr|parkeze)_session=([0-9a-f]+)").unwrap());

/// A console session: its cookie and CSRF token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub cookie: String,
    pub csrf: String,
}

/// The sign-in request's body, for a token from `tokens::Signer::sign_in`.
pub fn sign_in_body(token: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "token": token })).expect("serializable")
}

/// An answer's JSON, or `{}` for a body that is empty or not JSON.
pub fn reply_json(body: &[u8]) -> Value {
    if body.is_empty() {
        return Value::Object(Map::new());
    }
    serde_json::from_slice(body).unwrap_or_else(|_| Value::Object(Map::new()))
}

/// The session a sign-in answer started, or the sentence to fail with
/// (answered 502). `set_cookie` is every Set-Cookie header, joined.
pub fn sign_in_outcome(status: u16, set_cookie: &str, body: &[u8]) -> Result<Session, String> {
    let answer = reply_json(body);
    if status != 200 {
        return Err(match answer.get("error") {
            Some(Value::String(e)) if !e.is_empty() => e.clone(),
            _ => format!("The gateway refused the sign-in ({status})."),
        });
    }
    let cookie = SESSION.captures(set_cookie).map(|c| c[1].to_owned());
    let csrf = answer
        .get("csrf")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty());
    match (cookie, csrf) {
        (Some(cookie), Some(csrf)) => Ok(Session {
            cookie,
            csrf: csrf.into(),
        }),
        _ => Err("The gateway did not start a console session.".into()),
    }
}

/// The cookie, and for a POST the CSRF header, a session is used with. Both
/// names: gateways from before the rename read the parkeze_ ones.
pub fn session_headers(cookie: &str, csrf: Option<&str>) -> Vec<(&'static str, String)> {
    let mut headers = vec![(
        "Cookie",
        format!("pulzr_session={cookie}; parkeze_session={cookie}"),
    )];
    if let Some(csrf) = csrf.filter(|c| !c.is_empty()) {
        headers.push(("X-Pulzr-CSRF", csrf.into()));
        headers.push(("X-Parkeze-CSRF", csrf.into()));
    }
    headers
}

/// Every header of one signed-in call.
pub fn request_headers(method: &str, session: &Session) -> Vec<(&'static str, String)> {
    let post = method.eq_ignore_ascii_case("POST");
    let mut headers = vec![("Accept", "application/json".to_owned())];
    headers.extend(session_headers(
        &session.cookie,
        post.then_some(session.csrf.as_str()),
    ));
    if post {
        headers.push(("Content-Type", "application/json".into()));
    }
    headers
}

/// A call's body: JSON for a POST (`{}` when there is none), nothing else.
pub fn request_body(method: &str, body: Option<&Value>) -> Option<Vec<u8>> {
    method.eq_ignore_ascii_case("POST").then(|| {
        let empty = Value::Object(Map::new());
        let body = body.filter(|b| !b.is_null()).unwrap_or(&empty);
        serde_json::to_vec(body).expect("serializable")
    })
}

/// `/api/<path>`, with `query` appended as given: build it from checked values.
pub fn api_path(path: &str, query: Option<&str>) -> String {
    match query.filter(|q| !q.is_empty()) {
        Some(q) => format!("/api/{path}?{q}"),
        None => format!("/api/{path}"),
    }
}

/// A request body fit for an audit log: never a passphrase, a password or a
/// token, at the top level or one level in.
pub fn redacted(body: &Value) -> Map<String, Value> {
    let secret = |k: &String| SECRET_FIELDS.contains(&k.as_str());
    let Value::Object(body) = body else {
        return Map::new();
    };
    body.iter()
        .filter(|(k, _)| !secret(k))
        .map(|(k, v)| {
            let v = match v {
                Value::Object(inner) => Value::Object(
                    inner
                        .iter()
                        .filter(|(ik, _)| !secret(ik))
                        .map(|(a, b)| (a.clone(), b.clone()))
                        .collect(),
                ),
                other => other.clone(),
            };
            (k.clone(), v)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sign_in() {
        let s = sign_in_outcome(
            200,
            "pulzr_session=ab12; Path=/; HttpOnly",
            br#"{"csrf":"c"}"#,
        )
        .unwrap();
        assert_eq!(
            s,
            Session {
                cookie: "ab12".into(),
                csrf: "c".into()
            }
        );
        assert_eq!(
            sign_in_outcome(403, "", br#"{"error":"No."}"#).unwrap_err(),
            "No."
        );
        assert_eq!(
            sign_in_outcome(500, "", b"oops").unwrap_err(),
            "The gateway refused the sign-in (500)."
        );
        assert!(sign_in_outcome(200, "other=1", br#"{"csrf":"c"}"#).is_err());
    }

    #[test]
    fn headers_and_bodies() {
        let s = Session {
            cookie: "ab".into(),
            csrf: "c".into(),
        };
        assert_eq!(request_headers("GET", &s).len(), 2);
        assert_eq!(request_headers("POST", &s).len(), 5);
        assert_eq!(request_body("GET", Some(&json!({"a": 1}))), None);
        assert_eq!(request_body("POST", None).unwrap(), b"{}");
        assert_eq!(api_path("status", Some("a=1")), "/api/status?a=1");
        let shown = redacted(&json!({"password": "x", "wifi": {"key": "y", "ssid": "z"}, "n": 1}));
        assert_eq!(Value::Object(shown), json!({"wifi": {"ssid": "z"}, "n": 1}));
    }
}
