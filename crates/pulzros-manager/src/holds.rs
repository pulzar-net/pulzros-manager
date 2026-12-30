//! Holding a gateway's hardware at the manager its image names
//! (spec/holds.yaml), so that after a factory reset it is still its owner's.
//!
//! What to ask and what an answer means are here, for any HTTP client. With
//! the `console` feature, [`Holds`] asks with reqwest.

use serde_json::{Value, json};

use crate::claims;

/// The hold was not made, or not ended. `reason`, when there is one, is
/// `held` (another organization holds it: tell the owner), `limit` or
/// `serial`; without one, the request itself failed and may be tried again.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Refused {
    pub status: u16,
    pub reason: Option<String>,
    pub message: String,
}

impl Refused {
    /// A serial that names no single gateway: there is nothing to ask.
    pub fn serial() -> Self {
        Refused {
            status: 400,
            reason: Some("serial".into()),
            message: "That serial does not name one gateway.".into(),
        }
    }
}

/// `/holds/<serial>`, under the manager's `/api/v1/gateway-ops`; None for a
/// serial that names no single gateway.
pub fn path(serial: &str) -> Option<String> {
    let key = claims::hardware_key(serial)?;
    let mut out = String::from("/holds/");
    for b in key.bytes() {
        match b {
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    Some(out)
}

/// The body of a hold.
pub fn body(board: Option<&str>, eui: Option<&str>) -> Value {
    let mut out = json!({});
    for (k, v) in [("board", board), ("eui", eui)] {
        if let Some(v) = v {
            out[k] = v.into();
        }
    }
    out
}

/// Whether the hardware is held now, from the answer to a hold or a release.
pub fn outcome(status: u16, body: &[u8]) -> Result<bool, Refused> {
    let answer: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if status == 200
        && let Some(held) = answer["held"].as_bool()
    {
        return Ok(held);
    }
    Err(Refused {
        status,
        reason: answer["reason"].as_str().map(str::to_owned),
        message: match answer["error"].as_str() {
            Some(e) if !e.is_empty() => e.to_owned(),
            _ => format!("The image's manager did not take the hold ({status})."),
        },
    })
}

/// Signed-in calls to the manager an image names.
#[cfg(feature = "console")]
#[derive(Clone)]
pub struct Holds {
    http: reqwest::Client,
    base: String,
    key: String,
}

#[cfg(feature = "console")]
impl Holds {
    /// `base` is that manager's `https://…/api/v1/gateway-ops`, and `key` the
    /// organization's API key there.
    pub fn new(
        base: impl Into<String>,
        key: impl Into<String>,
        timeout: std::time::Duration,
    ) -> Result<Self, Refused> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|e| Self::failed(500, format!("No HTTP client: {e}.")))?;
        Ok(Self {
            http,
            base: base.into().trim_end_matches('/').to_owned(),
            key: key.into(),
        })
    }

    fn failed(status: u16, message: String) -> Refused {
        Refused {
            status,
            reason: None,
            message,
        }
    }

    async fn ask(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Vec<u8>), Refused> {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.key);
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        // The error's own text may carry the address asked, never the key.
        let reached = |_| Self::failed(502, "The image's manager could not be reached.".into());
        let answer = request.send().await.map_err(reached)?;
        let status = answer.status().as_u16();
        Ok((status, answer.bytes().await.map_err(reached)?.to_vec()))
    }

    /// Hold a gateway's hardware for the organization the key is of.
    pub async fn hold(
        &self,
        serial: &str,
        board: Option<&str>,
        eui: Option<&str>,
    ) -> Result<bool, Refused> {
        let path = path(serial).ok_or_else(Refused::serial)?;
        let (status, answer) = self
            .ask(reqwest::Method::PUT, &path, Some(body(board, eui)))
            .await?;
        outcome(status, &answer)
    }

    /// Let it go. Fine for hardware that is not held.
    pub async fn release(&self, serial: &str) -> Result<bool, Refused> {
        let path = path(serial).ok_or_else(Refused::serial)?;
        let (status, answer) = self.ask(reqwest::Method::DELETE, &path, None).await?;
        outcome(status, &answer)
    }

    /// The hardware the organization holds.
    pub async fn list(&self) -> Result<Vec<crate::types::Hold>, Refused> {
        let (status, answer) = self.ask(reqwest::Method::GET, "/holds", None).await?;
        match serde_json::from_slice::<crate::types::HoldList>(&answer) {
            Ok(list) if status == 200 => Ok(list.result),
            _ => Err(outcome(if status == 200 { 502 } else { status }, &answer)
                .err()
                .unwrap_or_else(Refused::serial)),
        }
    }
}
