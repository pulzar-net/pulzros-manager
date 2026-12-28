//! Calling a gateway's own console API as a person: a thin reqwest wrapper.
//!
//! A manager signs in as the person with a one-time token it signs itself
//! (`tokens::Signer::sign_in`) and calls the same routes the console's pages
//! do, so the gateway's audit log names the person. Sessions are kept per
//! gateway and person for most of their hour. The headers, bodies and what a
//! sign-in answer means are [`crate::console_api`]'s.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::Value;

use crate::console_api::{self, Session};

/// The gateway could not be signed in to or reached. `status` is the HTTP
/// status to answer with where a manager relays it.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{message}")]
pub struct ConsoleError {
    pub message: String,
    pub status: u16,
}

impl ConsoleError {
    fn new(message: impl Into<String>, status: u16) -> Self {
        Self {
            message: message.into(),
            status,
        }
    }
}

type BaseFn = dyn Fn(&str) -> String + Send + Sync;
type TokenFn = dyn Fn(&str, &str) -> Result<String, String> + Send + Sync;

/// Signed-in calls to gateways' console APIs.
#[derive(Clone)]
pub struct Console {
    http: reqwest::Client,
    base: Arc<BaseFn>,
    token: Arc<TokenFn>,
    allowed: Option<Arc<HashSet<(String, String)>>>,
    sessions: Arc<Mutex<Sessions>>,
}

/// Each (gateway, person)'s console session, and when it runs out.
type Sessions = HashMap<(String, String), (Session, Instant)>;

impl Console {
    /// `base(gateway)` is the console's URL, over the management tunnel;
    /// `token(gateway, subject)` a sign-in token for that person there.
    pub fn new(
        base: impl Fn(&str) -> String + Send + Sync + 'static,
        token: impl Fn(&str, &str) -> Result<String, String> + Send + Sync + 'static,
        timeout: Duration,
    ) -> Result<Self, ConsoleError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|e| ConsoleError::new(format!("No HTTP client: {e}."), 500))?;
        Ok(Self {
            http,
            base: Arc::new(base),
            token: Arc::new(token),
            allowed: None,
            sessions: Default::default(),
        })
    }

    /// Only these (method, path) pairs may be called; anything else is
    /// refused before it leaves.
    pub fn allowing(mut self, allowed: impl IntoIterator<Item = (String, String)>) -> Self {
        self.allowed = Some(Arc::new(allowed.into_iter().collect()));
        self
    }

    fn check(&self, method: &str, path: &str) -> Result<(), ConsoleError> {
        match &self.allowed {
            Some(a) if !a.contains(&(method.to_owned(), path.to_owned())) => {
                Err(ConsoleError::new(console_api::NOT_ALLOWED, 404))
            }
            _ => Ok(()),
        }
    }

    async fn send(
        &self,
        gateway: &str,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        headers: &[(&str, String)],
    ) -> Result<(u16, String, Vec<u8>), ConsoleError> {
        let url = format!("{}{path}", (self.base)(gateway).trim_end_matches('/'));
        let mut req = self.http.request(method, url);
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        if let Some(body) = body {
            req = req.body(body);
        }
        let reached = |e: reqwest::Error| {
            let kind = if e.is_timeout() {
                "Timeout"
            } else if e.is_connect() {
                "ConnectionError"
            } else {
                "RequestException"
            };
            ConsoleError::new(format!("The gateway could not be reached: {kind}."), 502)
        };
        let r = req.send().await.map_err(reached)?;
        let status = r.status().as_u16();
        let cookies: Vec<&str> = r
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        let cookies = cookies.join(", ");
        let body = r.bytes().await.map_err(reached)?.to_vec();
        Ok((status, cookies, body))
    }

    async fn sign_in(&self, gateway: &str, subject: &str) -> Result<Session, ConsoleError> {
        let token = (self.token)(gateway, subject).map_err(|e| ConsoleError::new(e, 502))?;
        let (status, cookies, body) = self
            .send(
                gateway,
                Method::POST,
                console_api::SIGN_IN_PATH,
                Some(console_api::sign_in_body(&token)),
                &[("Content-Type", "application/json".into())],
            )
            .await?;
        console_api::sign_in_outcome(status, &cookies, &body).map_err(|e| ConsoleError::new(e, 502))
    }

    async fn session(
        &self,
        gateway: &str,
        subject: &str,
        fresh: bool,
    ) -> Result<Session, ConsoleError> {
        let key = (gateway.to_owned(), subject.to_owned());
        if !fresh
            && let Some((s, until)) = self.sessions.lock().expect("not poisoned").get(&key)
            && Instant::now() < *until
        {
            return Ok(s.clone());
        }
        let s = self.sign_in(gateway, subject).await?;
        let until = Instant::now() + Duration::from_secs(console_api::SESSION_SECONDS);
        self.sessions
            .lock()
            .expect("not poisoned")
            .insert(key, (s.clone(), until));
        Ok(s)
    }

    /// Drop every session held on a gateway: after a reboot, a transfer.
    pub fn forget(&self, gateway: &str) {
        self.sessions
            .lock()
            .expect("not poisoned")
            .retain(|(g, _), _| g != gateway);
    }

    /// (status, answer) from the gateway's /api/<path>, as `subject`. A 401
    /// signs in again once: the gateway rebooted, or the session ran out.
    pub async fn call(
        &self,
        gateway: &str,
        subject: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
        query: Option<&str>,
    ) -> Result<(u16, Value), ConsoleError> {
        let method = method.to_ascii_uppercase();
        self.check(&method, path)?;
        let verb = Method::from_bytes(method.as_bytes())
            .map_err(|_| ConsoleError::new("Not a method.", 400))?;
        let url = console_api::api_path(path, query);
        for fresh in [false, true] {
            let session = self.session(gateway, subject, fresh).await?;
            let headers = console_api::request_headers(&method, &session);
            let (status, _, answer) = self
                .send(
                    gateway,
                    verb.clone(),
                    &url,
                    console_api::request_body(&method, body),
                    &headers,
                )
                .await?;
            if status != 401 || fresh {
                return Ok((status, console_api::reply_json(&answer)));
            }
        }
        unreachable!("the second attempt returns")
    }
}
