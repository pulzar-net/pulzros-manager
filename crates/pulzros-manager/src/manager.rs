//! The routes a gateway calls on its manager (spec/manager.yaml), without a
//! web framework.
//!
//! [`Manager::handle`] answers one request with `(status, answer)`. What is
//! the same for every manager is here: the proof a gateway gives, the order
//! checks are made in, the exact refusals a gateway acts on, what a gateway
//! may say about itself and what it may not. What a manager decides for
//! itself is behind two traits:
//!
//! - [`Store`], where claims and gateways are kept;
//! - [`Hooks`], what adoption hands over (a broker login, the recovery key)
//!   and what a report changes beyond the facts.
//!
//! Both are async, for a store in a database; their futures must be `Send`,
//! so `handle` can run in any web framework's handler. A store or hook fails
//! with a [`Fault`]: a [`Refusal`] is answered to the gateway as
//! `{"error": message}`, anything else is the manager's own failure and
//! comes back from `handle` as `Err`.
//!
//! The Python package's `Manager` is this one, over a Python store and hooks.

use std::future::Future;

use serde_json::{Map, Value, json};

use crate::claims::{self, Scanned};
use crate::facts;
use crate::values;

/// A status and the JSON object answered with it.
pub type Answer = (u16, Value);

/// A store's or hook's own failure: a database down, a bug.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A claim whose gateway has not polled for this long is taken to be gone
/// (reflashed, its secret with it) when another registers for the same EUI.
/// A waiting gateway polls at least hourly, and only it can keep the claim
/// fresh, so a stranger cannot void a working gateway's QR by registering.
pub const QUIET_CLAIM: u64 = 3 * 3600;
pub const REVOKED: &str =
    "That claim was revoked when this gateway changed hands. Generate a new claim on the gateway.";
/// A release from before claims adopts with a code alone: refused, the code unspent.
pub const NO_CLAIM_FOR_CODE: &str =
    "This version of PulzrOS cannot adopt with a code. Scan the code it shows instead.";
pub const NOT_ADOPTED: &str = "The manager answered without adopting this gateway.";
pub const NOT_A_ROUTE: &str = "Not a route of this manager.";

/// Routes past the proof that the hooks answer whole.
pub const GATEWAY_CALLS: [&str; 10] = [
    "radios",
    "lock",
    "radio-backup",
    "broker-password",
    "wifi-networks",
    "wifi-networks/save",
    "syslog",
    "tunnel-test",
    "console-signin",
    "console-signin/poll",
];

/// A claim as a store keeps it.
#[derive(Clone, Debug, PartialEq)]
pub struct Claim {
    pub claim_id: String,
    pub eui: String,
    pub commitment: String,
    pub adopted: bool,
    pub collected_at: Option<f64>,
    pub revoked: bool,
    /// Whether this is the newest adopted, unrevoked claim of its gateway:
    /// the only one that still proves the gateway. Older ones were held by
    /// whoever had it before.
    pub current: bool,
    /// `device` for a claim the gateway registered, `scan` for one made from
    /// an offline QR.
    pub source: String,
    /// Past the window a pending claim may be adopted in (the store's to
    /// decide): it can no longer be adopted, nor spend a code.
    pub expired: bool,
}

impl Claim {
    /// A pending claim the gateway registered.
    pub fn new(
        claim_id: impl Into<String>,
        eui: impl Into<String>,
        commitment: impl Into<String>,
    ) -> Self {
        Claim {
            claim_id: claim_id.into(),
            eui: eui.into(),
            commitment: commitment.into(),
            adopted: false,
            collected_at: None,
            revoked: false,
            current: false,
            source: "device".into(),
            expired: false,
        }
    }

    /// The word a gateway and a person see for it.
    pub fn state(&self) -> &'static str {
        claims::state(self.adopted, self.collected_at.is_some())
    }
}

/// A claim to add, as [`Store::add_claim`] gets it.
#[derive(Clone, Debug, PartialEq)]
pub struct NewClaim<'a> {
    pub claim_id: &'a str,
    pub commitment: &'a str,
    pub eui: &'a str,
    /// `device` (seen now) or `scan`.
    pub source: &'a str,
    pub board: Option<&'a str>,
    pub serial: Option<&'a str>,
    pub version: Option<&'a str>,
    pub iccid: Option<&'a str>,
}

/// A store's or hook's no, answered to the gateway as `{"error": message}`
/// with `extra` beside it.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub message: String,
    pub extra: Map<String, Value>,
}

impl Refusal {
    pub fn new(message: impl Into<String>, status: u16) -> Self {
        Refusal {
            status,
            message: message.into(),
            extra: Map::new(),
        }
    }

    /// The refusal with `key` answered beside the error.
    pub fn with(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.extra.insert(key.into(), value.into());
        self
    }

    pub fn answer(&self) -> Answer {
        let mut body = Map::new();
        body.insert("error".into(), Value::String(self.message.clone()));
        for (k, v) in &self.extra {
            body.insert(k.clone(), v.clone());
        }
        (self.status, Value::Object(body))
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.status)
    }
}

/// How a store or hook fails. `?` makes one from a [`Refusal`] or from any
/// error type.
#[derive(Debug)]
pub enum Fault {
    /// Answered to the gateway.
    Refused(Refusal),
    /// The manager's own failure, returned from [`Manager::handle`].
    Failed(BoxError),
}

impl From<Refusal> for Fault {
    fn from(r: Refusal) -> Self {
        Fault::Refused(r)
    }
}

impl<E: std::error::Error + Send + Sync + 'static> From<E> for Fault {
    fn from(e: E) -> Self {
        Fault::Failed(Box::new(e))
    }
}

impl Fault {
    /// A failure from an already boxed error.
    pub fn failed(e: BoxError) -> Self {
        Fault::Failed(e)
    }
}

/// Where a manager keeps its claims and gateways.
pub trait Store: Send + Sync {
    /// The claim with this id, or None.
    fn claim(&self, claim_id: &str) -> impl Future<Output = Result<Option<Claim>, Fault>> + Send;

    /// A new pending claim, seen now when its source is `device`.
    fn add_claim(&self, claim: NewClaim<'_>) -> impl Future<Output = Result<(), Fault>> + Send;

    /// The gateway was heard from now; `iccid`, when given, replaces the one held.
    fn touch_claim(
        &self,
        claim_id: &str,
        iccid: Option<&str>,
    ) -> impl Future<Output = Result<(), Fault>> + Send;

    /// Delete this gateway's unadopted claims not heard from in `quiet_seconds`.
    fn forget_quiet_claims(
        &self,
        eui: &str,
        quiet_seconds: u64,
    ) -> impl Future<Output = Result<(), Fault>> + Send;

    /// Whether a revoked claim of this gateway had a commitment starting so.
    fn revoked(
        &self,
        eui: &str,
        commitment_prefix: &str,
    ) -> impl Future<Output = Result<bool, Fault>> + Send;

    /// A scan's padded prefix replaced by the full commitment.
    fn set_commitment(
        &self,
        claim_id: &str,
        commitment: &str,
    ) -> impl Future<Output = Result<(), Fault>> + Send;

    /// The bundle was handed over; the first time only is kept.
    fn collected(&self, claim_id: &str) -> impl Future<Output = Result<(), Fault>> + Send;

    /// The newest unrevoked, unexpired claim for this gateway, for a hello.
    fn waiting_claim(&self, eui: &str)
    -> impl Future<Output = Result<Option<Claim>, Fault>> + Send;

    /// The adopted gateway, with at least `backhaul`; None if there is none.
    fn gateway(
        &self,
        eui: &str,
    ) -> impl Future<Output = Result<Option<Map<String, Value>>, Fault>> + Send;
}

/// What a manager decides for itself.
pub trait Hooks: Send + Sync {
    /// What an adopted gateway collects: `eui`, `org`, `recoveryPublicKey`
    /// and `mqtt` {host, topicPrefix, username, password}. Called on every
    /// collection, so a broker password can be minted at the moment it is
    /// handed over rather than stored.
    fn bundle(
        &self,
        claim: &Claim,
    ) -> impl Future<Output = Result<Map<String, Value>, Fault>> + Send;

    /// Spend a code a person made on this claim, which the gateway proved,
    /// and adopt the claim into the code's organization as a scan would.
    /// `labels` are the gateway's own, already checked. Returns the labels
    /// the gateway is to hold, the code's winning over the gateway's; or a
    /// refusal: 403 for a code that is wrong, spent, expired or pinned to
    /// another gateway (one message for all), 409 for a claim that cannot be
    /// taken. Asked again for a claim this code adopted, answer the same and
    /// spend nothing. A claim adopted some other way (a scan, another code)
    /// is 403, and the code stays unspent. Return only once the claim is
    /// adopted: one that is not gets no bundle, and the gateway a 500.
    fn adopt_by_code(
        &self,
        code: &str,
        claim: &Claim,
        name: Option<&str>,
        labels: &Map<String, Value>,
        client_ip: Option<&str>,
    ) -> impl Future<Output = Result<Value, Fault>> + Send;

    /// Keep a report. `cleaned` is [`facts::clean`] of `raw`; keys absent
    /// from it were not reported. Returns what the answer adds: `network`,
    /// `brokerPassword`, `wifiNetworks`, `consoleCertificate`, `simProof`;
    /// a null value adds nothing.
    fn report(
        &self,
        claim: &Claim,
        gateway: &Map<String, Value>,
        cleaned: &Map<String, Value>,
        raw: &Map<String, Value>,
        backhaul: Option<&str>,
        client_ip: Option<&str>,
    ) -> impl Future<Output = Result<Map<String, Value>, Fault>> + Send;

    /// A tunnel key enrolled: {address, endpoint, hubPublicKey, hubAddress},
    /// or a refusal.
    fn enroll(
        &self,
        claim: &Claim,
        public_key: &str,
    ) -> impl Future<Output = Result<Map<String, Value>, Fault>> + Send;

    /// Every other proved route ([`GATEWAY_CALLS`]): the answer, or a
    /// refusal. A route a manager does not offer answers 404 with an error
    /// other than the revocation sentences.
    fn gateway_call(
        &self,
        route: &str,
        claim: &Claim,
        body: &Map<String, Value>,
        client_ip: Option<&str>,
    ) -> impl Future<Output = Result<Answer, Fault>> + Send;
}

/// Where a manager's events go: `claim.registered`, `claim.collected`,
/// `claim.bad-secret`, ... with a short detail object.
pub type Log = Box<dyn Fn(&str, &Value) + Send + Sync>;
/// Seconds since 1970.
pub type Clock = Box<dyn Fn() -> f64 + Send + Sync>;

fn no_such_gateway() -> Answer {
    (404, json!({"error": claims::NO_SUCH_GATEWAY}))
}

fn no_such_claim() -> Answer {
    (404, json!({"error": claims::NO_SUCH_CLAIM}))
}

fn error(status: u16, message: &str) -> Answer {
    (status, json!({"error": message}))
}

/// `str(value or '')` in the Python this was first written in: the text a
/// field's value reads as, empty for a missing or falsy one.
fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => String::new(),
        Some(Value::Bool(true)) => "True".into(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => {
            if n.as_f64() == Some(0.0) {
                String::new()
            } else {
                n.to_string()
            }
        }
        Some(Value::Array(a)) if a.is_empty() => String::new(),
        Some(Value::Object(o)) if o.is_empty() => String::new(),
        Some(v) => v.to_string(),
    }
}

/// A short word a gateway says about itself, clipped, or None.
fn word(value: Option<&Value>) -> Option<String> {
    let s: String = value?.as_str()?.trim().chars().take(64).collect();
    (!s.is_empty()).then_some(s)
}

fn short(claim_id: &str) -> String {
    claim_id.chars().take(4).collect()
}

/// A gateway's manager: the routes of spec/manager.yaml over a store and hooks.
pub struct Manager<S, H> {
    pub store: S,
    pub hooks: H,
    pub log: Log,
    pub clock: Clock,
}

impl<S: Store, H: Hooks> Manager<S, H> {
    /// A manager that logs nothing and reads the system clock.
    pub fn new(store: S, hooks: H) -> Self {
        Manager {
            store,
            hooks,
            log: Box::new(|_, _| {}),
            clock: Box::new(crate::now),
        }
    }

    pub fn with_log(mut self, log: impl Fn(&str, &Value) + Send + Sync + 'static) -> Self {
        self.log = Box::new(log);
        self
    }

    pub fn with_clock(mut self, clock: impl Fn() -> f64 + Send + Sync + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    fn note(&self, event: &str, detail: Value) {
        (self.log)(event, &detail);
    }

    /// One request to `/api/v1/gateway-ops/<path>`. A body that is not an
    /// object is read as an empty one. `Err` is a store's or hook's own
    /// failure, for the framework to answer 500.
    pub async fn handle(
        &self,
        path: &str,
        body: &Value,
        client_ip: Option<&str>,
    ) -> Result<Answer, BoxError> {
        let empty = Map::new();
        let body = body.as_object().unwrap_or(&empty);
        let answer = match path {
            "claim/register" => self.register(body).await,
            "claim/poll" => self.poll(body).await,
            "claim/hello" => self.hello(body).await,
            "adopt" => self.adopt(body, client_ip).await,
            "report" => self.report(body, client_ip).await,
            "wireguard/enroll" => self.enroll(body).await,
            p if GATEWAY_CALLS.contains(&p) => match self.proved(body).await {
                Ok(Ok(claim)) => self.hooks.gateway_call(p, &claim, body, client_ip).await,
                Ok(Err(refusal)) => Ok(refusal),
                Err(e) => Err(e),
            },
            _ => Ok(error(404, NOT_A_ROUTE)),
        };
        match answer {
            Ok(a) => Ok(a),
            Err(Fault::Refused(r)) => Ok(r.answer()),
            Err(Fault::Failed(e)) => Err(e),
        }
    }

    // ── claims ──────────────────────────────────────────────────────────────

    /// A gateway announcing itself. Unauthenticated by necessity, and
    /// idempotent: a gateway that reboots mid-install registers again.
    pub async fn register(&self, body: &Map<String, Value>) -> Result<Answer, Fault> {
        let cid = body
            .get("claimId")
            .and_then(Value::as_str)
            .and_then(claims::claim_id);
        let commitment = text(body.get("commitment")).trim().to_lowercase();
        let eui = body
            .get("eui")
            .and_then(Value::as_str)
            .and_then(claims::eui);
        let iccid = facts::iccid(&Value::String(text(body.get("simIccid")).trim().to_owned()));
        let Some(cid) = cid else {
            return Ok(error(400, "Malformed claim id."));
        };
        if !claims::COMMITMENT.is_match(&commitment) {
            return Ok(error(400, "Malformed commitment."));
        }
        let Some(eui) = eui else {
            return Ok(error(400, "Malformed gateway EUI."));
        };

        if let Some(existing) = self.store.claim(&cid).await? {
            // The first registrant wins: a different commitment is somebody
            // else presenting this id. One made from a scan has 24 digits of
            // it to compare.
            if !claims::same_commitment(&existing.commitment, &commitment) {
                self.note("claim.conflict", json!({"claim": short(&cid)}));
                return Ok(error(409, "That claim id is already in use."));
            }
            if existing.revoked {
                return Ok(error(409, REVOKED));
            }
            self.store.touch_claim(&cid, iccid.as_deref()).await?;
            return Ok((200, json!({"claimId": cid, "state": existing.state()})));
        }

        // A reflashed gateway leaves an older claim whose secret went with
        // the overlay: a second live door, closed once it has gone quiet.
        self.store.forget_quiet_claims(&eui, QUIET_CLAIM).await?;
        // The same secret under a new id is the same secret, and whoever had
        // the gateway before holds it.
        if self.store.revoked(&eui, &commitment).await? {
            return Ok(error(409, REVOKED));
        }
        let (board, serial, version) = (
            word(body.get("board")),
            word(body.get("serial")),
            word(body.get("version")),
        );
        self.store
            .add_claim(NewClaim {
                claim_id: &cid,
                commitment: &commitment,
                eui: &eui,
                source: "device",
                board: board.as_deref(),
                serial: serial.as_deref(),
                version: version.as_deref(),
                iccid: iccid.as_deref(),
            })
            .await?;
        self.note(
            "claim.registered",
            json!({"claim": short(&cid), "eui": eui}),
        );
        Ok((200, json!({"claimId": cid, "state": "pending"})))
    }

    /// The claim for an offline QR a person scanned, for a manager's own
    /// sign-in-gated route: the gateway never reached its manager, so the QR
    /// carries its EUI and the commitment's first 24 digits.
    pub async fn scanned(&self, qr: &Scanned) -> Result<Answer, BoxError> {
        match self.scan(qr).await {
            Ok(a) => Ok(a),
            Err(Fault::Refused(r)) => Ok(r.answer()),
            Err(Fault::Failed(e)) => Err(e),
        }
    }

    async fn scan(&self, qr: &Scanned) -> Result<Answer, Fault> {
        let (Some(eui), Some(prefix)) = (
            qr.eui.as_deref().filter(|s| !s.is_empty()),
            qr.prefix.as_deref().filter(|s| !s.is_empty()),
        ) else {
            return Ok(error(400, "That QR is not an offline one."));
        };
        if !qr.offline {
            return Ok(error(400, "That QR is not an offline one."));
        }
        if let Some(existing) = self.store.claim(&qr.claim_id).await? {
            return Ok((
                200,
                json!({"claimId": qr.claim_id, "state": existing.state()}),
            ));
        }
        if self.store.revoked(eui, prefix).await? {
            return Ok(error(
                409,
                "That claim was revoked. Have the gateway start a new one.",
            ));
        }
        self.store.forget_quiet_claims(eui, 0).await?;
        let commitment = claims::scan_commitment(prefix);
        self.store
            .add_claim(NewClaim {
                claim_id: &qr.claim_id,
                commitment: &commitment,
                eui,
                source: "scan",
                board: qr.board.as_deref(),
                serial: None,
                version: None,
                iccid: None,
            })
            .await?;
        Ok((200, json!({"claimId": qr.claim_id, "state": "pending"})))
    }

    /// A gateway asking whether it was adopted, and collecting its bundle
    /// once it was. The secret is the proof; one refusal for every way of
    /// getting it wrong.
    pub async fn poll(&self, body: &Map<String, Value>) -> Result<Answer, Fault> {
        let cid = body
            .get("claimId")
            .and_then(Value::as_str)
            .and_then(claims::claim_id);
        let Some(cid) = cid.filter(|_| !text(body.get("secret")).trim().is_empty()) else {
            return Ok(error(400, "Malformed poll."));
        };
        let Some(claim) = self.store.claim(&cid).await? else {
            return Ok(no_such_claim());
        };
        if !self.proves(&claim, body).await? {
            self.note("claim.bad-secret", json!({"claim": short(&cid)}));
            return Ok(no_such_claim());
        }
        if claim.revoked {
            return Ok(no_such_claim());
        }
        self.store.touch_claim(&cid, None).await?;
        if !claim.adopted {
            return Ok((200, json!({"state": "pending"})));
        }
        self.collect(&claim, Map::new()).await
    }

    /// The bundle of an adopted claim whose secret the caller proved, and
    /// `more` with it.
    pub async fn collect(&self, claim: &Claim, more: Map<String, Value>) -> Result<Answer, Fault> {
        if !claim.adopted {
            // Only a hook that answered without adopting gets here: a broker
            // password for a gateway nobody adopted must never be the result.
            self.note(
                "claim.not-adopted",
                json!({"claim": short(&claim.claim_id), "eui": claim.eui}),
            );
            return Ok(error(500, NOT_ADOPTED));
        }
        if !claim.current {
            return Ok(no_such_claim());
        }
        // Each collection mints a broker password, so past the retry window
        // the secret alone no longer buys one.
        if claims::collect_expired(claim.collected_at, (self.clock)()) {
            return Ok((
                409,
                json!({"error": "This gateway collected its bundle already.", "state": "collected"}),
            ));
        }
        let mut answer = self.hooks.bundle(claim).await?;
        self.store.collected(&claim.claim_id).await?;
        self.note(
            "claim.collected",
            json!({"claim": short(&claim.claim_id), "eui": claim.eui}),
        );
        answer.extend(more);
        answer.insert("state".into(), "adopted".into());
        Ok((200, Value::Object(answer)))
    }

    /// An app's signed hello from a gateway it found nearby: the claim id
    /// the gateway never broadcasts. Whether the app's person may see it is
    /// the caller's to check first.
    pub async fn hello(&self, body: &Map<String, Value>) -> Result<Answer, Fault> {
        let Some(eui) = body
            .get("eui")
            .and_then(Value::as_str)
            .and_then(claims::eui)
        else {
            return Ok(error(400, "Malformed gateway EUI."));
        };
        let Some(claim) = self.store.waiting_claim(&eui).await? else {
            return Ok(error(404, "No gateway is waiting with that EUI."));
        };
        // The hello's parts are text; anything else reads as missing.
        let part = |key: &str| body.get(key).and_then(Value::as_str).unwrap_or_default();
        if let Some((status, why)) = claims::verify_hello(
            &claim.commitment,
            &eui,
            part("nonce"),
            &part("certSha256").to_lowercase(),
            &part("sig").to_lowercase(),
            (self.clock)(),
        ) {
            return Ok(error(status, why));
        }
        Ok((
            200,
            json!({"verified": true, "claimId": claim.claim_id, "state": claim.state()}),
        ))
    }

    /// A gateway spending a code a person made on its own claim: what a
    /// scan does, with the code standing in for the person. The answer is
    /// the bundle claim/poll hands over, plus the gateway's labels, and the
    /// same request gets it again inside the retry window.
    pub async fn adopt(
        &self,
        body: &Map<String, Value>,
        client_ip: Option<&str>,
    ) -> Result<Answer, Fault> {
        let Some(eui) = body
            .get("eui")
            .and_then(Value::as_str)
            .and_then(claims::eui)
        else {
            return Ok(error(400, "eui must be a 16-character EUI."));
        };
        let cid = body
            .get("claimId")
            .and_then(Value::as_str)
            .and_then(claims::claim_id);
        let Some(cid) = cid.filter(|_| !text(body.get("secret")).trim().is_empty()) else {
            return Ok(error(400, NO_CLAIM_FOR_CODE));
        };
        let code = text(body.get("code")).trim().to_uppercase();
        if code.is_empty() {
            return Ok(error(400, "A code is required."));
        }
        let own = match claims::labels(body.get("labels").unwrap_or(&Value::Null)) {
            Ok(own) => own,
            Err(why) => return Ok(error(400, &why)),
        };
        // One answer for every way of not being this gateway's live claim;
        // none of them spends the code.
        let claim = match self.store.claim(&cid).await? {
            Some(c)
                if c.eui == eui
                    && !c.revoked
                    && (c.adopted || !c.expired)
                    && self.proves(&c, body).await? =>
            {
                Some(c)
            }
            _ => None,
        };
        let Some(claim) = claim else {
            self.note("adopt.no-claim", json!({"eui": eui}));
            return Ok(no_such_claim());
        };
        let name: String = text(body.get("name")).trim().chars().take(64).collect();
        let name = (!name.is_empty()).then_some(name);
        let labels = self
            .hooks
            .adopt_by_code(&code, &claim, name.as_deref(), &own, client_ip)
            .await?;
        let Some(adopted) = self.store.claim(&cid).await? else {
            self.note(
                "claim.not-adopted",
                json!({"claim": short(&cid), "eui": eui}),
            );
            return Ok(error(500, NOT_ADOPTED));
        };
        let mut more = Map::new();
        more.insert("labels".into(), labels);
        self.collect(&adopted, more).await
    }

    // ── an adopted gateway ──────────────────────────────────────────────────

    /// Whether the body's secret is this claim's. The first proof of a claim
    /// made from a scan completes its commitment, wherever the gateway comes
    /// with it first: one adopted with a carried bundle never polls.
    async fn proves(&self, claim: &Claim, body: &Map<String, Value>) -> Result<bool, Fault> {
        let proof = claims::prove(
            body.get("secret").and_then(Value::as_str),
            &claim.commitment,
            claim.source == "scan",
        );
        if let Some(full) = &proof.upgrade {
            self.store.set_commitment(&claim.claim_id, full).await?;
        }
        Ok(proof.ok)
    }

    /// The adopted claim whose secret the caller holds, or the refusal.
    ///
    /// One answer for no such claim, a wrong secret, not adopted and no
    /// longer current: each other shape would tell somebody holding a
    /// photographed QR which one they got wrong. Expiry is not checked; an
    /// adopted claim is the record of that adoption.
    pub async fn proved(&self, body: &Map<String, Value>) -> Result<Result<Claim, Answer>, Fault> {
        let cid = body
            .get("claimId")
            .and_then(Value::as_str)
            .and_then(claims::claim_id);
        let Some(cid) = cid.filter(|_| !text(body.get("secret")).trim().is_empty()) else {
            return Ok(Err(error(400, "Malformed report.")));
        };
        let claim = match self.store.claim(&cid).await? {
            Some(c) if c.adopted && self.proves(&c, body).await? => c,
            Some(_) => {
                self.note("claim.bad-secret", json!({"claim": short(&cid)}));
                return Ok(Err(no_such_gateway()));
            }
            None => return Ok(Err(no_such_gateway())),
        };
        if !claim.current {
            return Ok(Err(no_such_gateway()));
        }
        Ok(Ok(claim))
    }

    /// A gateway stating facts about itself.
    ///
    /// It may state facts; it never states who owns it, what it is called
    /// or where a person is sent to reach it, and it reports readings, not
    /// its backhaul: [`facts::derive_backhaul`] draws that conclusion here.
    pub async fn report(
        &self,
        body: &Map<String, Value>,
        client_ip: Option<&str>,
    ) -> Result<Answer, Fault> {
        let claim = match self.proved(body).await? {
            Ok(c) => c,
            Err(refusal) => return Ok(refusal),
        };
        let Some(gateway) = self.store.gateway(&claim.eui).await? else {
            // Adopted with nothing to report against: a report must not make
            // a gateway with no owner.
            return Ok(no_such_gateway());
        };
        let raw = body
            .get("facts")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let cleaned = facts::clean(&Value::Object(raw.clone()));
        let backhaul =
            facts::derive_backhaul(&cleaned, gateway.get("backhaul").and_then(Value::as_str));
        let extra = self
            .hooks
            .report(
                &claim,
                &gateway,
                &cleaned,
                &raw,
                backhaul.as_deref(),
                client_ip,
            )
            .await?;
        self.store.touch_claim(&claim.claim_id, None).await?;
        let mut answer = Map::new();
        answer.insert("state".into(), "adopted".into());
        answer.insert("eui".into(), claim.eui.clone().into());
        answer.insert("backhaul".into(), backhaul.map_or(Value::Null, Value::from));
        for (k, v) in extra {
            if !v.is_null() {
                answer.insert(k, v);
            }
        }
        Ok((200, Value::Object(answer)))
    }

    /// A gateway enrolling its tunnel key.
    pub async fn enroll(&self, body: &Map<String, Value>) -> Result<Answer, Fault> {
        let claim = match self.proved(body).await? {
            Ok(c) => c,
            Err(refusal) => return Ok(refusal),
        };
        if self.store.gateway(&claim.eui).await?.is_none() {
            return Ok(no_such_gateway());
        }
        let key = text(body.get("publicKey")).trim().to_owned();
        if !values::WIREGUARD_KEY.is_match(&key) {
            return Ok(error(400, "That is not a WireGuard public key."));
        }
        Ok((200, Value::Object(self.hooks.enroll(&claim, &key).await?)))
    }
}
