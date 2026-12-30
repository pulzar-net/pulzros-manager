//! The conformance vectors in conformance/, through the Rust API.
//!
//! tests/test_conformance.py runs the same files through the Python package.
//! The vectors were made by 0.2.4, the last release written in Python, so
//! both are held to what managers already did.

use std::path::PathBuf;

use pulzros_manager::{claims, console_api, facts, holds, lan, mgmt, tokens, wireguard};
use serde_json::{Map, Value, json};

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance")
        .join(format!("{name}.json"));
    serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
    )
    .expect("vectors are JSON")
}

fn cases(doc: &Value) -> impl Iterator<Item = (usize, &str, &Value, &Value)> {
    doc["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .enumerate()
        .map(|(i, c)| (i, c["fn"].as_str().expect("fn"), &c["args"], c))
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v} is not a string"))
}

fn opt(v: &Value) -> Option<&str> {
    v.as_str()
}

/// A case's expected value, or its (message, status) refusal.
fn outcome(case: &Value) -> Result<&Value, (String, u64)> {
    match case.get("error") {
        Some(Value::Array(e)) => Err((s(&e[0]).to_owned(), e[1].as_u64().expect("status"))),
        Some(_) => Err((String::new(), 0)),
        None => Ok(&case["expect"]),
    }
}

#[test]
fn tokens() {
    let doc = load("tokens");
    let seed: [u8; 32] = hex::decode(s(&doc["seed"])).unwrap().try_into().unwrap();
    let signer = tokens::Signer::from_seed(&seed);
    assert_eq!(signer.public_pem(), s(&doc["publicPem"]));
    for (i, f, a, case) in cases(&doc) {
        let got: Result<Value, tokens::TokenError> = match f {
            "sign_in" => {
                let options = tokens::SignInOptions {
                    terminal_request: opt(&a["terminal_request"]),
                    shell: a["shell"].as_bool().unwrap_or(false),
                };
                signer
                    .sign_in(
                        s(&a["gateway"]),
                        s(&a["subject"]),
                        a["ttl"].as_i64().unwrap(),
                        a["now"].as_f64().unwrap(),
                        &options,
                    )
                    .map(Value::String)
            }
            "bundle" => signer
                .bundle(&a["bundle"])
                .map(|(b, sig)| json!({"bundle": b, "signature": sig})),
            "challenge" => signer
                .challenge(s(&a["challenge"]), a["now"].as_f64().unwrap())
                .map(Value::String),
            "verify" => Ok(
                tokens::verify(&signer.public_pem(), s(&a["token"]), s(&a["typ"]))
                    .map(Value::Object)
                    .unwrap_or(Value::Null),
            ),
            other => panic!("unknown fn {other}"),
        };
        match (outcome(case), got) {
            (Ok(want), Ok(got)) => assert_eq!(&got, want, "case {i} ({f})"),
            (Err(want), Err(got)) => {
                assert_eq!((got.message, u64::from(got.status)), want, "case {i} ({f})")
            }
            (want, got) => panic!("case {i} ({f}): wanted {want:?}, got {got:?}"),
        }
    }
}

#[test]
fn claims() {
    let doc = load("claims");
    for (i, f, a, case) in cases(&doc) {
        let want = outcome(case).expect("no refusals here");
        let got = match f {
            // A value that is not text is the Python wrapper's to refuse.
            "claim_id" | "eui" if !a["value"].is_string() => {
                assert!(want.is_null(), "case {i}");
                continue;
            }
            "claim_id" => json!(claims::claim_id(s(&a["value"]))),
            "eui" => json!(claims::eui(s(&a["value"]))),
            "commitment" => json!(claims::commitment(s(&a["secret"]))),
            "scan_commitment" => json!(claims::scan_commitment(s(&a["prefix"]))),
            "prove" => {
                let p = claims::prove(
                    opt(&a["secret"]),
                    s(&a["stored"]),
                    a["allowPrefix"].as_bool().unwrap(),
                );
                json!({"ok": p.ok, "upgrade": p.upgrade})
            }
            "state" => json!(claims::state(
                a["adopted"].as_bool().unwrap(),
                a["collected"].as_bool().unwrap()
            )),
            "hardware_key" if !a["serial"].is_string() => {
                assert!(want.is_null(), "case {i}");
                continue;
            }
            "hardware_key" => json!(claims::hardware_key(s(&a["serial"]))),
            "may_spend" => json!(claims::may_spend(
                &claims::Code {
                    uses: a["uses"].as_u64().unwrap() as u32,
                    max_uses: a["maxUses"].as_u64().unwrap() as u32,
                    expires_at: a["expiresAt"].as_f64().unwrap(),
                    revoked: a["revoked"].as_bool().unwrap(),
                },
                a["again"].as_bool().unwrap(),
                a["now"].as_f64().unwrap(),
            )),
            "collect_expired" => json!(claims::collect_expired(
                a["collectedAt"].as_f64(),
                a["now"].as_f64().unwrap()
            )),
            "qr" => json!(claims::qr(s(&a["manager"]), s(&a["cid"]))),
            "offline_qr" => json!(claims::offline_qr(
                s(&a["manager"]),
                s(&a["cid"]),
                s(&a["eui"]),
                s(&a["stored"]),
                s(&a["board"])
            )),
            "parse_qr" if !a["text"].is_string() => {
                assert!(want.is_null(), "case {i}");
                continue;
            }
            "parse_qr" => match claims::parse_qr(s(&a["text"])) {
                Some(q) => json!({
                    "manager": q.manager, "claim_id": q.claim_id, "offline": q.offline,
                    "eui": q.eui, "prefix": q.prefix, "board": q.board,
                }),
                None => Value::Null,
            },
            "hello_message" => {
                json!(hex::encode(claims::hello_message(
                    s(&a["eui"]),
                    s(&a["nonce"]),
                    s(&a["certSha256"])
                )))
            }
            "sign_hello" => json!(claims::sign_hello(
                s(&a["stored"]),
                s(&a["eui"]),
                s(&a["nonce"]),
                s(&a["certSha256"])
            )),
            "verify_hello" => json!(claims::verify_hello(
                s(&a["stored"]),
                s(&a["eui"]),
                s(&a["nonce"]),
                s(&a["certSha256"]),
                s(&a["sig"]),
                a["now"].as_f64().unwrap()
            )),
            other => panic!("unknown fn {other}"),
        };
        assert_eq!(&got, want, "case {i} ({f}): {a}");
    }
}

#[test]
fn mgmt() {
    let doc = load("mgmt");
    for (i, f, a, case) in cases(&doc) {
        // A request case has no payload: it makes one.
        let payload = opt(&a["payload"]).unwrap_or_default().as_bytes();
        match f {
            "parse_push" => {
                let got = mgmt::parse_push(s(&a["topic"]), payload)
                    .map(|p| serde_json::to_value(p).unwrap());
                assert_eq!(
                    &got.unwrap_or(Value::Null),
                    outcome(case).unwrap(),
                    "case {i}"
                );
            }
            "parse_state" => {
                let got =
                    mgmt::parse_state(s(&a["topic"]), payload).map(|(eui, st)| json!([eui, st]));
                assert_eq!(
                    &got.unwrap_or(Value::Null),
                    outcome(case).unwrap(),
                    "case {i}"
                );
            }
            "request" => {
                let args: Map<String, Value> = a["args"].as_object().cloned().unwrap_or_default();
                match (mgmt::request(s(&a["op"]), &args), outcome(case)) {
                    (Ok(mut d), Ok(want)) => {
                        assert_eq!(
                            d.remove("id").and_then(|v| v.as_str().map(str::len)),
                            Some(32)
                        );
                        assert_eq!(&Value::Object(d), want, "case {i}");
                    }
                    (Err(e), Err((want, _))) => assert_eq!(e, want, "case {i}"),
                    (got, want) => panic!("case {i}: wanted {want:?}, got {got:?}"),
                }
            }
            other => panic!("unknown fn {other}"),
        }
    }
}

#[test]
fn console() {
    let doc = load("console");
    for (i, f, a, case) in cases(&doc) {
        let got = match f {
            "session_headers" => {
                let h = console_api::session_headers(s(&a["cookie"]), opt(&a["csrf"]));
                Value::Object(
                    h.into_iter()
                        .map(|(k, v)| (k.to_owned(), Value::String(v)))
                        .collect(),
                )
            }
            "redacted" => Value::Object(console_api::redacted(&a["body"])),
            other => panic!("unknown fn {other}"),
        };
        assert_eq!(&got, outcome(case).unwrap(), "case {i} ({f})");
    }
}

#[test]
fn lan() {
    let doc = load("lan");
    for (i, _, a, case) in cases(&doc) {
        let (summary, clients) = lan::lan(&a["report"], a["at"].as_f64().unwrap());
        assert_eq!(
            &json!([summary, clients]),
            outcome(case).unwrap(),
            "case {i}"
        );
    }
}

#[test]
fn wireguard() {
    let doc = load("wireguard");
    for (i, _, a, case) in cases(&doc) {
        let peers: Vec<wireguard::Peer> = serde_json::from_value(a["peers"].clone()).unwrap();
        assert_eq!(
            &json!(wireguard::version(&peers)),
            outcome(case).unwrap(),
            "case {i}"
        );
    }
}

#[test]
fn facts() {
    let doc = load("facts");
    for (i, f, a, case) in cases(&doc) {
        let got = facts::by_name(f, a).unwrap_or_else(|| panic!("unknown fn {f}"));
        assert_eq!(&got, outcome(case).unwrap(), "case {i} ({f})");
    }
}

// ── manager ─────────────────────────────────────────────────────────────────

/// The store and hooks conformance/manager.json scripts, over one world.
mod sim {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use pulzros_manager::manager::{Answer, Claim, Fault, Hooks, NewClaim, Refusal, Store};
    use serde_json::{Map, Value, json};

    pub struct World {
        pub now: f64,
        pub claims: Vec<Map<String, Value>>,
        pub gateways: Map<String, Value>,
        pub codes: Map<String, Value>,
        pub spent: HashMap<String, String>,
        pub events: Vec<Value>,
    }

    pub type Shared = Arc<Mutex<World>>;

    fn defaults() -> Map<String, Value> {
        json!({"adopted": false, "collected_at": null, "revoked": false, "current": false,
               "source": "device", "expired": false, "seen": null})
        .as_object()
        .unwrap()
        .clone()
    }

    fn flag(r: &Map<String, Value>, k: &str) -> bool {
        r.get(k).and_then(Value::as_bool).unwrap_or(false)
    }

    fn text(r: &Map<String, Value>, k: &str) -> String {
        r[k].as_str().unwrap().to_owned()
    }

    fn opt(v: Option<&str>) -> Value {
        v.map_or(Value::Null, Value::from)
    }

    impl World {
        pub fn new(case: &Value) -> Self {
            let claims = case["claims"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    let mut r = defaults();
                    r.extend(c.as_object().unwrap().clone());
                    r
                })
                .collect();
            World {
                now: case["now"].as_f64().unwrap(),
                claims,
                gateways: case["gateways"].as_object().unwrap().clone(),
                codes: case["codes"].as_object().unwrap().clone(),
                spent: HashMap::new(),
                events: Vec::new(),
            }
        }

        pub fn find(&mut self, cid: &str) -> Option<&mut Map<String, Value>> {
            self.claims.iter_mut().find(|r| r["claim_id"] == cid)
        }

        /// A person adopts the claim.
        pub fn adopt(&mut self, cid: &str, name: Option<&str>) {
            let Some(eui) = self
                .claims
                .iter()
                .find(|r| r["claim_id"] == cid && !flag(r, "revoked"))
                .map(|r| text(r, "eui"))
            else {
                return;
            };
            for o in &mut self.claims {
                if o["eui"] == eui.as_str()
                    && o["claim_id"] != cid
                    && !flag(o, "revoked")
                    && flag(o, "adopted")
                {
                    o.insert("revoked".into(), true.into());
                    o.insert("current".into(), false.into());
                }
            }
            let r = self.find(cid).unwrap();
            r.insert("adopted".into(), true.into());
            r.insert("current".into(), true.into());
            if let Some(name) = name {
                r.insert("name".into(), name.into());
            }
        }
    }

    fn claim_of(r: &Map<String, Value>) -> Claim {
        Claim {
            claim_id: text(r, "claim_id"),
            eui: text(r, "eui"),
            commitment: text(r, "commitment"),
            adopted: flag(r, "adopted"),
            collected_at: r.get("collected_at").and_then(Value::as_f64),
            revoked: flag(r, "revoked"),
            current: flag(r, "current"),
            source: text(r, "source"),
            expired: flag(r, "expired"),
        }
    }

    pub struct SimStore(pub Shared);
    pub struct SimHooks(pub Shared);

    impl Store for SimStore {
        async fn claim(&self, claim_id: &str) -> Result<Option<Claim>, Fault> {
            Ok(self.0.lock().unwrap().find(claim_id).map(|r| claim_of(r)))
        }

        async fn add_claim(&self, c: NewClaim<'_>) -> Result<(), Fault> {
            let mut w = self.0.lock().unwrap();
            let seen = if c.source == "device" {
                json!(w.now)
            } else {
                Value::Null
            };
            let mut r = defaults();
            r.extend(
                json!({"claim_id": c.claim_id, "commitment": c.commitment, "eui": c.eui,
                       "source": c.source, "seen": seen, "board": opt(c.board),
                       "serial": opt(c.serial), "version": opt(c.version), "iccid": opt(c.iccid)})
                .as_object()
                .unwrap()
                .clone(),
            );
            w.claims.push(r);
            Ok(())
        }

        async fn touch_claim(&self, claim_id: &str, iccid: Option<&str>) -> Result<(), Fault> {
            let mut w = self.0.lock().unwrap();
            let now = w.now;
            let r = w.find(claim_id).unwrap();
            r.insert("seen".into(), json!(now));
            if let Some(iccid) = iccid {
                r.insert("iccid".into(), iccid.into());
            }
            Ok(())
        }

        async fn forget_quiet_claims(&self, eui: &str, quiet_seconds: u64) -> Result<(), Fault> {
            let mut w = self.0.lock().unwrap();
            let before = w.now - quiet_seconds as f64;
            w.claims.retain(|r| {
                !(r["eui"] == eui
                    && !flag(r, "adopted")
                    && r["seen"].as_f64().is_none_or(|seen| seen < before))
            });
            Ok(())
        }

        async fn revoked(&self, eui: &str, commitment_prefix: &str) -> Result<bool, Fault> {
            Ok(self.0.lock().unwrap().claims.iter().any(|r| {
                r["eui"] == eui
                    && flag(r, "revoked")
                    && text(r, "commitment").starts_with(commitment_prefix)
            }))
        }

        async fn set_commitment(&self, claim_id: &str, commitment: &str) -> Result<(), Fault> {
            let mut w = self.0.lock().unwrap();
            w.find(claim_id)
                .unwrap()
                .insert("commitment".into(), commitment.into());
            Ok(())
        }

        async fn collected(&self, claim_id: &str) -> Result<(), Fault> {
            let mut w = self.0.lock().unwrap();
            let now = w.now;
            let r = w.find(claim_id).unwrap();
            if r["collected_at"].is_null() {
                r.insert("collected_at".into(), json!(now));
            }
            Ok(())
        }

        async fn waiting_claim(&self, eui: &str) -> Result<Option<Claim>, Fault> {
            let w = self.0.lock().unwrap();
            Ok(w.claims
                .iter()
                .rev()
                .find(|r| r["eui"] == eui && !flag(r, "revoked") && !flag(r, "expired"))
                .map(claim_of))
        }

        async fn gateway(&self, eui: &str) -> Result<Option<Map<String, Value>>, Fault> {
            let w = self.0.lock().unwrap();
            Ok(w.gateways.get(eui).and_then(Value::as_object).cloned())
        }
    }

    const BAD_CODE: &str = "That adoption code is not valid.";

    impl Hooks for SimHooks {
        async fn bundle(&self, claim: &Claim) -> Result<Map<String, Value>, Fault> {
            Ok(
                json!({"eui": claim.eui, "org": "Example", "mqtt": {"username": claim.eui}})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
        }

        async fn adopt_by_code(
            &self,
            code: &str,
            claim: &Claim,
            name: Option<&str>,
            labels: &Map<String, Value>,
            _client_ip: Option<&str>,
        ) -> Result<Value, Fault> {
            if code == "FORGETFUL" {
                return Ok(json!({}));
            }
            let mut w = self.0.lock().unwrap();
            let spent = w.spent.get(code).cloned();
            let Some(granted) = w.codes.get(code).and_then(Value::as_object).cloned() else {
                return Err(Refusal::new(BAD_CODE, 403).into());
            };
            if spent.as_deref().is_some_and(|c| c != claim.claim_id) {
                return Err(Refusal::new(BAD_CODE, 403).into());
            }
            if claim.adopted && spent.is_none() {
                return Err(Refusal::new(BAD_CODE, 403).into());
            }
            if spent.is_none() {
                w.spent.insert(code.to_owned(), claim.claim_id.clone());
                w.adopt(&claim.claim_id, name);
            }
            let mut out = labels.clone();
            out.extend(granted);
            Ok(Value::Object(out))
        }

        async fn report(
            &self,
            _claim: &Claim,
            _gateway: &Map<String, Value>,
            cleaned: &Map<String, Value>,
            _raw: &Map<String, Value>,
            _backhaul: Option<&str>,
            _client_ip: Option<&str>,
        ) -> Result<Map<String, Value>, Fault> {
            Ok(
                json!({"wifiNetworks": "0123456789abcdef", "network": null, "cleaned": cleaned})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
        }

        async fn enroll(
            &self,
            _claim: &Claim,
            public_key: &str,
        ) -> Result<Map<String, Value>, Fault> {
            Ok(json!({"address": "10.99.0.2/32", "publicKey": public_key})
                .as_object()
                .unwrap()
                .clone())
        }

        async fn gateway_call(
            &self,
            route: &str,
            _claim: &Claim,
            _body: &Map<String, Value>,
            client_ip: Option<&str>,
        ) -> Result<Answer, Fault> {
            match route {
                "radios" => Ok((200, json!({"route": route, "ip": client_ip}))),
                "lock" => Err(Refusal::new("No lock here.", 409)
                    .with("why", "test")
                    .into()),
                _ => Err(Refusal::new("This manager does not offer that.", 404).into()),
            }
        }
    }
}

/// Runs a future that never waits (the scripted store and hooks answer at once).
fn now_or_never<F: std::future::Future>(f: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the scripted store never waits"),
    }
}

/// Equal, a number to any number of the same value.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

#[test]
fn manager() {
    use std::sync::{Arc, Mutex};

    use pulzros_manager::manager::Manager;
    use sim::{SimHooks, SimStore, World};

    let doc = load("manager");
    for case in doc["cases"].as_array().expect("cases") {
        let name = s(&case["name"]);
        let world = Arc::new(Mutex::new(World::new(case)));
        let (clock, log) = (world.clone(), world.clone());
        let m = Manager::new(SimStore(world.clone()), SimHooks(world.clone()))
            .with_clock(move || clock.lock().unwrap().now)
            .with_log(move |event, detail| {
                log.lock().unwrap().events.push(json!([event, detail]));
            });
        for (i, step) in case["steps"].as_array().expect("steps").iter().enumerate() {
            if let Some(cid) = step.get("adopt") {
                world.lock().unwrap().adopt(s(cid), None);
                continue;
            }
            if let Some(seconds) = step.get("advance").and_then(Value::as_f64) {
                world.lock().unwrap().now += seconds;
            }
            let got = if let Some(qr) = step.get("scan") {
                let qr = claims::Scanned {
                    manager: "https://manager.example".into(),
                    claim_id: s(&qr["claim_id"]).into(),
                    offline: qr["offline"].as_bool().expect("offline"),
                    eui: opt(&qr["eui"]).map(Into::into),
                    prefix: opt(&qr["prefix"]).map(Into::into),
                    board: opt(&qr["board"]).map(Into::into),
                };
                now_or_never(m.scanned(&qr))
            } else {
                now_or_never(m.handle(s(&step["path"]), &step["body"], opt(&step["ip"])))
            }
            .expect("the scripted store never fails");
            let want = &step["expect"];
            assert_eq!(json!([got.0, got.1]), *want, "{name}: step {i}");
        }
        let w = world.lock().unwrap();
        for (cid, fields) in case["claimsAfter"].as_object().expect("claimsAfter") {
            let found = w.claims.iter().find(|r| r["claim_id"] == cid.as_str());
            match fields {
                Value::Null => assert!(found.is_none(), "{name}: {cid} should be gone"),
                Value::Object(fields) => {
                    let found = found.unwrap_or_else(|| panic!("{name}: no {cid}"));
                    for (k, v) in fields {
                        let got = found.get(k).unwrap_or(&Value::Null);
                        assert!(same(got, v), "{name}: {cid}.{k} is {got}, not {v}");
                    }
                }
                other => panic!("{name}: {other}"),
            }
        }
        assert_eq!(
            Value::Array(w.events.clone()),
            case["events"],
            "{name}: events"
        );
    }
}

#[test]
fn holding() {
    let doc = load("holds");
    for (i, f, a, case) in cases(&doc) {
        let got = match f {
            "path" => json!(holds::path(s(&a["serial"]))),
            "outcome" => {
                let status = a["status"].as_u64().unwrap() as u16;
                match holds::outcome(status, s(&a["body"]).as_bytes()) {
                    Ok(held) => json!({ "held": held }),
                    Err(e) => json!({ "reason": e.reason, "message": e.message }),
                }
            }
            _ => panic!("{f}"),
        };
        assert_eq!(&got, &case["expect"], "case {i}");
    }
}
