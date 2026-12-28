//! The conformance vectors in conformance/, through the Rust API.
//!
//! tests/test_conformance.py runs the same files through the Python package.
//! The vectors were made by 0.2.4, the last release written in Python, so
//! both are held to what managers already did.

use std::path::PathBuf;

use pulzros_manager::{claims, console_api, lan, mgmt, seal, tokens, wireguard};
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
        let payload = s(&a["payload"]).as_bytes();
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
fn sealing() {
    let doc = load("seal");
    let sealer = seal::Sealer::new(s(&doc["key"])).unwrap();
    for (i, f, a, case) in cases(&doc) {
        let got = match f {
            "open" => sealer.open(opt(&a["sealed"])).map(|v| json!(v)),
            "open_for" => sealer
                .open_for(opt(&a["sealed"]), s(&a["record"]))
                .map(|v| json!(v)),
            "fingerprint" => Ok(json!(seal::fingerprint(s(&a["plaintext"])))),
            other => panic!("unknown fn {other}"),
        };
        match (outcome(case), got) {
            (Ok(want), Ok(got)) => assert_eq!(&got, want, "case {i} ({f})"),
            (Err(_), Err(_)) => {}
            (want, got) => panic!("case {i} ({f}): wanted {want:?}, got {got:?}"),
        }
    }
}
