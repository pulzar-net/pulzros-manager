//! `pulzros_manager._core`: the Rust core, as the Python package calls it.
//!
//! Deliberately thin. Documents cross as JSON text, so a Python dict and a
//! Rust value are read by the same code; the Python modules keep the names
//! and shapes callers import, and turn `Refused` into their own exceptions.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;
use pulzros_manager::{
    claims, console_api, console_ca, lan, mgmt, seal, ssh_keys, sshca, tokens, wireguard,
};
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use serde_json::Value;

create_exception!(
    _core,
    Refused,
    PyValueError,
    "A request the core refuses: args are (message, status)."
);
create_exception!(
    _core,
    InvalidSignature,
    PyException,
    "A signature that does not verify."
);

fn refused(message: impl Into<String>, status: u16) -> PyErr {
    Refused::new_err((message.into(), status))
}

fn parse(text: &str) -> PyResult<Value> {
    serde_json::from_str(text).map_err(|e| PyValueError::new_err(format!("not JSON: {e}")))
}

fn dump<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("serializable")
}

fn bytes(v: Vec<u8>) -> Cow<'static, [u8]> {
    Cow::Owned(v)
}

fn nets(list: Vec<String>) -> PyResult<Vec<IpNet>> {
    list.iter()
        .map(|s| {
            let s = s.trim();
            if s.contains('/') {
                s.parse::<IpNet>().map(|n| n.trunc()).ok()
            } else {
                s.parse::<IpAddr>().ok().map(IpNet::from)
            }
            .ok_or_else(|| PyValueError::new_err(format!("{s:?} is not a network")))
        })
        .collect()
}

fn addrs(list: Vec<String>) -> PyResult<Vec<IpAddr>> {
    list.iter()
        .map(|s| {
            wireguard::bare_address(s)
                .ok_or_else(|| PyValueError::new_err(format!("{s:?} is not an address")))
        })
        .collect()
}

// ── claims ──────────────────────────────────────────────────────────────────

#[pyfunction]
fn claims_claim_id(value: &str) -> Option<String> {
    claims::claim_id(value)
}

#[pyfunction]
fn claims_eui(value: &str) -> Option<String> {
    claims::eui(value)
}

#[pyfunction]
fn claims_commitment(secret: &str) -> String {
    claims::commitment(secret)
}

#[pyfunction]
fn claims_new_claim() -> (String, String, String) {
    claims::new_claim()
}

#[pyfunction]
fn claims_from_scan(stored: &str) -> bool {
    claims::from_scan(stored)
}

#[pyfunction]
fn claims_scan_commitment(prefix: &str) -> String {
    claims::scan_commitment(prefix)
}

#[pyfunction]
#[pyo3(signature = (secret, stored, allow_prefix=false))]
fn claims_prove(secret: Option<&str>, stored: &str, allow_prefix: bool) -> (bool, Option<String>) {
    let p = claims::prove(secret, stored, allow_prefix);
    (p.ok, p.upgrade)
}

#[pyfunction]
fn claims_state(adopted: bool, collected: bool) -> &'static str {
    claims::state(adopted, collected)
}

#[pyfunction]
fn claims_collect_expired(collected_at: Option<f64>, now: f64) -> bool {
    claims::collect_expired(collected_at, now)
}

#[pyfunction]
fn claims_qr(manager: &str, cid: &str) -> String {
    claims::qr(manager, cid)
}

#[pyfunction]
fn claims_offline_qr(manager: &str, cid: &str, eui: &str, stored: &str, board: &str) -> String {
    claims::offline_qr(manager, cid, eui, stored, board)
}

type ScannedTuple = (
    String,
    String,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
);

#[pyfunction]
fn claims_parse_qr(text: &str) -> Option<ScannedTuple> {
    claims::parse_qr(text).map(|s| (s.manager, s.claim_id, s.offline, s.eui, s.prefix, s.board))
}

#[pyfunction]
fn claims_hello_message(eui: &str, nonce: &str, cert_sha256: &str) -> Cow<'static, [u8]> {
    bytes(claims::hello_message(eui, nonce, cert_sha256))
}

#[pyfunction]
fn claims_sign_hello(stored: &str, eui: &str, nonce: &str, cert_sha256: &str) -> String {
    claims::sign_hello(stored, eui, nonce, cert_sha256)
}

#[pyfunction]
fn claims_verify_hello(
    stored: &str,
    eui: &str,
    nonce: &str,
    cert_sha256: &str,
    sig: &str,
    now: f64,
) -> Option<(u16, &'static str)> {
    claims::verify_hello(stored, eui, nonce, cert_sha256, sig, now)
}

// ── tokens ──────────────────────────────────────────────────────────────────

fn token_err(e: tokens::TokenError) -> PyErr {
    refused(e.message, e.status)
}

/// A manager's Ed25519 recovery key.
#[pyclass(frozen, module = "pulzros_manager._core")]
struct SigningKey(tokens::Signer);

/// The public half of an Ed25519 key.
#[pyclass(frozen, module = "pulzros_manager._core")]
struct VerifyingKey(tokens::VerifyingKey);

#[pymethods]
impl SigningKey {
    #[staticmethod]
    fn generate() -> Self {
        Self(tokens::Signer::generate())
    }

    #[staticmethod]
    fn from_pem(pem: &str) -> PyResult<Self> {
        tokens::Signer::from_pem(pem).map(Self).map_err(token_err)
    }

    fn private_pem(&self) -> Cow<'static, [u8]> {
        bytes(self.0.private_pem().into_bytes())
    }

    fn public_pem(&self) -> String {
        self.0.public_pem()
    }

    fn public_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    fn sign(&self, data: &[u8]) -> Cow<'static, [u8]> {
        bytes(self.0.sign_raw(data).to_vec())
    }

    #[pyo3(signature = (gateway, subject, ttl, now, terminal_request=None, shell=false))]
    fn sign_in(
        &self,
        gateway: &str,
        subject: &str,
        ttl: i64,
        now: f64,
        terminal_request: Option<&str>,
        shell: bool,
    ) -> PyResult<String> {
        let options = tokens::SignInOptions {
            terminal_request,
            shell,
        };
        self.0
            .sign_in(gateway, subject, ttl, now, &options)
            .map_err(token_err)
    }

    fn bundle(&self, bundle_json: &str) -> PyResult<(String, String)> {
        self.0.bundle(&parse(bundle_json)?).map_err(token_err)
    }

    fn challenge(&self, challenge: &str, now: f64) -> PyResult<String> {
        self.0.challenge(challenge, now).map_err(token_err)
    }
}

#[pymethods]
impl VerifyingKey {
    #[staticmethod]
    fn from_pem(pem: &str) -> PyResult<Self> {
        tokens::public_key(pem).map(Self).map_err(token_err)
    }

    /// Raises InvalidSignature unless `signature` is this key's over `data`.
    fn verify(&self, signature: &[u8], data: &[u8]) -> PyResult<()> {
        if tokens::verify_raw(&self.0, signature, data) {
            Ok(())
        } else {
            Err(InvalidSignature::new_err("The signature does not verify."))
        }
    }
}

#[pyfunction]
fn tokens_verify(pem: &str, token: &str, typ: &str) -> Option<String> {
    tokens::verify(pem, token, typ).map(|m| dump(&Value::Object(m)))
}

// ── the SSH CA ──────────────────────────────────────────────────────────────

fn ca_err(e: sshca::CaError) -> PyErr {
    refused(e.message, e.status)
}

/// The SSH user CA's Ed25519 key.
#[pyclass(frozen, module = "pulzros_manager._core")]
struct SshCa(sshca::Ca);

#[pymethods]
impl SshCa {
    #[staticmethod]
    fn from_openssh(data: &[u8]) -> PyResult<Self> {
        sshca::Ca::from_openssh(data).map(Self).map_err(ca_err)
    }

    #[staticmethod]
    fn generate() -> Self {
        Self(sshca::Ca::generate())
    }

    fn to_openssh(&self) -> String {
        self.0.to_openssh()
    }

    #[pyo3(signature = (comment=""))]
    fn public_line(&self, comment: &str) -> String {
        self.0.public_line(comment)
    }

    #[pyo3(signature = (user_public, key_id, principals, valid_after, valid_before,
                        critical_options=None, extensions=None, serial=None, nonce=None))]
    #[allow(clippy::too_many_arguments)]
    fn issue(
        &self,
        user_public: &[u8],
        key_id: &str,
        principals: Vec<String>,
        valid_after: u64,
        valid_before: u64,
        critical_options: Option<HashMap<String, String>>,
        extensions: Option<HashMap<String, String>>,
        serial: Option<u64>,
        nonce: Option<&[u8]>,
    ) -> PyResult<String> {
        let key: [u8; 32] = user_public
            .try_into()
            .map_err(|_| refused("An Ed25519 public key is 32 bytes.", 400))?;
        let principals: Vec<&str> = principals.iter().map(String::as_str).collect();
        let pairs = |m: &Option<HashMap<String, String>>| -> Vec<(String, String)> {
            m.iter()
                .flatten()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        let critical = pairs(&critical_options);
        let ext = pairs(&extensions);
        let critical: Vec<(&str, &str)> = critical
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let ext: Vec<(&str, &str)> = ext.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        self.0
            .issue(
                &key,
                key_id,
                &principals,
                valid_after,
                valid_before,
                &critical,
                &ext,
                serial,
                nonce,
            )
            .map_err(ca_err)
    }

    #[pyo3(signature = (request_json, now, key_id_prefix=None, tui_command=None))]
    fn certify(
        &self,
        request_json: &str,
        now: u64,
        key_id_prefix: Option<String>,
        tui_command: Option<String>,
    ) -> PyResult<String> {
        let mut policy = sshca::Policy::default();
        if let Some(p) = key_id_prefix {
            policy.key_id_prefix = p;
        }
        if let Some(c) = tui_command {
            policy.tui_command = c;
        }
        let issued = self
            .0
            .certify(&parse(request_json)?, now, &policy)
            .map_err(ca_err)?;
        Ok(dump(&issued))
    }
}

#[pyfunction]
fn sshca_ed25519_public(line: &str) -> PyResult<Cow<'static, [u8]>> {
    sshca::ed25519_public(line)
        .map(|k| bytes(k.to_vec()))
        .map_err(ca_err)
}

#[pyfunction]
fn sshca_source_address(value: &str) -> PyResult<Option<String>> {
    sshca::source_address(Some(&Value::String(value.to_owned()))).map_err(ca_err)
}

// ── the console CA ──────────────────────────────────────────────────────────

fn x509_err(e: console_ca::CaError) -> PyErr {
    let status = e.status();
    refused(e.to_string(), status)
}

/// A CA that signs gateways' console certificates, or devices' clients.
#[pyclass(frozen, module = "pulzros_manager._core")]
struct X509Ca(console_ca::SigningCa);

#[pymethods]
impl X509Ca {
    #[staticmethod]
    fn from_pem(key_pem: &str, certificate_pem: &str) -> PyResult<Self> {
        console_ca::SigningCa::from_pem(key_pem, certificate_pem)
            .map(Self)
            .map_err(x509_err)
    }

    fn certificate_pem(&self) -> String {
        self.0.certificate_pem().to_owned()
    }

    /// `kind` is `console` or `client`.
    fn sign(&self, kind: &str, csr_pem: &str, eui: &str, now: i64, days: i64) -> PyResult<String> {
        let kind = match kind {
            "console" => console_ca::Kind::Console,
            "client" => console_ca::Kind::Client,
            _ => return Err(PyValueError::new_err("kind is console or client")),
        };
        self.0
            .sign(kind, csr_pem, eui, now, days)
            .map(|i| dump(&i))
            .map_err(x509_err)
    }
}

#[pyfunction]
fn console_ca_console_name(eui: &str) -> String {
    console_ca::console_name(eui)
}

// ── SSH keys ────────────────────────────────────────────────────────────────

#[pyfunction]
fn ssh_keys_parse(line: &str) -> PyResult<(String, String, String, String, Cow<'static, [u8]>)> {
    let k = ssh_keys::parse(line).map_err(|e| refused(e.0, 400))?;
    Ok((
        k.kind,
        k.public_key,
        k.fingerprint,
        k.comment,
        bytes(k.blob),
    ))
}

#[pyfunction]
fn ssh_keys_fingerprint(blob: &[u8]) -> String {
    ssh_keys::fingerprint(blob)
}

#[pyfunction]
fn ssh_keys_blob_of(public_key: &str) -> Cow<'static, [u8]> {
    bytes(ssh_keys::blob_of(public_key))
}

#[pyfunction]
fn ssh_keys_verify_userauth(
    public_key: &str,
    username: &str,
    session_id: &[u8],
    request: &[u8],
    signature: &[u8],
) -> PyResult<()> {
    ssh_keys::verify_userauth(public_key, username, session_id, request, signature)
        .map_err(|e| refused(e.0, 400))
}

// ── WireGuard ───────────────────────────────────────────────────────────────

#[pyfunction]
fn wireguard_valid_public_key(key: &str) -> bool {
    wireguard::valid_public_key(key)
}

#[pyfunction]
fn wireguard_hub_address(subnet: &str) -> PyResult<Option<String>> {
    let net = nets(vec![subnet.to_owned()])?.remove(0);
    Ok(wireguard::hub_address(net).map(|a| a.to_string()))
}

#[pyfunction]
#[pyo3(signature = (used, subnet, hub=None))]
fn wireguard_next_free(
    used: Vec<String>,
    subnet: &str,
    hub: Option<&str>,
) -> PyResult<Option<String>> {
    let net = nets(vec![subnet.to_owned()])?.remove(0);
    let hub = match hub {
        Some(h) => addrs(vec![h.to_owned()])?.remove(0),
        None => {
            wireguard::hub_address(net).ok_or_else(|| PyValueError::new_err("an empty subnet"))?
        }
    };
    wireguard::next_free(&used, net, hub)
        .map(|a| a.map(|a| a.to_string()))
        .map_err(PyValueError::new_err)
}

#[pyfunction]
fn wireguard_version(peers_json: &str) -> PyResult<String> {
    let peers: Vec<wireguard::Peer> = serde_json::from_str(peers_json)
        .map_err(|e| PyValueError::new_err(format!("not a peer list: {e}")))?;
    Ok(wireguard::version(&peers))
}

#[pyfunction]
fn wireguard_check_reachable(
    host: &str,
    allowed: Vec<String>,
    excluded: Vec<String>,
    own: Vec<String>,
) -> PyResult<String> {
    wireguard::check_reachable(host, &nets(allowed)?, &nets(excluded)?, &addrs(own)?)
        .map(|a| a.to_string())
        .map_err(|e| refused(e, 400))
}

#[pyfunction]
fn wireguard_peer_set(
    body_json: &str,
    allowed: Vec<String>,
    excluded: Vec<String>,
    own: Vec<String>,
) -> PyResult<(String, usize)> {
    let reach = wireguard::Reach {
        allowed: nets(allowed)?,
        excluded: nets(excluded)?,
        own: addrs(own)?,
    };
    let (set, left_out) =
        wireguard::peer_set(&parse(body_json)?, &reach).map_err(|e| refused(e, 400))?;
    Ok((dump(&set), left_out))
}

#[pyfunction]
fn wireguard_peer_config(set_json: &str) -> PyResult<String> {
    let set: wireguard::PeerSet = serde_json::from_str(set_json)
        .map_err(|e| PyValueError::new_err(format!("not a peer set: {e}")))?;
    Ok(wireguard::peer_config(&set))
}

#[pyfunction]
fn wireguard_parse_dump(dump_text: &str, version: &str, public_key: &str) -> String {
    dump(&wireguard::parse_dump(dump_text, version, public_key))
}

#[pyfunction]
fn wireguard_status_for(status_json: &str, keys_json: &str) -> PyResult<String> {
    let status: wireguard::HubStatus = serde_json::from_str(status_json)
        .map_err(|e| PyValueError::new_err(format!("not a hub status: {e}")))?;
    wireguard::status_for(&status, &parse(keys_json)?)
        .map(|s| dump(&s))
        .map_err(|e| refused(e, 400))
}

#[pyfunction]
fn wireguard_tunnel(
    address: &str,
    endpoint: &str,
    hub_public_key: &str,
    hub: &str,
) -> PyResult<String> {
    let address = addrs(vec![address.to_owned()])?.remove(0);
    let hub = addrs(vec![hub.to_owned()])?.remove(0);
    Ok(dump(&wireguard::tunnel(
        address,
        endpoint,
        hub_public_key,
        hub,
    )))
}

#[pyfunction]
fn wireguard_online(handshake: u64, now: f64) -> bool {
    wireguard::online(handshake, now)
}

// ── the LAN ─────────────────────────────────────────────────────────────────

#[pyfunction]
fn lan_lan(report_json: &str, at: f64) -> PyResult<String> {
    let (summary, clients) = lan::lan(&parse(report_json)?, at);
    Ok(dump(&(summary, clients)))
}

#[pyfunction]
fn lan_announces(report_json: &str) -> PyResult<String> {
    Ok(dump(&lan::announces(&parse(report_json)?)))
}

#[pyfunction]
fn lan_iso_time(t: f64) -> Option<String> {
    lan::iso_time(t)
}

#[pyfunction]
fn oui_hex(mac: &str) -> Option<String> {
    lan::oui_hex(mac)
}

fn fetched(json: &str) -> PyResult<HashMap<String, Option<Value>>> {
    serde_json::from_str(json).map_err(|e| PyValueError::new_err(format!("not a file map: {e}")))
}

#[pyfunction]
fn oui_files_needed(macs: Vec<String>, fetched_json: &str) -> PyResult<Vec<String>> {
    Ok(lan::files_needed(
        macs.iter().map(String::as_str),
        &fetched(fetched_json)?,
    ))
}

#[pyfunction]
fn oui_join(macs: Vec<String>, fetched_json: &str) -> PyResult<String> {
    Ok(dump(&lan::join(
        macs.iter().map(String::as_str),
        &fetched(fetched_json)?,
    )))
}

// ── the management channel ──────────────────────────────────────────────────

#[pyfunction]
fn mgmt_gateway(eui: &str) -> PyResult<String> {
    mgmt::gateway(eui).map_err(|e| refused(e, 400))
}

#[pyfunction]
fn mgmt_is_op(op: &str) -> bool {
    mgmt::is_op(op)
}

#[pyfunction]
fn mgmt_request(op: &str, args_json: &str) -> PyResult<String> {
    let Value::Object(args) = parse(args_json)? else {
        return Err(refused("The arguments are a mapping.", 400));
    };
    mgmt::request(op, &args)
        .map(|d| dump(&d))
        .map_err(|e| refused(e, 400))
}

/// The answer to request `id` in this payload, as JSON, or None.
#[pyfunction]
fn mgmt_answer_for(id: &str, payload: &[u8]) -> Option<String> {
    mgmt::answer_for(id, payload).map(|a| dump(&a))
}

/// (ok, result JSON or the refusal's sentence) of an answer.
#[pyfunction]
fn mgmt_outcome(answer_json: &str) -> PyResult<(bool, String)> {
    let Value::Object(answer) = parse(answer_json)? else {
        return Ok((false, mgmt::REFUSED.into()));
    };
    Ok(match mgmt::outcome(&answer) {
        Ok(r) => (true, dump(&r)),
        Err(e) => (false, e),
    })
}

#[pyfunction]
fn mgmt_parse_push(topic: &str, payload: &[u8]) -> Option<String> {
    mgmt::parse_push(topic, payload).map(|p| dump(&p))
}

#[pyfunction]
fn mgmt_parse_state(topic: &str, payload: &[u8]) -> Option<(String, Option<String>)> {
    mgmt::parse_state(topic, payload).map(|(eui, s)| (eui, s.map(|s| dump(&s))))
}

// ── console calls ───────────────────────────────────────────────────────────

#[pyfunction]
fn console_sign_in_body(token: &str) -> Cow<'static, [u8]> {
    bytes(console_api::sign_in_body(token))
}

/// (cookie, csrf) a sign-in answer started, or Refused (502).
#[pyfunction]
fn console_sign_in_outcome(
    status: u16,
    set_cookie: &str,
    body: &[u8],
) -> PyResult<(String, String)> {
    console_api::sign_in_outcome(status, set_cookie, body)
        .map(|s| (s.cookie, s.csrf))
        .map_err(|e| refused(e, 502))
}

#[pyfunction]
#[pyo3(signature = (cookie, csrf=None))]
fn console_session_headers(cookie: &str, csrf: Option<&str>) -> Vec<(&'static str, String)> {
    console_api::session_headers(cookie, csrf)
}

#[pyfunction]
fn console_request_headers(method: &str, cookie: &str, csrf: &str) -> Vec<(&'static str, String)> {
    console_api::request_headers(
        method,
        &console_api::Session {
            cookie: cookie.into(),
            csrf: csrf.into(),
        },
    )
}

#[pyfunction]
#[pyo3(signature = (method, body_json=None))]
fn console_request_body(
    method: &str,
    body_json: Option<&str>,
) -> PyResult<Option<Cow<'static, [u8]>>> {
    let body = body_json.map(parse).transpose()?;
    Ok(console_api::request_body(method, body.as_ref()).map(bytes))
}

#[pyfunction]
#[pyo3(signature = (path, query=None))]
fn console_api_path(path: &str, query: Option<&str>) -> String {
    console_api::api_path(path, query)
}

#[pyfunction]
fn console_reply_json(body: &[u8]) -> String {
    dump(&console_api::reply_json(body))
}

#[pyfunction]
fn console_redacted(body_json: &str) -> PyResult<String> {
    Ok(dump(&console_api::redacted(&parse(body_json)?)))
}

// ── sealing ─────────────────────────────────────────────────────────────────

/// One Fernet key.
#[pyclass(frozen, module = "pulzros_manager._core")]
struct Sealer(seal::Sealer);

fn seal_err(e: seal::SealError) -> PyErr {
    refused(e.0, 503)
}

#[pymethods]
impl Sealer {
    #[new]
    fn new(key: &str) -> PyResult<Self> {
        seal::Sealer::new(key).map(Self).map_err(seal_err)
    }

    #[staticmethod]
    fn generate_key() -> String {
        seal::Sealer::generate_key()
    }

    fn seal(&self, plaintext: &str) -> String {
        self.0.seal(plaintext)
    }

    #[pyo3(signature = (sealed))]
    fn open(&self, sealed: Option<&str>) -> PyResult<Option<String>> {
        self.0.open(sealed).map_err(seal_err)
    }

    fn seal_for(&self, record: &str, secret: &str) -> String {
        self.0.seal_for(record, secret)
    }

    fn open_for(&self, sealed: Option<&str>, record: &str) -> PyResult<Option<String>> {
        self.0.open_for(sealed, record).map_err(seal_err)
    }
}

#[pyfunction]
fn seal_fingerprint(plaintext: &str) -> String {
    seal::fingerprint(plaintext)
}

/// The Rust core of pulzros-manager.
#[pymodule]
mod _core {
    #[pymodule_export]
    use super::{
        InvalidSignature, Refused, Sealer, SigningKey, SshCa, VerifyingKey, X509Ca,
        claims_claim_id, claims_collect_expired, claims_commitment, claims_eui, claims_from_scan,
        claims_hello_message, claims_new_claim, claims_offline_qr, claims_parse_qr, claims_prove,
        claims_qr, claims_scan_commitment, claims_sign_hello, claims_state, claims_verify_hello,
        console_api_path, console_ca_console_name, console_redacted, console_reply_json,
        console_request_body, console_request_headers, console_session_headers,
        console_sign_in_body, console_sign_in_outcome, lan_announces, lan_iso_time, lan_lan,
        mgmt_answer_for, mgmt_gateway, mgmt_is_op, mgmt_outcome, mgmt_parse_push, mgmt_parse_state,
        mgmt_request, oui_files_needed, oui_hex, oui_join, seal_fingerprint, ssh_keys_blob_of,
        ssh_keys_fingerprint, ssh_keys_parse, ssh_keys_verify_userauth, sshca_ed25519_public,
        sshca_source_address, tokens_verify, wireguard_check_reachable, wireguard_hub_address,
        wireguard_next_free, wireguard_online, wireguard_parse_dump, wireguard_peer_config,
        wireguard_peer_set, wireguard_status_for, wireguard_tunnel, wireguard_valid_public_key,
        wireguard_version,
    };

    use pyo3::prelude::*;

    #[pymodule_init]
    fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add("VERSION", pulzros_manager::VERSION)?;
        m.add("PROTOCOL", pulzros_manager::PROTOCOL)?;
        m.add("TOKENS_MAX_TTL", pulzros_manager::tokens::MAX_TTL)?;
        m.add("TOKENS_DEFAULT_TTL", pulzros_manager::tokens::DEFAULT_TTL)?;
        m.add("SSHCA_MAX_TTL", pulzros_manager::sshca::MAX_TTL)?;
        m.add("SSHCA_BACKDATE", pulzros_manager::sshca::BACKDATE)?;
        m.add("SSHCA_TUI_COMMAND", pulzros_manager::sshca::TUI_COMMAND)?;
        m.add("SSHCA_KEY_ID_PREFIX", pulzros_manager::sshca::KEY_ID_PREFIX)?;
        m.add("MGMT_PREFIX", pulzros_manager::mgmt::PREFIX)?;
        m.add("MGMT_READS", pulzros_manager::mgmt::READS.to_vec())?;
        m.add("MGMT_ACTIONS", pulzros_manager::mgmt::ACTIONS.to_vec())?;
        m.add(
            "MGMT_PUSH_KINDS",
            pulzros_manager::mgmt::PUSH_KINDS.to_vec(),
        )?;
        m.add("MGMT_MAX_ANSWER", pulzros_manager::mgmt::MAX_ANSWER)?;
        m.add(
            "MGMT_DEFAULT_TIMEOUT",
            pulzros_manager::mgmt::DEFAULT_TIMEOUT,
        )?;
        m.add("MGMT_NOT_SUBSCRIBED", pulzros_manager::mgmt::NOT_SUBSCRIBED)?;
        m.add("MGMT_NO_ANSWER", pulzros_manager::mgmt::NO_ANSWER)?;
        m.add(
            "CONSOLE_SESSION_SECONDS",
            pulzros_manager::console_api::SESSION_SECONDS,
        )?;
        m.add(
            "CONSOLE_SECRET_FIELDS",
            pulzros_manager::console_api::SECRET_FIELDS.to_vec(),
        )?;
        m.add(
            "CONSOLE_NOT_ALLOWED",
            pulzros_manager::console_api::NOT_ALLOWED,
        )?;
        Ok(())
    }
}
