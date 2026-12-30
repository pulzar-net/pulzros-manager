//! The SSH user certificate authority: five-minute certificates for one
//! gateway.
//!
//! A gateway trusts the CA's public half (`TrustedUserCAKeys`) and admits a
//! certificate whose principal is its own id (`AuthorizedPrincipalsFile`).
//! The key a certificate is for is made by whoever connects, for one session,
//! and never leaves it, so what crosses the network is a certificate for one
//! gateway, for five minutes, for a key nobody else has.
//!
//! The format is OpenSSH's PROTOCOL.certkeys, `ssh-ed25519-cert-v01@openssh.com`,
//! built by the ssh-key crate: options and extensions sorted by name and each
//! once, flags with empty data, a valued option's data a string holding the
//! value. `ssh-keygen -L` reads every certificate this makes, and the tests
//! hold it to that.

use std::net::IpAddr;
use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ipnet::IpNet;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::public::{Ed25519PublicKey, KeyData};
use ssh_key::{LineEnding, PrivateKey};

pub const CERT_TYPE: &str = "ssh-ed25519-cert-v01@openssh.com";
pub const KEY_TYPE: &str = "ssh-ed25519";

/// Long enough to connect over a slow cellular link and run one command;
/// an interactive session outlives its certificate, because sshd checks it
/// once, at authentication.
pub const MAX_TTL: u64 = 300;
/// Shortest a requested lifetime is rounded up to.
pub const MIN_TTL: u64 = 30;
/// Gateways keep time with NTP but are often first heard from with a clock
/// a little behind, and a certificate dated a second in their future is
/// refused.
pub const BACKDATE: u64 = 60;
/// The key id's first field unless the caller names its own.
pub const KEY_ID_PREFIX: &str = "pulzr-net";
/// The command a `tui` certificate forces unless the caller names its own.
pub const TUI_COMMAND: &str = "exec /usr/sbin/pulzr-tui --remote";
/// What a `port-forward` certificate forces on any session channel: a shell
/// or command asked for with it ends at once. Forwards are not session
/// channels, so this does not limit them; see [`Purpose::PortForward`].
pub const FORWARD_COMMAND: &str = "exit 1";

static GATEWAY_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{16}$").unwrap());
// Who asked, as it lands in the key ID and so in the gateway's auth log. No
// colon, because the key ID is colon-separated and a requester holding one
// could write the fields after it; nothing outside printable ASCII, because
// sshd logs it as given and a terminal reading that log would act on an
// escape sequence.
static REQUESTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.@+%~=/-]{1,200}$").unwrap());

/// What a certificate is for, and so what it permits. Non-exhaustive: a
/// later release may add a purpose without breaking a `match`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Purpose {
    /// Status and restart: a command, no terminal, nothing forwarded.
    Command,
    /// The browser terminal needs a PTY and nothing else.
    Terminal,
    /// The gateway console in a terminal; forces the TUI as the command.
    Tui,
    /// The SSH front door, one certificate per channel: exec and sftp.
    Ssh,
    /// The SSH front door when the client asked for a terminal.
    SshPty,
    /// Forwards, for a SOCKS proxy or a tunnel to a host on the gateway's
    /// LAN. No terminal, and any command is forced to end.
    ///
    /// OpenSSH's `permit-port-forwarding` grants TCP and unix-socket
    /// forwards, both directions, and a certificate cannot separate them.
    /// On a gateway whose sshd allows socket forwards (the default) this is
    /// worth as much as root: a socket forward reaches every local socket
    /// as the signed-in user, ubus or a service manager's among them. The
    /// limit holds only where the gateway sets `AllowStreamLocalForwarding
    /// no`; `AllowTcpForwarding local` also refuses remote forwards. TCP
    /// forwards reach the gateway's own loopback services as well as its
    /// LAN. Until a gateway runs those settings, treat a holder as root
    /// there, for one gateway and five minutes, from the request's
    /// `sourceAddress` networks: `certify` refuses this purpose without one.
    PortForward,
}

impl Purpose {
    pub const ALL: [Purpose; 6] = [
        Purpose::Command,
        Purpose::PortForward,
        Purpose::Ssh,
        Purpose::SshPty,
        Purpose::Terminal,
        Purpose::Tui,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Command => "command",
            Purpose::Terminal => "terminal",
            Purpose::Tui => "tui",
            Purpose::Ssh => "ssh",
            Purpose::SshPty => "ssh-pty",
            Purpose::PortForward => "port-forward",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// The certificate extensions: a PTY, port forwarding for
    /// `port-forward` alone, or nothing. No agent or X11 forwarding, no user
    /// rc, ever. What port forwarding admits is the gateway's sshd's to
    /// limit; see [`Purpose::PortForward`].
    pub fn extensions(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Purpose::Terminal | Purpose::Tui | Purpose::SshPty => &[("permit-pty", "")],
            Purpose::PortForward => &[("permit-port-forwarding", "")],
            Purpose::Command | Purpose::Ssh => &[],
        }
    }
}

/// Why a certificate was not made: `status` 400 for the request, 503 for
/// a CA that is not there.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct CaError {
    pub message: String,
    pub status: u16,
}

impl CaError {
    fn refused(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: 400,
        }
    }
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: 503,
        }
    }
}

/// The CA's key: Ed25519, in OpenSSH's own private key format, so it is
/// made and inspected with the tool everyone has (`ssh-keygen -t ed25519`).
#[derive(Clone)]
pub struct Ca {
    key: PrivateKey,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca")
            .field("public", &self.public_line(""))
            .finish()
    }
}

impl Ca {
    /// From an OpenSSH private key file's text, or the same base64'd onto
    /// one line (what survives a CI secret and a Helm `--set`).
    pub fn from_openssh(data: &[u8]) -> Result<Self, CaError> {
        let trimmed = data.trim_ascii();
        if trimmed.is_empty() {
            return Err(CaError::unavailable(
                "No SSH certificate authority key is configured.",
            ));
        }
        let text = if trimmed.starts_with(b"-----") {
            trimmed.to_vec()
        } else {
            STANDARD.decode(trimmed).map_err(|_| {
                CaError::unavailable("The SSH CA key is not an OpenSSH private key.")
            })?
        };
        let key = PrivateKey::from_openssh(&text)
            .map_err(|_| CaError::unavailable("The SSH CA key is not an OpenSSH private key."))?;
        if !matches!(key.key_data(), KeypairData::Ed25519(_)) {
            return Err(CaError::unavailable("The SSH CA key must be Ed25519."));
        }
        Ok(Self { key })
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: PrivateKey::from(Ed25519Keypair::from_seed(seed)),
        }
    }

    pub fn generate() -> Self {
        let seed: [u8; 32] = crate::random_bytes(32).try_into().expect("32 bytes");
        Self::from_seed(&seed)
    }

    /// The key as an OpenSSH private key file.
    pub fn to_openssh(&self) -> String {
        self.key
            .to_openssh(LineEnding::LF)
            .expect("encodable")
            .to_string()
    }

    /// The line that goes in a gateway's `TrustedUserCAKeys` file.
    pub fn public_line(&self, comment: &str) -> String {
        let blob = self.key.public_key().to_bytes().expect("encodable");
        let line = format!("{KEY_TYPE} {}", STANDARD.encode(blob));
        if comment.is_empty() {
            line
        } else {
            format!("{line} {comment}")
        }
    }

    /// One OpenSSH user certificate, as the text of a `-cert.pub` file,
    /// with the key id as its comment. `nonce` and `serial` are random
    /// unless given (tests give them, to compare bytes).
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        user_public: &[u8; 32],
        key_id: &str,
        principals: &[&str],
        valid_after: u64,
        valid_before: u64,
        critical_options: &[(&str, &str)],
        extensions: &[(&str, &str)],
        serial: Option<u64>,
        nonce: Option<&[u8]>,
    ) -> Result<String, CaError> {
        let nonce = nonce
            .map(<[u8]>::to_vec)
            .unwrap_or_else(|| crate::random_bytes(32));
        let serial = serial.unwrap_or_else(random_serial);
        let public = KeyData::Ed25519(Ed25519PublicKey(*user_public));
        let bad =
            |e: ssh_key::Error| CaError::refused(format!("Cannot make that certificate: {e}"));
        let mut builder = Builder::new(nonce, public, valid_after, valid_before).map_err(bad)?;
        builder.serial(serial).map_err(bad)?;
        builder.cert_type(CertType::User).map_err(bad)?;
        builder.key_id(key_id).map_err(bad)?;
        for p in principals {
            builder.valid_principal(*p).map_err(bad)?;
        }
        for (name, data) in critical_options {
            builder.critical_option(*name, *data).map_err(bad)?;
        }
        for (name, data) in extensions {
            builder.extension(*name, *data).map_err(bad)?;
        }
        builder.comment(key_id).map_err(bad)?;
        let certificate = builder.sign(&self.key).map_err(bad)?;
        certificate.to_openssh().map_err(bad)
    }

    /// Certify a session key for one gateway, from a request as it arrives.
    ///
    /// Whether this person may run this action on this gateway is the
    /// caller's to decide first. What is enforced here is the shape of what
    /// is signed: one gateway, a purpose from a fixed list, at most five
    /// minutes, so a bug upstream cannot get a certificate for the fleet, or
    /// one that lasts. Every purpose is accepted from the request, so a
    /// caller that passes a requester's `purpose` through decides first who
    /// may ask for `port-forward`, which also needs a `sourceAddress`.
    pub fn certify(&self, request: &Value, now: u64, policy: &Policy) -> Result<Issued, CaError> {
        let field = |name: &str| request.get(name).filter(|v| !v.is_null());
        let gateway_id = py_str(field("gatewayId")).to_lowercase();
        let purpose = match field("purpose") {
            None => "command".to_owned(),
            Some(v) if !truthy(v) => "command".to_owned(),
            Some(v) => py_str(Some(v)),
        };
        let requester = py_str(field("requester")).trim().to_owned();
        if !GATEWAY_ID.is_match(&gateway_id) {
            return Err(CaError::refused("gatewayId must be a 16-character EUI."));
        }
        let Some(purpose) = Purpose::parse(&purpose) else {
            let names: Vec<String> = {
                let mut n: Vec<&str> = Purpose::ALL.iter().map(|p| p.as_str()).collect();
                n.sort_unstable();
                n.iter().map(|s| format!("'{s}'")).collect()
            };
            return Err(CaError::refused(format!(
                "purpose must be one of [{}].",
                names.join(", ")
            )));
        };
        if !REQUESTER.is_match(&requester) {
            return Err(CaError::refused(
                "requester is required: letters, digits and _.@+%~=/- only.",
            ));
        }
        let ttl = ttl_seconds(field("ttlSeconds"))?;
        let user_public = ed25519_public(&py_str(field("publicKey")))?;
        let source = source_address(field("sourceAddress"))?;
        if purpose == Purpose::PortForward && source.is_none() {
            return Err(CaError::refused(
                "port-forward needs a sourceAddress: the networks it may be used from.",
            ));
        }

        let serial = random_serial();
        // sshd writes the key id into its auth log, so the gateway's own
        // log says who, why and which certificate, without asking anyone.
        let key_id = format!(
            "{}:{gateway_id}:{}:{requester}:{serial}",
            policy.key_id_prefix,
            purpose.as_str()
        );
        let mut critical: Vec<(&str, &str)> = Vec::new();
        match purpose {
            Purpose::Tui => critical.push(("force-command", policy.tui_command.as_str())),
            Purpose::PortForward => critical.push(("force-command", FORWARD_COMMAND)),
            _ => {}
        }
        if let Some(s) = source.as_deref() {
            critical.push(("source-address", s));
        }
        let valid_after = now.saturating_sub(BACKDATE);
        let valid_before = now + ttl;
        let certificate = self.issue(
            &user_public,
            &key_id,
            &[gateway_id.as_str()],
            valid_after,
            valid_before,
            &critical,
            purpose.extensions(),
            Some(serial),
            None,
        )?;
        Ok(Issued {
            certificate,
            key_id,
            serial: serial.to_string(),
            valid_after,
            valid_before,
        })
    }
}

/// What a deployment chooses about its certificates.
#[derive(Clone, Debug)]
pub struct Policy {
    /// The key id's first field, so a gateway's auth log says whose CA.
    pub key_id_prefix: String,
    /// What a `tui` certificate forces, whatever the client asked to run.
    pub tui_command: String,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            key_id_prefix: KEY_ID_PREFIX.into(),
            tui_command: TUI_COMMAND.into(),
        }
    }
}

/// A certificate as the route answers with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Issued {
    pub certificate: String,
    pub key_id: String,
    pub serial: String,
    pub valid_after: u64,
    pub valid_before: u64,
}

/// A serial as OpenSSH treats one: 63 random bits.
pub fn random_serial() -> u64 {
    let b: [u8; 8] = crate::random_bytes(8).try_into().expect("8 bytes");
    u64::from_be_bytes(b) >> 1
}

fn read_string(blob: &[u8], offset: usize) -> Option<(&[u8], usize)> {
    let len = u32::from_be_bytes(blob.get(offset..offset + 4)?.try_into().ok()?) as usize;
    let start = offset + 4;
    Some((blob.get(start..start + len)?, start + len))
}

/// The 32-byte key out of an `ssh-ed25519 AAAA...` line.
pub fn ed25519_public(line: &str) -> Result<[u8; 32], CaError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != KEY_TYPE {
        return Err(CaError::refused("Only ssh-ed25519 keys are certified."));
    }
    let not_one = || CaError::refused("That is not an ssh-ed25519 public key.");
    let blob = STANDARD.decode(parts[1]).map_err(|_| not_one())?;
    let (kind, offset) = read_string(&blob, 0).ok_or_else(not_one)?;
    let (key, offset) = read_string(&blob, offset).ok_or_else(not_one)?;
    if kind != KEY_TYPE.as_bytes() || key.len() != 32 || offset != blob.len() {
        return Err(not_one());
    }
    Ok(key.try_into().expect("32 bytes"))
}

/// A comma-separated CIDR list, normalized: `100.96.0.1` is `100.96.0.1/32`.
pub fn source_address(value: Option<&Value>) -> Result<Option<String>, CaError> {
    let Some(value) = value.filter(|v| truthy(v)) else {
        return Ok(None);
    };
    let text = py_str(Some(value));
    let mut out = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        let net = if part.contains('/') {
            part.parse::<IpNet>().ok().map(|n| n.trunc())
        } else {
            part.parse::<IpAddr>().ok().map(IpNet::from)
        }
        .ok_or_else(|| {
            CaError::refused(format!(
                "{part:?} does not appear to be an IPv4 or IPv6 network"
            ))
        })?;
        out.push(net.to_string());
    }
    Ok(Some(out.join(",")))
}

fn ttl_seconds(value: Option<&Value>) -> Result<u64, CaError> {
    let asked: i128 = match value.filter(|v| truthy(v)) {
        None => MAX_TTL as i128,
        Some(Value::Number(n)) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
            .or_else(|| n.as_f64().map(|f| f.trunc() as i128))
            .unwrap_or(MAX_TTL as i128),
        Some(Value::Bool(true)) => 1,
        Some(Value::String(s)) => s.trim().parse::<i128>().map_err(|_| {
            CaError::refused(format!("invalid literal for int() with base 10: {s:?}"))
        })?,
        Some(_) => return Err(CaError::refused("ttlSeconds must be a number of seconds.")),
    };
    Ok(asked.clamp(MIN_TTL as i128, MAX_TTL as i128) as u64)
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `str(value or '')` for the values a JSON request carries.
fn py_str(value: Option<&Value>) -> String {
    match value {
        None => String::new(),
        Some(v) if !truthy(v) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(true)) => "True".into(),
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn user_line(seed: u8) -> String {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
        key.public_key().to_openssh().unwrap()
    }

    #[test]
    fn certify_shapes_what_is_signed() {
        let ca = Ca::from_seed(&[7; 32]);
        let issued = ca
            .certify(
                &json!({"gatewayId": "AC1F09FFFE0A1B2C", "purpose": "tui", "requester": "sub-123",
                        "publicKey": user_line(9), "ttlSeconds": 3600, "sourceAddress": "100.96.0.1"}),
                1_000_000,
                &Policy::default(),
            )
            .unwrap();
        assert_eq!(issued.valid_before - issued.valid_after, MAX_TTL + BACKDATE);
        assert!(
            issued
                .key_id
                .starts_with("pulzr-net:ac1f09fffe0a1b2c:tui:sub-123:")
        );
        let cert = ssh_key::Certificate::from_openssh(&issued.certificate).unwrap();
        assert_eq!(cert.valid_principals(), ["ac1f09fffe0a1b2c"]);
        assert_eq!(
            cert.critical_options()
                .get("source-address")
                .map(String::as_str),
            Some("100.96.0.1/32")
        );
        assert_eq!(
            cert.critical_options()
                .get("force-command")
                .map(String::as_str),
            Some(TUI_COMMAND)
        );
        assert!(cert.extensions().contains_key("permit-pty"));
    }

    #[test]
    fn port_forward_permits_forwarding_and_no_session() {
        let ca = Ca::from_seed(&[7; 32]);
        let issued = ca
            .certify(
                &json!({"gatewayId": "ac1f09fffe0a1b2c", "purpose": "port-forward", "requester": "sub-123",
                        "publicKey": user_line(9), "sourceAddress": "100.96.0.1"}),
                1_000_000,
                &Policy::default(),
            )
            .unwrap();
        assert!(
            issued
                .key_id
                .starts_with("pulzr-net:ac1f09fffe0a1b2c:port-forward:sub-123:")
        );
        let cert = ssh_key::Certificate::from_openssh(&issued.certificate).unwrap();
        let extensions: Vec<&String> = cert.extensions().keys().collect();
        assert_eq!(extensions, ["permit-port-forwarding"]);
        assert_eq!(
            cert.critical_options()
                .get("force-command")
                .map(String::as_str),
            Some(FORWARD_COMMAND)
        );
        assert_eq!(
            cert.critical_options()
                .get("source-address")
                .map(String::as_str),
            Some("100.96.0.1/32")
        );
        // No other purpose permits forwarding.
        for purpose in Purpose::ALL {
            let forwards = purpose
                .extensions()
                .iter()
                .any(|(name, _)| *name == "permit-port-forwarding");
            assert_eq!(forwards, purpose == Purpose::PortForward, "{purpose:?}");
        }
    }

    #[test]
    fn refusals() {
        let ca = Ca::from_seed(&[7; 32]);
        for bad in [
            json!({"gatewayId": "*"}),
            json!({"purpose": "forward"}),
            json!({"requester": "sub:ac1f09fffe0a1b2c:terminal"}),
            json!({"requester": "sub\u{1b}[2J"}),
            json!({"publicKey": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ"}),
            json!({"sourceAddress": "not-an-address"}),
            // A port-forward certificate is never usable from anywhere.
            json!({"purpose": "port-forward"}),
            json!({"purpose": "port-forward", "sourceAddress": ""}),
        ] {
            let mut req = json!({"gatewayId": "ac1f09fffe0a1b2c", "purpose": "command", "requester": "s",
                                 "publicKey": user_line(9)});
            for (k, v) in bad.as_object().unwrap() {
                req[k] = v.clone();
            }
            assert_eq!(
                ca.certify(&req, 1_000_000, &Policy::default())
                    .unwrap_err()
                    .status,
                400,
                "{bad}"
            );
        }
    }
}
