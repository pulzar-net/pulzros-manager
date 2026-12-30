//! Manage PulzrOS gateways: the management protocol's types, and every
//! decision a manager must make the same way as every other manager.
//!
//! This crate is the one implementation. The Python package `pulzros-manager`
//! is a binding over it, so a manager written in either language reads a
//! report, signs a certificate or allocates a tunnel address identically.
//!
//! - [`claims`]: claim ids, secrets, QR codes and signed hellos
//! - [`manager`]: the routes a gateway calls on its manager, over a store and hooks
//! - [`facts`]: a gateway's report, each fact checked, and the backhaul it implies
//! - [`tokens`]: sign-in tokens, offline bundles, recovery challenges
//! - [`sshca`]: five-minute OpenSSH user certificates for one gateway
//! - [`console_ca`]: X.509 certificates for a gateway's console (and devices)
//! - [`ssh_keys`]: which SSH public keys are accepted, and RFC 4252 login proofs
//! - [`wireguard`]: tunnel addresses, enrolment, and a hub's peer and status files
//! - [`lan`]: a gateway's LAN document, its announces, and MAC vendors
//! - [`mgmt`]: the management channel's topics, requests, answers and pushes
//! - [`console_api`]: console sessions, their headers, and audit redaction
//! - [`values`]: the checks every document's values pass
//! - [`types`]: the protocol's documents, generated from `spec/`
//!
//! Network code is optional and thin: `mqtt` and `console` features wrap
//! rumqttc and reqwest, and every decision they make calls the functions here.

pub mod claims;
pub mod console_api;
pub mod console_ca;
pub mod facts;
pub mod holds;
pub mod lan;
pub mod manager;
pub mod mgmt;
pub mod pyjson;
pub mod ssh_keys;
pub mod sshca;
pub mod tokens;
#[rustfmt::skip]
pub mod types;
pub mod values;
pub mod wireguard;

#[cfg(feature = "console")]
pub mod console;
#[cfg(feature = "mqtt")]
pub mod mqtt;

/// The protocol version this crate speaks.
pub const PROTOCOL: &str = "1.0.0";

/// This crate's version, which the Python package shares.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Seconds since 1970, from the system clock.
pub fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// `n` bytes from the operating system's random source.
pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    getrandom::fill(&mut out).expect("the operating system's random source failed");
    out
}

/// Equal in constant time, for secrets and the hashes of them.
pub(crate) fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
