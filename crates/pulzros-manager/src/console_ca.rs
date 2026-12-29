//! X.509 certificates a manager signs for gateways and devices.
//!
//! Two CAs, each with its own key, so neither can be made to vouch for what
//! the other does:
//!
//! - the console CA signs one thing, a gateway's console certificate:
//!   `CN=<eui>`, `DNS:<eui>.gateway.internal`, for serverAuth. Whatever
//!   reaches a gateway's console over TLS checks it against this CA;
//! - a device CA signs an IP device's client certificate: `CN=<eui>` and
//!   `serialNumber=<the certificate's serial>`, for clientAuth. A broker
//!   tells its authorizer a client certificate's subject and nothing else,
//!   so the serial in it is what lets a manager admit only the certificate
//!   it recorded last.
//!
//! Each signs a P-256 CSR for a given EUI and forgets it. The CSR is checked
//! here, not only by the caller: this is the code whose signature makes a
//! key worth something.

use std::sync::LazyLock;

use rcgen::string::{Ia5String, PrintableString};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, DnValue, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SerialNumber, SignatureAlgorithm,
};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY};
use x509_parser::prelude::{FromDer, X509CertificationRequest};

/// A year, then renewal from 30 days out. Revocation is the manager
/// forgetting the serial, so a long certificate costs nothing in safety.
pub const CERT_DAYS: i64 = 365;
/// The longest CSR, as text, worth parsing.
pub const MAX_CSR: usize = 4096;
/// How far a certificate is backdated, for a clock a little behind.
pub const BACKDATE_MINUTES: i64 = 5;

static EUI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{16}$").unwrap());

/// A request that must not be signed (a 400), or a CA that is not there.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CaError {
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    NotConfigured(String),
}

impl CaError {
    fn refused(m: &str) -> Self {
        CaError::Refused(m.into())
    }
    pub fn status(&self) -> u16 {
        match self {
            CaError::Refused(_) => 400,
            CaError::NotConfigured(_) => 503,
        }
    }
}

/// The name a gateway's console certificate carries.
pub fn console_name(eui: &str) -> String {
    format!("{eui}.gateway.internal")
}

/// A certificate as it is answered with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Issued {
    pub certificate: String,
    /// Lowercase hex, no leading zeros.
    pub serial: String,
    /// sha256 of the DER, hex.
    pub fingerprint: String,
    /// ISO 8601, `+00:00`.
    pub not_after: String,
}

/// A CSR's P-256 key, which rcgen writes into the certificate as it is.
struct CsrKey(Vec<u8>);

impl PublicKeyData for CsrKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// The CSR's key, for `eui`, or why it must not be signed.
fn request(csr_pem: &str, eui: &str) -> Result<CsrKey, CaError> {
    if !EUI.is_match(eui) {
        return Err(CaError::refused("eui must be 16 lower-case hex digits"));
    }
    let not_a_csr = || CaError::refused("csr must be a PEM certificate request");
    if csr_pem.len() > MAX_CSR {
        return Err(not_a_csr());
    }
    let (_, pem) = x509_parser::pem::parse_x509_pem(csr_pem.as_bytes()).map_err(|_| not_a_csr())?;
    if !matches!(
        pem.label.as_str(),
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST"
    ) {
        return Err(not_a_csr());
    }
    let (_, csr) = X509CertificationRequest::from_der(&pem.contents).map_err(|_| not_a_csr())?;
    if csr.verify_signature().is_err() {
        return Err(CaError::refused("csr is not signed by its own key"));
    }
    let spki = &csr.certification_request_info.subject_pki;
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok());
    if spki.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY
        || curve.as_ref() != Some(&OID_EC_P256)
    {
        return Err(CaError::refused("csr must carry a P-256 key"));
    }
    Ok(CsrKey(spki.subject_public_key.data.to_vec()))
}

/// A positive 159-bit serial, as `x509.random_serial_number()` makes one.
fn random_serial() -> Vec<u8> {
    let mut bytes = crate::random_bytes(20);
    bytes[0] &= 0x7f;
    if bytes[0] == 0 {
        bytes[0] = 1;
    }
    bytes
}

fn serial_hex(bytes: &[u8]) -> String {
    let h = hex::encode(bytes);
    let t = h.trim_start_matches('0');
    if t.is_empty() { "0".into() } else { t.into() }
}

fn iso(t: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// One CA: its key and certificate, PEM, loaded once.
pub struct SigningCa {
    issuer: Issuer<'static, KeyPair>,
    certificate_pem: String,
}

impl std::fmt::Debug for SigningCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningCa").finish_non_exhaustive()
    }
}

/// Which certificate: a gateway's console, or a device's client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Console,
    Client,
}

impl SigningCa {
    /// From the CA's PKCS#8 private key and its certificate, both PEM.
    pub fn from_pem(key_pem: &str, certificate_pem: &str) -> Result<Self, CaError> {
        let unusable =
            |what: &str| CaError::NotConfigured(format!("The CA's {what} cannot be read."));
        let key = KeyPair::from_pem(key_pem).map_err(|_| unusable("key"))?;
        let issuer =
            Issuer::from_ca_cert_pem(certificate_pem, key).map_err(|_| unusable("certificate"))?;
        Ok(Self {
            issuer,
            certificate_pem: certificate_pem.to_owned(),
        })
    }

    /// The CA certificate, for whatever verifies what it signs.
    pub fn certificate_pem(&self) -> &str {
        &self.certificate_pem
    }

    /// A gateway's console certificate: serverAuth, for `<eui>.gateway.internal`.
    pub fn sign_console(
        &self,
        csr_pem: &str,
        eui: &str,
        now: i64,
        days: i64,
    ) -> Result<Issued, CaError> {
        self.sign(Kind::Console, csr_pem, eui, now, days)
    }

    /// A device's client certificate: clientAuth, its serial in its subject.
    pub fn sign_client(
        &self,
        csr_pem: &str,
        eui: &str,
        now: i64,
        days: i64,
    ) -> Result<Issued, CaError> {
        self.sign(Kind::Client, csr_pem, eui, now, days)
    }

    pub fn sign(
        &self,
        kind: Kind,
        csr_pem: &str,
        eui: &str,
        now: i64,
        days: i64,
    ) -> Result<Issued, CaError> {
        let key = request(csr_pem, eui)?;
        let now = OffsetDateTime::from_unix_timestamp(now)
            .map_err(|_| CaError::refused("now is not a time"))?;
        let serial = random_serial();
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, eui);
        if kind == Kind::Client {
            let printable =
                PrintableString::try_from(serial_hex(&serial)).expect("hex is printable");
            name.push(
                DnType::CustomDnType(vec![2, 5, 4, 5]),
                DnValue::PrintableString(printable),
            );
        }
        params.distinguished_name = name;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.not_before = now - Duration::minutes(BACKDATE_MINUTES);
        let not_after = now + Duration::days(days);
        params.not_after = not_after;
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        match kind {
            Kind::Console => {
                params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
                let dns = Ia5String::try_from(console_name(eui)).expect("an EUI name is IA5");
                params.subject_alt_names = vec![SanType::DnsName(dns)];
            }
            Kind::Client => {
                params.key_usages = vec![
                    KeyUsagePurpose::DigitalSignature,
                    KeyUsagePurpose::KeyAgreement,
                ];
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            }
        }
        let certificate = params
            .signed_by(&key, &self.issuer)
            .map_err(|e| CaError::refused(&format!("Cannot sign that request: {e}")))?;
        Ok(Issued {
            certificate: certificate.pem(),
            serial: serial_hex(&serial),
            fingerprint: {
                let der: &[u8] = certificate.der();
                hex::encode(Sha256::digest(der))
            },
            not_after: iso(not_after),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca() -> SigningCa {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let cert = params.self_signed(&key).unwrap();
        SigningCa::from_pem(&key.serialize_pem(), &cert.pem()).unwrap()
    }

    fn csr(alg: &'static SignatureAlgorithm) -> String {
        let key = KeyPair::generate_for(alg).unwrap();
        CertificateParams::default()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap()
    }

    #[test]
    fn a_console_certificate() {
        let issued = ca()
            .sign_console(
                &csr(&rcgen::PKCS_ECDSA_P256_SHA256),
                "9483c4fffe9aead1",
                1_800_000_000,
                365,
            )
            .unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(issued.certificate.as_bytes()).unwrap();
        let cert = pem.parse_x509().unwrap();
        let san = cert.subject_alternative_name().unwrap().unwrap();
        assert_eq!(
            format!("{:?}", san.value.general_names),
            r#"[DNSName("9483c4fffe9aead1.gateway.internal")]"#
        );
        assert!(
            cert.extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
        assert!(!cert.is_ca());
    }

    #[test]
    fn refusals() {
        let ca = ca();
        assert!(
            ca.sign_client(
                &csr(&rcgen::PKCS_ECDSA_P384_SHA384),
                "a8610afffe330001",
                0,
                365
            )
            .is_err()
        );
        assert!(
            ca.sign_client(
                &csr(&rcgen::PKCS_ECDSA_P256_SHA256),
                "A8610AFFFE330001",
                0,
                365
            )
            .is_err()
        );
        assert!(
            ca.sign_client("not a csr", "a8610afffe330001", 0, 365)
                .is_err()
        );
    }
}
