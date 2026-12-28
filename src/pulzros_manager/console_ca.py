"""X.509 certificates for gateways' consoles and for devices.

Two CAs, each with its own key, so neither can be made to vouch for what the
other does: a console CA signs a gateway's console certificate (CN=<eui>,
DNS:<eui>.gateway.internal, serverAuth), and a device CA signs an IP device's
client certificate (CN=<eui> and serialNumber=<its serial>, clientAuth).
Each signs a P-256 CSR for an EUI and forgets it, in the Rust core (rcgen).

    ca = console_ca.CA.from_pem(key_pem, cert_pem)
    issued = ca.sign_console(csr_pem, eui)   # {certificate, serial, fingerprint, notAfter}
"""

from __future__ import annotations

import json
import time

from . import _core

CERT_DAYS = 365


class CAError(ValueError):
    """A request that must not be signed (400), or a CA not configured (503)."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def console_name(eui: str) -> str:
    """The name a gateway's console certificate carries."""
    return _core.console_ca_console_name(eui)


class CA:
    def __init__(self, ca: _core.X509Ca):
        self._ca = ca

    @classmethod
    def from_pem(cls, key_pem: bytes | str, certificate_pem: bytes | str) -> CA:
        """From the CA's PKCS#8 key and its certificate, both PEM."""
        text = [p.decode() if isinstance(p, bytes) else p for p in (key_pem, certificate_pem)]
        try:
            return cls(_core.X509Ca.from_pem(*text))
        except _core.Refused as e:
            raise CAError(*e.args) from None

    def certificate_pem(self) -> str:
        return self._ca.certificate_pem()

    def _sign(self, kind: str, csr_pem: object, eui: object, now: float | None, days: int) -> dict:
        if not isinstance(csr_pem, str):
            raise CAError('csr must be a PEM certificate request')
        try:
            issued = self._ca.sign(kind, csr_pem, eui if isinstance(eui, str) else '',
                                   int(now if now is not None else time.time()), int(days))
        except _core.Refused as e:
            raise CAError(*e.args) from None
        return json.loads(issued)

    def sign_console(self, csr_pem: str, eui: str, *, now: float | None = None, days: int = CERT_DAYS) -> dict:
        """A gateway's console certificate: serverAuth, for <eui>.gateway.internal."""
        return self._sign('console', csr_pem, eui, now, days)

    def sign_client(self, csr_pem: str, eui: str, *, now: float | None = None, days: int = CERT_DAYS) -> dict:
        """A device's client certificate: clientAuth, its serial in its subject."""
        return self._sign('client', csr_pem, eui, now, days)
