"""The SSH user certificate authority: five-minute certificates for one gateway.

A gateway trusts the CA's public half (TrustedUserCAKeys) and admits a
certificate whose principal is its own id (AuthorizedPrincipalsFile). The key
a certificate is for is made by whoever connects, for one session, and never
leaves it, so what crosses the network is a certificate for one gateway, for
five minutes, for a key nobody else has.

OpenSSH PROTOCOL.certkeys, ssh-ed25519-cert-v01@openssh.com, made by the Rust
core with the ssh-key crate; `ssh-keygen -L` reads every certificate, and the
tests hold it to that.

    ca = sshca.CA.from_openssh(open('ca', 'rb').read())
    issued = ca.certify({'gatewayId': eui, 'purpose': 'terminal',
                         'requester': sub, 'publicKey': line})
"""

from __future__ import annotations

import json
import time

from . import _core

CERT_TYPE = 'ssh-ed25519-cert-v01@openssh.com'
KEY_TYPE = 'ssh-ed25519'
# Long enough to connect over a slow cellular link and run one command; an
# interactive session outlives its certificate, because sshd checks it once,
# at authentication.
MAX_TTL = _core.SSHCA_MAX_TTL
# Gateways are often first heard from with a clock a little behind.
BACKDATE = _core.SSHCA_BACKDATE
# What a `tui` certificate forces unless a deployment names its own command.
TUI_COMMAND = _core.SSHCA_TUI_COMMAND
KEY_ID_PREFIX = _core.SSHCA_KEY_ID_PREFIX
# What a `port-forward` certificate forces on any session channel.
FORWARD_COMMAND = _core.SSHCA_FORWARD_COMMAND
PURPOSES = ('command', 'port-forward', 'ssh', 'ssh-pty', 'terminal', 'tui')


class CAError(ValueError):
    """A certificate not made. `status` is 400 for the request, 503 for a CA
    that is not configured."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def _refused(e: _core.Refused) -> CAError:
    return CAError(*e.args)


class CA:
    """The CA's Ed25519 key, in OpenSSH's private key format."""

    def __init__(self, key: _core.SshCa):
        self._key = key

    @classmethod
    def from_openssh(cls, data: bytes | str) -> CA:
        """From a private key file's text, or the same base64'd onto one line."""
        if isinstance(data, str):
            data = data.encode()
        try:
            return cls(_core.SshCa.from_openssh(data))
        except _core.Refused as e:
            raise _refused(e) from None

    @classmethod
    def generate(cls) -> CA:
        return cls(_core.SshCa.generate())

    def private_openssh(self) -> str:
        return self._key.to_openssh()

    def public_line(self, comment: str = '') -> str:
        """The line that goes in a gateway's TrustedUserCAKeys file."""
        return self._key.public_line(comment)

    def issue(self, user_public: bytes, key_id: str, principals: list[str], valid_after: int,
              valid_before: int, critical_options: dict | None = None, extensions: dict | None = None,
              serial: int | None = None, nonce: bytes | None = None) -> str:
        """One OpenSSH user certificate, as the text of a -cert.pub file."""
        try:
            return self._key.issue(user_public, key_id, list(principals), int(valid_after), int(valid_before),
                                   critical_options, extensions, serial, nonce)
        except _core.Refused as e:
            raise _refused(e) from None

    def certify(self, request: dict, *, now: float | None = None, key_id_prefix: str | None = None,
                tui_command: str | None = None) -> dict:
        """Certify a session key for one gateway: {certificate, keyId, serial,
        validAfter, validBefore}, or CAError.

        Whether this person may run this action on this gateway is the
        caller's to decide first. What is enforced here is the shape of what
        is signed: one gateway, a purpose from a fixed list, at most five
        minutes. Every purpose is accepted from the request, so a caller that
        passes a requester's `purpose` through decides first who may ask for
        `port-forward`, which also needs a `sourceAddress`.
        """
        try:
            issued = self._key.certify(json.dumps(request if isinstance(request, dict) else {}, default=str),
                                       int(now if now is not None else time.time()), key_id_prefix, tui_command)
        except _core.Refused as e:
            raise _refused(e) from None
        return json.loads(issued)


def ed25519_public(line: str) -> bytes:
    """The 32-byte key out of an `ssh-ed25519 AAAA...` line, or CAError."""
    try:
        return _core.sshca_ed25519_public(line or '')
    except _core.Refused as e:
        raise _refused(e) from None


def source_address(value: str | None) -> str | None:
    """A comma-separated CIDR list, normalized, or CAError."""
    if not value:
        return None
    try:
        return _core.sshca_source_address(str(value))
    except _core.Refused as e:
        raise _refused(e) from None
