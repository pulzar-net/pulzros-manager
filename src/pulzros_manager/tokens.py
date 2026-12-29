"""What a manager signs for its gateways with its recovery key.

A manager has one Ed25519 key. Its public half reaches every gateway it
adopts, in the adoption bundle, and the gateway keeps it as its trust anchor
for three things:

- sign-in tokens, which open the gateway's console as a named person;
- recovery challenges, which a person signs at the manager when the gateway
  cannot reach it, and types in at the gateway;
- offline adoption bundles. These are verified against the key baked into the
  gateway's image instead, because an unadopted gateway has no other anchor.
  A manager whose key is not in the image cannot adopt a gateway offline.

The signature covers the base64 text, never the JSON: that text is the byte
string a gateway verifies before decoding. Each JSON payload carries `typ`,
so that a token and a bundle can never be swapped for each other.

Signing and checking are the Rust core's (pulzros_manager._core).
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass

from . import _core

EUI = re.compile(r'^[0-9a-f]{16}$')
NONCE = re.compile(r'^[0-9a-f]{24}$')
ISSUED = re.compile(r'^-?[0-9]{1,12}$')
MAX_TTL = _core.TOKENS_MAX_TTL
DEFAULT_TTL = _core.TOKENS_DEFAULT_TTL
# A gateway enforces ten minutes on its challenges itself; a manager refuses
# only those far enough out to be hoarded, since a gateway that never had NTP
# can be well off.
CHALLENGE_MAX_AGE = 86400
CHALLENGE_MAX_AHEAD = 3600

# The key types, as the core implements them: `key.public_key().verify(sig,
# data)` raises InvalidSignature, as the cryptography package's keys do.
Ed25519PrivateKey = _core.SigningKey
Ed25519PublicKey = _core.VerifyingKey
InvalidSignature = _core.InvalidSignature


class TokenError(ValueError):
    """A request to sign something that must not be signed. `status` is the
    HTTP status to answer with: 410 for a challenge too old to sign."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def _refused(e: _core.Refused) -> TokenError:
    return TokenError(*e.args)


@dataclass(frozen=True)
class Signer:
    """A manager's recovery key."""
    key: _core.SigningKey

    @classmethod
    def generate(cls) -> Signer:
        return cls(_core.SigningKey.generate())

    @classmethod
    def from_pem(cls, pem: bytes | str) -> Signer:
        if isinstance(pem, bytes):
            pem = pem.decode('ascii', 'replace')
        try:
            return cls(_core.SigningKey.from_pem(pem))
        except _core.Refused as e:
            raise _refused(e) from None

    def private_pem(self) -> bytes:
        return self.key.private_pem()

    def public_pem(self) -> str:
        """The public key as a gateway stores it, and as the bundle's
        `recoveryPublicKey` carries it: SubjectPublicKeyInfo PEM, which
        `openssl pkeyutl -verify -pubin -rawin` reads."""
        return self.key.public_pem()

    def sign_in(self, gateway: str, subject: str, ttl: int = DEFAULT_TTL, *, now: float | None = None,
                terminal_request: str | None = None, shell: bool = False) -> str:
        """A token that opens `gateway`'s console as `subject`, once, for `ttl`
        seconds (at most an hour).

        terminal_request makes it a token for one terminal sign-in the gateway
        is waiting on (`console-signin`), which its web console refuses; shell
        lets that terminal session drop to a root shell.
        """
        if not isinstance(gateway, str):
            raise TokenError('A sign-in token names one gateway by its EUI.')
        if not isinstance(subject, str) or not subject:
            raise TokenError('A sign-in token names the person it signs in.')
        if terminal_request is not None and not isinstance(terminal_request, str):
            raise TokenError('Malformed request.')
        try:
            return self.key.sign_in(gateway, subject, int(ttl), now if now is not None else time.time(),
                                    terminal_request, bool(shell))
        except _core.Refused as e:
            raise _refused(e) from None

    def bundle(self, bundle: dict) -> dict:
        """An adoption bundle signed for a gateway that cannot reach its
        manager: `{bundle, signature}`, pasted or scanned in at the gateway."""
        if not isinstance(bundle, dict):
            raise TokenError('A bundle names its gateway.')
        try:
            encoded, signature = self.key.bundle(json.dumps(bundle))
        except _core.Refused as e:
            raise _refused(e) from None
        return {'bundle': encoded, 'signature': signature}

    def challenge(self, challenge: str, *, now: float | None = None) -> str:
        """The signature a gateway's recovery challenge asks for:
        `<eui>.<nonce>.<issued>`, or the same with `.shell` for one whose
        session may drop to a root shell. Whether this person may recover
        this gateway is the caller's to decide first."""
        try:
            return self.key.challenge(challenge or '', now if now is not None else time.time())
        except _core.Refused as e:
            raise _refused(e) from None


def public_key(pem: str | bytes) -> _core.VerifyingKey:
    if isinstance(pem, bytes):
        pem = pem.decode('ascii', 'replace')
    try:
        return _core.VerifyingKey.from_pem(pem)
    except _core.Refused as e:
        raise _refused(e) from None


def verify(pem: str | bytes, token: str, typ: str) -> dict | None:
    """The payload of a token or bundle signed by `pem`'s key and of type
    `typ`, or None. What a gateway checks; here for tests and tools."""
    if isinstance(pem, bytes):
        pem = pem.decode('ascii', 'replace')
    found = _core.tokens_verify(pem, token or '', typ)
    return json.loads(found) if found is not None else None
