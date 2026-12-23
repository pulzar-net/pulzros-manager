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
"""

from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

EUI = re.compile(r'^[0-9a-f]{16}$')
NONCE = re.compile(r'^[0-9a-f]{24}$')
ISSUED = re.compile(r'^-?[0-9]{1,12}$')
MAX_TTL = 3600
DEFAULT_TTL = 300
# A gateway enforces ten minutes on its challenges itself; a manager refuses
# only those far enough out to be hoarded, since a gateway that never had NTP
# can be well off.
CHALLENGE_MAX_AGE = 86400
CHALLENGE_MAX_AHEAD = 3600


class TokenError(ValueError):
    """A request to sign something that must not be signed. `status` is the
    HTTP status to answer with: 410 for a challenge too old to sign."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def _encode(payload: dict) -> str:
    text = json.dumps(payload, separators=(',', ':'), sort_keys=True)
    return base64.b64encode(text.encode()).decode()


@dataclass(frozen=True)
class Signer:
    """A manager's recovery key."""
    key: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> Signer:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, pem: bytes | str) -> Signer:
        if isinstance(pem, str):
            pem = pem.encode()
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TokenError('The recovery key must be an Ed25519 key.')
        return cls(key)

    def private_pem(self) -> bytes:
        return self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())

    def public_pem(self) -> str:
        """The public key as a gateway stores it, and as the bundle's
        `recoveryPublicKey` carries it: SubjectPublicKeyInfo PEM, which
        `openssl pkeyutl -verify -pubin -rawin` reads."""
        return self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def _sign(self, text: str) -> str:
        return base64.b64encode(self.key.sign(text.encode())).decode()

    def sign_in(self, gateway: str, subject: str, ttl: int = DEFAULT_TTL, *, now: float | None = None,
                terminal_request: str | None = None, shell: bool = False) -> str:
        """A token that opens `gateway`'s console as `subject`, once, for `ttl`
        seconds (at most an hour).

        terminal_request makes it a token for one terminal sign-in the gateway
        is waiting on (`console-signin`), which its web console refuses; shell
        lets that terminal session drop to a root shell.
        """
        gateway = gateway.lower()
        if not EUI.match(gateway):
            raise TokenError('A sign-in token names one gateway by its EUI.')
        if not subject:
            raise TokenError('A sign-in token names the person it signs in.')
        if terminal_request is not None and (not isinstance(terminal_request, str) or len(terminal_request) > 32):
            raise TokenError('Malformed request.')
        if shell and terminal_request is None:
            raise TokenError('A shell is for a terminal sign-in.')
        claims: dict = {'typ': 'sso', 'sub': subject, 'device': gateway,
                        'exp': int(now if now is not None else time.time()) + min(int(ttl), MAX_TTL)}
        if terminal_request is not None:
            claims['aud'] = 'terminal'
            claims['req'] = terminal_request
        if shell:
            claims['shell'] = True
        encoded = _encode(claims)
        return f'{encoded}.{self._sign(encoded)}'

    def bundle(self, bundle: dict) -> dict:
        """An adoption bundle signed for a gateway that cannot reach its
        manager: `{bundle, signature}`, pasted or scanned in at the gateway."""
        if not isinstance(bundle, dict) or not bundle.get('eui'):
            raise TokenError('A bundle names its gateway.')
        encoded = _encode({**bundle, 'typ': 'bundle'})
        return {'bundle': encoded, 'signature': self._sign(encoded)}

    def challenge(self, challenge: str, *, now: float | None = None) -> str:
        """The signature a gateway's recovery challenge asks for:
        `<eui>.<nonce>.<issued>`, or the same with `.shell` for one whose
        session may drop to a root shell. Whether this person may recover
        this gateway is the caller's to decide first."""
        # A technician types this from the gateway's screen, so a refusal
        # names the part that is wrong.
        parts = (challenge or '').strip().lower().split('.')
        if len(parts) == 4 and parts[3] == 'shell':
            parts = parts[:3]
        if len(parts) != 3:
            raise TokenError('That is not a recovery challenge.')
        eui, nonce, issued = parts
        if not EUI.match(eui):
            raise TokenError('That challenge does not name a gateway.')
        if not NONCE.match(nonce):
            raise TokenError('Malformed challenge nonce.')
        if not ISSUED.match(issued):
            raise TokenError('Malformed challenge timestamp.')
        age = (now if now is not None else time.time()) - int(issued)
        if age > CHALLENGE_MAX_AGE:
            raise TokenError('That challenge is more than a day old. Generate a fresh one on the gateway.',
                             status=410)
        if age < -CHALLENGE_MAX_AHEAD:
            raise TokenError("That challenge is dated in the future. Check the gateway's clock.")
        return base64.b64encode(self.key.sign(challenge.strip().encode())).decode()


def public_key(pem: str | bytes) -> Ed25519PublicKey:
    if isinstance(pem, str):
        pem = pem.encode()
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise TokenError('Not an Ed25519 public key.')
    return key


def verify(pem: str | bytes, token: str, typ: str) -> dict | None:
    """The payload of a token or bundle signed by `pem`'s key and of type
    `typ`, or None. What a gateway checks; here for tests and tools."""
    encoded, _, signature = (token or '').partition('.')
    try:
        public_key(pem).verify(base64.b64decode(signature, validate=True), encoded.encode())
        payload = json.loads(base64.b64decode(encoded, validate=True))
    except (InvalidSignature, ValueError):
        return None
    return payload if isinstance(payload, dict) and payload.get('typ') == typ else None
