"""Claims: how a factory-fresh gateway proves it is itself.

At first boot a PulzrOS gateway mints a claim id (shown on its QR code) and a
secret (never shown). It registers the id with its manager along with the
sha256 of the secret, the commitment. Whoever reads the QR can *claim* the
gateway, which a manager gates behind a sign-in; only the gateway, holding
the secret, can *become* it: collect its bundle, report, enrol a tunnel key.

Nothing here touches storage. A manager keeps claims however it likes and
asks these functions the questions whose answers must not vary between
managers: is this id well formed, does this secret match, what does this QR
say, did this gateway sign this hello.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

# Crockford base32, no I, L, O or U: read off a label by a person.
ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
CLAIM_ID = re.compile(r'^[0-9A-HJ-NP-TV-Z]{4}-[0-9A-HJ-NP-TV-Z]{4}-[0-9A-HJ-NP-TV-Z]{4}$')
COMMITMENT = re.compile(r'^[0-9a-f]{64}$')
EUI = re.compile(r'^[0-9a-f]{16}$')
PREFIX = re.compile(r'^[0-9a-f]{24}$')

# A claim made from a scanned offline QR knows only the commitment's first 24
# hex digits; stored padded with zeros to 64 until the gateway first polls.
SCAN_PADDING = '0' * 40
# After a gateway collected its bundle, how long the secret still buys it
# again, for a gateway whose first answer was lost on a bad link. Each
# collection mints a broker password, so after this the secret alone must not.
COLLECT_RETRY = 600
# How old a signed hello may be.
HELLO_SKEW = 120
_NONCE = re.compile(r'^([0-9]{1,12})\.[A-Za-z0-9._-]{1,51}$')
_BOARD = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')

# The exact refusals a gateway acts on: two of them a minute apart, and it
# forgets its manager and goes back to waiting for a claim. Any other answer
# (a timeout, a 500, a proxy's 404 page) it retries.
NO_SUCH_GATEWAY = 'No such gateway.'
NO_SUCH_CLAIM = 'No such claim.'


def claim_id(value: object) -> str | None:
    """A claim id as typed or scanned, normalized, or None."""
    if not isinstance(value, str):
        return None
    value = value.strip().upper()
    return value if CLAIM_ID.match(value) else None


def eui(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    return value if EUI.match(value) else None


def commitment(secret: str) -> str:
    """The sha256 hex of the secret's text, as the gateway sends it."""
    return hashlib.sha256(secret.encode()).hexdigest()


def new_claim() -> tuple[str, str, str]:
    """(claim id, secret, commitment): what a gateway mints at first boot.
    For tests and simulators; a real gateway mints its own."""
    raw = ''.join(secrets.choice(ALPHABET) for _ in range(12))
    cid = f'{raw[:4]}-{raw[4:8]}-{raw[8:]}'
    secret = secrets.token_hex(32)
    return cid, secret, commitment(secret)


def from_scan(stored: str) -> bool:
    """Whether a stored commitment is a scan's 24-digit prefix, padded."""
    return stored.endswith(SCAN_PADDING)


def scan_commitment(prefix: str) -> str:
    """How to store the prefix an offline QR carried."""
    return prefix.lower().ljust(64, '0')


@dataclass(frozen=True)
class Proof:
    """The outcome of checking a presented secret against a stored commitment.

    `ok` is whether it matches. `upgrade`, when set, is the full commitment
    to store in place of a scan's padded prefix: the first poll of a claim
    made from a scan proves the prefix and supplies the rest.
    """
    ok: bool
    upgrade: str | None = None


def prove(secret: object, stored: str, *, allow_prefix: bool = False) -> Proof:
    """Whether `secret` is the preimage of `stored`, in constant time.

    allow_prefix is for a claim's poll only: a claim made from a scan stores
    96 bits of the commitment, and the gateway's first poll proves those and
    hands over the rest. Every other check is exact.
    """
    if not isinstance(secret, str) or not secret.strip():
        return Proof(False)
    presented = commitment(secret.strip())
    if allow_prefix and from_scan(stored):
        if hmac.compare_digest(presented[:24], stored[:24]):
            return Proof(True, upgrade=presented)
        return Proof(False)
    return Proof(hmac.compare_digest(presented, stored))


def state(adopted: bool, collected: bool) -> str:
    """The word a gateway and a person see for a claim."""
    if collected:
        return 'collected'
    return 'adopted' if adopted else 'pending'


def collect_expired(collected_at: float | None, now: float | None = None) -> bool:
    """Whether a collected claim's retry window has passed."""
    if collected_at is None:
        return False
    return (now if now is not None else time.time()) - collected_at > COLLECT_RETRY


# ── QR codes ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Scanned:
    """What a gateway's QR said. `offline` QRs carry enough for the manager to
    create the claim without the gateway ever having reached it."""
    manager: str
    claim_id: str
    offline: bool = False
    eui: str | None = None
    prefix: str | None = None
    board: str | None = None


def qr(manager: str, cid: str) -> str:
    """The QR of a gateway that has registered."""
    return f'{manager.rstrip("/")}/adopt#{cid}'


def offline_qr(manager: str, cid: str, gateway_eui: str, stored: str, board: str) -> str:
    """The QR of a gateway that never reached its manager."""
    return f'{manager.rstrip("/")}/adopt#o1.{cid}.{gateway_eui}.{stored[:24]}.{board}'


def parse_qr(text: object) -> Scanned | None:
    """A gateway's QR, or None for anything else."""
    if not isinstance(text, str) or '#' not in text:
        return None
    url, _, fragment = text.strip().partition('#')
    parts = urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.netloc or not parts.path.endswith('/adopt'):
        return None
    manager = f'{parts.scheme}://{parts.netloc}{parts.path[:-len("/adopt")]}'
    if fragment.startswith('o1.'):
        fields = fragment.split('.', 4)
        if len(fields) != 5:
            return None
        _, cid, gateway_eui, prefix, board = fields
        cid = claim_id(cid)
        if not cid or not EUI.match(gateway_eui) or not PREFIX.match(prefix) or not _BOARD.match(board):
            return None
        return Scanned(manager, cid, True, gateway_eui, prefix, board)
    cid = claim_id(fragment)
    return Scanned(manager, cid) if cid else None


# ── hellos ──────────────────────────────────────────────────────────────────

def hello_message(gateway_eui: str, nonce: str, cert_sha256: str = '') -> bytes:
    return f'pulzar-hello\n{gateway_eui}\n{nonce}\n{cert_sha256}'.encode()


def sign_hello(stored: str, gateway_eui: str, nonce: str, cert_sha256: str = '') -> str:
    """What `pulzr-claim hello` prints. For tests and simulators."""
    return hmac.new(stored.encode(), hello_message(gateway_eui, nonce, cert_sha256), hashlib.sha256).hexdigest()


def verify_hello(stored: str, gateway_eui: str, nonce: str, cert_sha256: str, sig: str,
                 now: float | None = None) -> tuple[int, str] | None:
    """(status, why) a gateway's signed hello is refused, or None when it is good.

    An app that found a gateway by Bluetooth or on its setup Wi-Fi asks it
    for a hello: HMAC-SHA256 over "pulzar-hello\\n<eui>\\n<nonce>\\n<cert>"
    keyed by the commitment's hex, which only the gateway and its manager
    hold. A good one says the app was in range of that gateway within the
    last two minutes, which is what reading its label proves too, so the
    manager can tell the app the claim id the gateway never broadcasts.
    """
    m = _NONCE.match(nonce or '')
    if not m or (cert_sha256 and not COMMITMENT.match(cert_sha256)) or not COMMITMENT.match(sig or ''):
        return 400, 'Malformed hello.'
    if abs((now if now is not None else time.time()) - int(m.group(1))) > HELLO_SKEW:
        return 400, 'That hello is stale. Ask the gateway again.'
    if from_scan(stored):
        return 409, 'The manager has not heard from this gateway yet. Scan its label.'
    if not hmac.compare_digest(sign_hello(stored, gateway_eui, nonce, cert_sha256), sig):
        return 403, 'That hello was not signed by this gateway.'
    return None
