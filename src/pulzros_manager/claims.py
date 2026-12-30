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

Every answer comes from the Rust core (pulzros_manager._core), the same
code a manager written in Rust calls.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass

from . import _core

# Crockford base32, no I, L, O or U: read off a label by a person.
ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
CLAIM_ID = re.compile(r'^[0-9A-HJ-NP-TV-Z]{4}-[0-9A-HJ-NP-TV-Z]{4}-[0-9A-HJ-NP-TV-Z]{4}$')
COMMITMENT = re.compile(r'^[0-9a-f]{64}$')
EUI = re.compile(r'^[0-9a-f]{16}$')
PREFIX = re.compile(r'^[0-9a-f]{24}$')

# A claim made from a scanned offline QR knows only the commitment's first 24
# hex digits; stored padded with zeros to 64 until the gateway proves it.
SCAN_PADDING = '0' * 40
# After a gateway collected its bundle, how long the secret still buys it
# again, for a gateway whose first answer was lost on a bad link. Each
# collection mints a broker password, so after this the secret alone must not.
COLLECT_RETRY = 600
# How old a signed hello may be.
HELLO_SKEW = 120

# The exact refusals a gateway acts on: two of them a minute apart, and it
# forgets its manager and goes back to waiting for a claim. Any other answer
# (a timeout, a 500, a proxy's 404 page) it retries.
NO_SUCH_GATEWAY = 'No such gateway.'
NO_SUCH_CLAIM = 'No such claim.'
# `reason` beside a 409's error, when another owner holds the hardware.
HELD = 'held'


def claim_id(value: object) -> str | None:
    """A claim id as typed or scanned, normalized, or None."""
    return _core.claims_claim_id(value) if isinstance(value, str) else None


def eui(value: object) -> str | None:
    return _core.claims_eui(value) if isinstance(value, str) else None


def commitment(secret: str) -> str:
    """The sha256 hex of the secret's text, as the gateway sends it."""
    return _core.claims_commitment(secret)


def new_claim() -> tuple[str, str, str]:
    """(claim id, secret, commitment): what a gateway mints at first boot.
    For tests and simulators; a real gateway mints its own."""
    return _core.claims_new_claim()


def from_scan(stored: str) -> bool:
    """Whether a stored commitment is a scan's 24-digit prefix, padded."""
    return _core.claims_from_scan(stored)


def scan_commitment(prefix: str) -> str:
    """How to store the prefix an offline QR carried."""
    return _core.claims_scan_commitment(prefix)


def same_commitment(stored: str, presented: str) -> bool:
    """Whether a commitment a gateway registers with is the stored one. A claim
    made from a scan is compared by the 24 digits it has, and keeps only
    those: registering proves nothing, so the rest waits for the secret."""
    return _core.claims_same_commitment(stored, presented)


@dataclass(frozen=True)
class Proof:
    """The outcome of checking a presented secret against a stored commitment.

    `ok` is whether it matches. `upgrade`, when set, is the full commitment
    to store in place of a scan's padded prefix: the gateway's first proof of
    a claim made from a scan proves the prefix and supplies the rest.
    """
    ok: bool
    upgrade: str | None = None


def prove(secret: object, stored: str, *, allow_prefix: bool = False) -> Proof:
    """Whether `secret` is the preimage of `stored`, in constant time.

    allow_prefix is for a claim made from a scan, which stores 96 bits of the
    commitment: the gateway's first proof matches those and hands over the
    rest. That may be a poll, or, for a gateway adopted with a carried bundle,
    a report or its tunnel's enrolment. Store `upgrade` when it comes.
    """
    ok, upgrade = _core.claims_prove(secret if isinstance(secret, str) else None, stored, allow_prefix)
    return Proof(ok, upgrade)


def state(adopted: bool, collected: bool) -> str:
    """The word a gateway and a person see for a claim."""
    return _core.claims_state(bool(adopted), bool(collected))


def labels(value: object) -> dict:
    """A gateway's labels as given, checked: up to 32, each named
    `[a-z0-9][a-z0-9._/-]{0,62}`, each text of up to 256 characters with no
    control characters. None is none. ValueError says why not."""
    try:
        text = json.dumps(value)
    except (TypeError, ValueError):
        raise ValueError('labels is an object of up to 32 labels.') from None
    try:
        return json.loads(_core.claims_labels(text))
    except _core.Refused as e:
        raise ValueError(e.args[0]) from None


def hardware_key(serial: object) -> str | None:
    """A gateway's hardware serial as it is compared, or None for one that
    names no single unit: too short or long, one character repeated, or a MAC
    its maker did not assign (a virtual machine's, a board's default).

    A factory reset gives a gateway a new EUI and a new claim, and its serial
    is what is left to say which hardware it is. It is the gateway's own word,
    and nothing proves it: use it to refuse somebody else's hardware until its
    owner lets it go, never to give a gateway anything.
    """
    return _core.claims_hardware_key(serial) if isinstance(serial, str) else None


def may_spend(uses: int, max_uses: int, expires_at: float, *, revoked: bool = False, again: bool = False,
              now: float | None = None) -> bool:
    """Whether a gateway may spend a code now: one made for a single gateway,
    or a setup key that several cards carry.

    `again` is whether this gateway spent it before: with a setup key it is
    let in and not counted twice. Check it in the statement that counts the
    use, or two gateways take the last one.
    """
    return _core.claims_may_spend(uses, max_uses, expires_at, revoked, again,
                                  now if now is not None else time.time())


def collect_expired(collected_at: float | None, now: float | None = None) -> bool:
    """Whether a collected claim's retry window has passed."""
    return _core.claims_collect_expired(collected_at, now if now is not None else time.time())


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
    return _core.claims_qr(manager, cid)


def offline_qr(manager: str, cid: str, gateway_eui: str, stored: str, board: str) -> str:
    """The QR of a gateway that never reached its manager."""
    return _core.claims_offline_qr(manager, cid, gateway_eui, stored, board)


def parse_qr(text: object) -> Scanned | None:
    """A gateway's QR, or None for anything else."""
    if not isinstance(text, str):
        return None
    found = _core.claims_parse_qr(text)
    return Scanned(*found) if found else None


# ── hellos ──────────────────────────────────────────────────────────────────

def hello_message(gateway_eui: str, nonce: str, cert_sha256: str = '') -> bytes:
    return _core.claims_hello_message(gateway_eui, nonce, cert_sha256)


def sign_hello(stored: str, gateway_eui: str, nonce: str, cert_sha256: str = '') -> str:
    """What `pulzr-claim hello` prints. For tests and simulators."""
    return _core.claims_sign_hello(stored, gateway_eui, nonce, cert_sha256)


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
    if not all(isinstance(v, str) for v in (stored, gateway_eui)):
        return 400, 'Malformed hello.'
    nonce, cert_sha256, sig = (v if isinstance(v, str) else '' for v in (nonce, cert_sha256, sig))
    return _core.claims_verify_hello(stored, gateway_eui, nonce, cert_sha256, sig,
                                     now if now is not None else time.time())
