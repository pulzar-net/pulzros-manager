"""The routes a gateway calls on its manager (spec/manager.yaml), without a
web framework.

`Manager.handle(path, body, client_ip)` answers one request with
`(status, answer)`. What is the same for every manager is here: the proof a
gateway gives, the order checks are made in, the exact refusals a gateway
acts on, what a gateway may say about itself and what it may not. What a
manager decides for itself is behind two interfaces:

- `Store`, where claims and gateways are kept;
- `Hooks`, what adoption hands over (a broker login, the recovery key) and
  what a report changes beyond the facts.

routes.blueprint() mounts a Manager under /api/v1/gateway-ops; any other
framework calls handle() the same way.

The routes are the Rust core's (pulzros_manager._core), the same code a
manager written in Rust runs, over this store and these hooks.
"""

from __future__ import annotations

import dataclasses
import decimal
import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timezone
from email.utils import format_datetime
from typing import Any, Protocol

from . import _core, claims

Answer = tuple[int, dict]

# A claim whose gateway has not polled for this long is taken to be gone
# (reflashed, its secret with it) when another registers for the same EUI.
# A waiting gateway polls at least hourly, and only it can keep the claim
# fresh, so a stranger cannot void a working gateway's QR by registering.
QUIET_CLAIM = _core.MANAGER_QUIET_CLAIM
REVOKED = _core.MANAGER_REVOKED
# A release from before claims adopts with a code alone: refused, the code unspent.
NO_CLAIM_FOR_CODE = _core.MANAGER_NO_CLAIM_FOR_CODE


@dataclass(frozen=True)
class Claim:
    claim_id: str
    eui: str
    commitment: str
    adopted: bool = False
    collected_at: float | None = None
    revoked: bool = False
    # Whether this is the newest adopted, unrevoked claim of its gateway:
    # the only one that still proves the gateway. Older ones were held by
    # whoever had it before.
    current: bool = False
    source: str = 'device'
    # Past the window a pending claim may be adopted in (the store's to
    # decide): it can no longer be adopted, nor spend a code.
    expired: bool = False

    @property
    def state(self) -> str:
        return claims.state(self.adopted, self.collected_at is not None)


class Refusal(Exception):
    """A hook's no, answered to the gateway as {"error": message}."""

    def __init__(self, message: str, status: int = 400, **extra: Any):
        super().__init__(message)
        self.message = message
        self.status = status
        self.extra = extra


class Store(Protocol):
    """Where a manager keeps its claims and gateways."""

    def claim(self, claim_id: str) -> Claim | None:
        """The claim with this id, or None."""

    def add_claim(self, claim_id: str, commitment: str, eui: str, *, source: str,
                  board: str | None = None, serial: str | None = None, version: str | None = None,
                  iccid: str | None = None) -> None:
        """A new pending claim, seen now when source is 'device'."""

    def touch_claim(self, claim_id: str, iccid: str | None = None) -> None:
        """The gateway was heard from now; iccid, when given, replaces the one held."""

    def forget_quiet_claims(self, eui: str, quiet_seconds: int) -> None:
        """Delete this gateway's unadopted claims not heard from in quiet_seconds."""

    def revoked(self, eui: str, commitment_prefix: str) -> bool:
        """Whether a revoked claim of this gateway had a commitment starting so."""

    def set_commitment(self, claim_id: str, commitment: str) -> None:
        """A scan's padded prefix replaced by the full commitment."""

    def collected(self, claim_id: str) -> None:
        """The bundle was handed over; the first time only is kept."""

    def waiting_claim(self, eui: str) -> Claim | None:
        """The newest unrevoked, unexpired claim for this gateway, for a hello."""

    def gateway(self, eui: str) -> dict | None:
        """The adopted gateway, with at least `backhaul`; None if there is none."""


class Hooks(Protocol):
    """What a manager decides for itself."""

    def bundle(self, claim: Claim) -> dict:
        """What an adopted gateway collects: `eui`, `org`, `recoveryPublicKey`
        and `mqtt` {host, topicPrefix, username, password}. Called on every
        collection, so a broker password can be minted at the moment it is
        handed over rather than stored."""

    def adopt_by_code(self, code: str, claim: Claim, name: str | None, labels: dict,
                      client_ip: str | None) -> dict:
        """Spend a code a person made on this claim, which the gateway proved,
        and adopt the claim into the code's organization as a scan would.
        `labels` are the gateway's own, already checked. Returns the labels
        the gateway is to hold, the code's winning over the gateway's; or
        Refusal: 403 for a code that is wrong, spent, expired or pinned to
        another gateway (one message for all), 409 for a claim that cannot be
        taken. Asked again for a claim this code adopted, answer the same and
        spend nothing. A claim adopted some other way (a scan, another code)
        is 403, and the code stays unspent. Return only once the claim is
        adopted: one that is not gets no bundle, and the gateway a 500."""

    def report(self, claim: Claim, gateway: dict, cleaned: dict, raw: dict, backhaul: str | None,
               client_ip: str | None) -> dict:
        """Keep a report. `cleaned` is facts.clean(raw); keys absent from it
        were not reported. Returns what the answer adds: `network`,
        `brokerPassword`, `wifiNetworks`, `consoleCertificate`, `simProof`."""

    def enroll(self, claim: Claim, public_key: str) -> dict:
        """A tunnel key enrolled: {address, endpoint, hubPublicKey, hubAddress},
        or Refusal."""

    def gateway_call(self, route: str, claim: Claim, body: dict, client_ip: str | None) -> Answer:
        """Every other proved route (`radios`, `lock`, `syslog`, ...): the
        answer, or Refusal. A route a manager does not offer answers 404 with
        an error other than the revocation sentences."""


# Routes past the proof that the Hooks answer whole.
GATEWAY_CALLS = tuple(_core.MANAGER_GATEWAY_CALLS)


def _dumps(value: Any) -> str:
    return json.dumps(value, default=lambda _: None)


def _jsonable(o: Any) -> Any:
    # What Flask's jsonify writes for the values a database row holds.
    if isinstance(o, date):
        at = o if isinstance(o, datetime) else datetime(o.year, o.month, o.day)
        at = at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at.astimezone(timezone.utc)
        return format_datetime(at, usegmt=True)
    if isinstance(o, (decimal.Decimal, uuid.UUID)):
        return str(o)
    if dataclasses.is_dataclass(o) and not isinstance(o, type):
        return dataclasses.asdict(o)
    if hasattr(o, '__html__'):
        return str(o.__html__())
    raise TypeError(f'Object of type {type(o).__name__} is not JSON serializable')


def _json(value: Any) -> str:
    """A hook's answer as the JSON the gateway gets."""
    return json.dumps(value, default=_jsonable)


def _answer(result: tuple[int, str]) -> Answer:
    status, text = result
    return status, json.loads(text)


@dataclass
class Manager:
    store: Store
    hooks: Hooks
    log: Callable[[str, dict], None] = lambda event, detail: None
    clock: Callable[[], float] = time.time

    def handle(self, path: str, body: Any, client_ip: str | None = None) -> Answer:
        """One request to /api/v1/gateway-ops/<path>. A Refusal a store or
        hook raises is the answer; any other exception propagates."""
        return _answer(_core.manager_handle(self, path, _dumps(body), client_ip))

    # ── claims ──────────────────────────────────────────────────────────────

    def register(self, body: dict) -> Answer:
        """A gateway announcing itself. Unauthenticated by necessity, and
        idempotent: a gateway that reboots mid-install registers again."""
        return self.handle('claim/register', body)

    def scanned(self, qr: claims.Scanned) -> Answer:
        """The claim for an offline QR a person scanned, for a manager's own
        sign-in-gated route: the gateway never reached its manager, so the
        QR carries its EUI and the commitment's first 24 digits."""
        return _answer(_core.manager_scanned(self, qr.claim_id, bool(qr.offline), qr.eui, qr.prefix, qr.board))

    def poll(self, body: dict) -> Answer:
        """A gateway asking whether it was adopted, and collecting its bundle
        once it was. The secret is the proof; one refusal for every way of
        getting it wrong."""
        return self.handle('claim/poll', body)

    def collect(self, claim: Claim, **more: Any) -> Answer:
        """The bundle of an adopted claim whose secret the caller proved, and
        `more` with it."""
        return _answer(_core.manager_collect(self, claim, _dumps(more)))

    def hello(self, body: dict) -> Answer:
        """An app's signed hello from a gateway it found nearby: the claim id
        the gateway never broadcasts. Whether the app's person may see it is
        the caller's to check first."""
        return self.handle('claim/hello', body)

    def adopt(self, body: dict, client_ip: str | None = None) -> Answer:
        """A gateway spending a code a person made on its own claim: what a
        scan does, with the code standing in for the person. The answer is
        the bundle claim/poll hands over, plus the gateway's labels, and the
        same request gets it again inside the retry window."""
        return self.handle('adopt', body, client_ip)

    # ── an adopted gateway ──────────────────────────────────────────────────

    def proved(self, body: dict) -> tuple[Claim, None] | tuple[None, Answer]:
        """The adopted claim whose secret the caller holds, or the refusal.

        One answer for no such claim, a wrong secret, not adopted and no
        longer current: each other shape would tell somebody holding a
        photographed QR which one they got wrong. Expiry is not checked; an
        adopted claim is the record of that adoption.
        """
        claim, refusal = _core.manager_proved(self, _dumps(body))
        return (claim, None) if refusal is None else (None, _answer(refusal))

    def report(self, body: dict, client_ip: str | None = None) -> Answer:
        """A gateway stating facts about itself.

        It may state facts; it never states who owns it, what it is called or
        where a person is sent to reach it, and it reports readings, not its
        backhaul: facts.derive_backhaul draws that conclusion here.
        """
        return self.handle('report', body, client_ip)

    def enroll(self, body: dict) -> Answer:
        """A gateway enrolling its tunnel key."""
        return self.handle('wireguard/enroll', body)
