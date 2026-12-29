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
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from . import claims, documents, facts

Answer = tuple[int, dict]

# A claim whose gateway has not polled for this long is taken to be gone
# (reflashed, its secret with it) when another registers for the same EUI.
# A waiting gateway polls at least hourly, and only it can keep the claim
# fresh, so a stranger cannot void a working gateway's QR by registering.
QUIET_CLAIM = 3 * 3600
REVOKED = 'That claim was revoked when this gateway changed hands. Generate a new claim on the gateway.'
# A release from before claims adopts with a code alone: refused, the code unspent.
NO_CLAIM_FOR_CODE = 'This version of PulzrOS cannot adopt with a code. Scan the code it shows instead.'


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
GATEWAY_CALLS = ('radios', 'lock', 'radio-backup', 'broker-password', 'wifi-networks',
                 'wifi-networks/save', 'syslog', 'tunnel-test', 'console-signin',
                 'console-signin/poll')


def _no_such_gateway() -> Answer:
    return 404, {'error': claims.NO_SUCH_GATEWAY}


def _no_such_claim() -> Answer:
    return 404, {'error': claims.NO_SUCH_CLAIM}


@dataclass
class Manager:
    store: Store
    hooks: Hooks
    log: Callable[[str, dict], None] = lambda event, detail: None
    clock: Callable[[], float] = time.time

    def handle(self, path: str, body: Any, client_ip: str | None = None) -> Answer:
        """One request to /api/v1/gateway-ops/<path>."""
        body = body if isinstance(body, dict) else {}
        try:
            if path == 'claim/register':
                return self.register(body)
            if path == 'claim/poll':
                return self.poll(body)
            if path == 'claim/hello':
                return self.hello(body)
            if path == 'adopt':
                return self.adopt(body, client_ip)
            if path == 'report':
                return self.report(body, client_ip)
            if path == 'wireguard/enroll':
                return self.enroll(body)
            if path in GATEWAY_CALLS:
                claim, refusal = self.proved(body)
                if refusal:
                    return refusal
                return self.hooks.gateway_call(path, claim, body, client_ip)
        except Refusal as e:
            return e.status, {'error': e.message, **e.extra}
        return 404, {'error': 'Not a route of this manager.'}

    # ── claims ──────────────────────────────────────────────────────────────

    def register(self, body: dict) -> Answer:
        """A gateway announcing itself. Unauthenticated by necessity, and
        idempotent: a gateway that reboots mid-install registers again."""
        cid = claims.claim_id(body.get('claimId'))
        commitment = str(body.get('commitment') or '').strip().lower()
        eui = claims.eui(body.get('eui'))
        iccid = facts.iccid(str(body.get('simIccid') or '').strip())
        if not cid:
            return 400, {'error': 'Malformed claim id.'}
        if not claims.COMMITMENT.match(commitment):
            return 400, {'error': 'Malformed commitment.'}
        if not eui:
            return 400, {'error': 'Malformed gateway EUI.'}

        existing = self.store.claim(cid)
        if existing:
            # The first registrant wins: a different commitment is somebody
            # else presenting this id.
            if existing.commitment != commitment:
                self.log('claim.conflict', {'claim': cid[:4]})
                return 409, {'error': 'That claim id is already in use.'}
            if existing.revoked:
                return 409, {'error': REVOKED}
            self.store.touch_claim(cid, iccid)
            return 200, {'claimId': cid, 'state': existing.state}

        # A reflashed gateway leaves an older claim whose secret went with
        # the overlay: a second live door, closed once it has gone quiet.
        self.store.forget_quiet_claims(eui, QUIET_CLAIM)
        # The same secret under a new id is the same secret, and whoever had
        # the gateway before holds it.
        if self.store.revoked(eui, commitment):
            return 409, {'error': REVOKED}
        self.store.add_claim(cid, commitment, eui, source='device', board=_word(body.get('board')),
                             serial=_word(body.get('serial')), version=_word(body.get('version')), iccid=iccid)
        self.log('claim.registered', {'claim': cid[:4], 'eui': eui})
        return 200, {'claimId': cid, 'state': 'pending'}

    def scanned(self, qr: claims.Scanned) -> Answer:
        """The claim for an offline QR a person scanned, for a manager's own
        sign-in-gated route: the gateway never reached its manager, so the
        QR carries its EUI and the commitment's first 24 digits."""
        if not qr.offline or not qr.eui or not qr.prefix:
            return 400, {'error': 'That QR is not an offline one.'}
        existing = self.store.claim(qr.claim_id)
        if existing:
            return 200, {'claimId': qr.claim_id, 'state': existing.state}
        if self.store.revoked(qr.eui, qr.prefix):
            return 409, {'error': 'That claim was revoked. Have the gateway start a new one.'}
        self.store.forget_quiet_claims(qr.eui, 0)
        self.store.add_claim(qr.claim_id, claims.scan_commitment(qr.prefix), qr.eui, source='scan',
                             board=qr.board)
        return 200, {'claimId': qr.claim_id, 'state': 'pending'}

    def poll(self, body: dict) -> Answer:
        """A gateway asking whether it was adopted, and collecting its bundle
        once it was. The secret is the proof; one refusal for every way of
        getting it wrong."""
        cid = claims.claim_id(body.get('claimId'))
        if not cid or not str(body.get('secret') or '').strip():
            return 400, {'error': 'Malformed poll.'}
        claim = self.store.claim(cid)
        if not claim:
            return _no_such_claim()
        proof = claims.prove(body.get('secret'), claim.commitment,
                             allow_prefix=claim.source == 'scan' and claim.collected_at is None)
        if not proof.ok:
            self.log('claim.bad-secret', {'claim': cid[:4]})
            return _no_such_claim()
        if proof.upgrade:
            self.store.set_commitment(cid, proof.upgrade)
        if claim.revoked:
            return _no_such_claim()
        self.store.touch_claim(cid)
        if not claim.adopted:
            return 200, {'state': 'pending'}
        return self.collect(claim)

    def collect(self, claim: Claim, **more: Any) -> Answer:
        """The bundle of an adopted claim whose secret the caller proved, and
        `more` with it."""
        if not claim.adopted:
            # Only a hook that answered without adopting gets here: a broker
            # password for a gateway nobody adopted must never be the result.
            self.log('claim.not-adopted', {'claim': claim.claim_id[:4], 'eui': claim.eui})
            return 500, {'error': 'The manager answered without adopting this gateway.'}
        if not claim.current:
            return _no_such_claim()
        # Each collection mints a broker password, so past the retry window
        # the secret alone no longer buys one.
        if claims.collect_expired(claim.collected_at, self.clock()):
            return 409, {'error': 'This gateway collected its bundle already.', 'state': 'collected'}
        bundle = self.hooks.bundle(claim)
        self.store.collected(claim.claim_id)
        self.log('claim.collected', {'claim': claim.claim_id[:4], 'eui': claim.eui})
        return 200, {**bundle, **more, 'state': 'adopted'}

    def hello(self, body: dict) -> Answer:
        """An app's signed hello from a gateway it found nearby: the claim id
        the gateway never broadcasts. Whether the app's person may see it is
        the caller's to check first."""
        eui = claims.eui(body.get('eui'))
        if not eui:
            return 400, {'error': 'Malformed gateway EUI.'}
        claim = self.store.waiting_claim(eui)
        if not claim:
            return 404, {'error': 'No gateway is waiting with that EUI.'}
        why = claims.verify_hello(claim.commitment, eui, str(body.get('nonce') or ''),
                                  str(body.get('certSha256') or '').lower(), str(body.get('sig') or '').lower(),
                                  self.clock())
        if why:
            return why[0], {'error': why[1]}
        return 200, {'verified': True, 'claimId': claim.claim_id, 'state': claim.state}

    def adopt(self, body: dict, client_ip: str | None) -> Answer:
        """A gateway spending a code a person made on its own claim: what a
        scan does, with the code standing in for the person. The answer is
        the bundle claim/poll hands over, plus the gateway's labels, and the
        same request gets it again inside the retry window."""
        eui = claims.eui(body.get('eui'))
        if not eui:
            return 400, {'error': 'eui must be a 16-character EUI.'}
        cid = claims.claim_id(body.get('claimId'))
        if not cid or not str(body.get('secret') or '').strip():
            return 400, {'error': NO_CLAIM_FOR_CODE}
        code = str(body.get('code') or '').strip().upper()
        if not code:
            return 400, {'error': 'A code is required.'}
        try:
            own = claims.labels(body.get('labels'))
        except ValueError as e:
            return 400, {'error': str(e)}
        claim = self.store.claim(cid)
        # One answer for every way of not being this gateway's live claim;
        # none of them spends the code.
        if (not claim or not claims.prove(body.get('secret'), claim.commitment).ok or claim.eui != eui
                or claim.revoked or (not claim.adopted and claim.expired)):
            self.log('adopt.no-claim', {'eui': eui})
            return _no_such_claim()
        name = str(body.get('name') or '').strip()[:64] or None
        labels = self.hooks.adopt_by_code(code, claim, name, own, client_ip)
        adopted = self.store.claim(cid)
        if adopted is None:
            self.log('claim.not-adopted', {'claim': cid[:4], 'eui': eui})
            return 500, {'error': 'The manager answered without adopting this gateway.'}
        return self.collect(adopted, labels=labels)

    # ── an adopted gateway ──────────────────────────────────────────────────

    def proved(self, body: dict) -> tuple[Claim, None] | tuple[None, Answer]:
        """The adopted claim whose secret the caller holds, or the refusal.

        One answer for no such claim, a wrong secret, not adopted and no
        longer current: each other shape would tell somebody holding a
        photographed QR which one they got wrong. Expiry is not checked; an
        adopted claim is the record of that adoption.
        """
        cid = claims.claim_id(body.get('claimId'))
        if not cid or not str(body.get('secret') or '').strip():
            return None, (400, {'error': 'Malformed report.'})
        claim = self.store.claim(cid)
        if not claim or not claims.prove(body.get('secret'), claim.commitment).ok or not claim.adopted:
            if claim:
                self.log('claim.bad-secret', {'claim': cid[:4]})
            return None, _no_such_gateway()
        if not claim.current:
            return None, _no_such_gateway()
        return claim, None

    def report(self, body: dict, client_ip: str | None) -> Answer:
        """A gateway stating facts about itself.

        It may state facts; it never states who owns it, what it is called or
        where a person is sent to reach it, and it reports readings, not its
        backhaul: facts.derive_backhaul draws that conclusion here.
        """
        claim, refusal = self.proved(body)
        if refusal:
            return refusal
        assert claim is not None
        gateway = self.store.gateway(claim.eui)
        if gateway is None:
            # Adopted with nothing to report against: a report must not make
            # a gateway with no owner.
            return _no_such_gateway()
        raw = body.get('facts') if isinstance(body.get('facts'), dict) else {}
        cleaned = facts.clean(raw)
        backhaul = facts.derive_backhaul(cleaned, gateway.get('backhaul'))
        extra = self.hooks.report(claim, gateway, cleaned, raw, backhaul, client_ip)
        self.store.touch_claim(claim.claim_id)
        return 200, {'state': 'adopted', 'eui': claim.eui, 'backhaul': backhaul,
                     **{k: v for k, v in (extra or {}).items() if v is not None}}

    def enroll(self, body: dict) -> Answer:
        claim, refusal = self.proved(body)
        if refusal:
            return refusal
        assert claim is not None
        if self.store.gateway(claim.eui) is None:
            return _no_such_gateway()
        key = str(body.get('publicKey') or '').strip()
        if not documents.WIREGUARD_KEY.match(key):
            return 400, {'error': 'That is not a WireGuard public key.'}
        return 200, self.hooks.enroll(claim, key)


def _word(value: Any, limit: int = 64) -> str | None:
    return (value.strip()[:limit] or None) if isinstance(value, str) else None
