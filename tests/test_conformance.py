"""The conformance vectors in conformance/, through the Python API.

crates/pulzros-manager/tests/conformance.rs runs the same files through the
Rust crate. The vectors were made by 0.2.4, the last release written in
Python, so both are held to what managers already did.
"""

import base64
import json
from datetime import datetime
from pathlib import Path

import pytest

from pulzros_manager import claims, console, documents, facts, holds, mqtt, tokens, wireguard
from pulzros_manager import manager as manager_mod

VECTORS = Path(__file__).resolve().parent.parent / 'conformance'


def load(name):
    doc = json.loads((VECTORS / f'{name}.json').read_text())
    return doc, [pytest.param(c, id=f'{c["fn"]}-{i}') for i, c in enumerate(doc['cases'])]


def expect(case, run, *errors):
    if 'error' in case:
        with pytest.raises(errors or Exception) as raised:
            run()
        if isinstance(case['error'], list):
            assert [raised.value.message, raised.value.status] == case['error']
    else:
        assert run() == case['expect']


TOKENS, TOKEN_CASES = load('tokens')


def seed_pem(seed: bytes) -> str:
    """The PKCS#8 PEM of an Ed25519 key, from its seed."""
    der = bytes.fromhex('302e020100300506032b657004220420') + seed
    return f'-----BEGIN PRIVATE KEY-----\n{base64.b64encode(der).decode()}\n-----END PRIVATE KEY-----\n'


@pytest.mark.parametrize('case', TOKEN_CASES)
def test_tokens(case):
    signer = tokens.Signer.from_pem(seed_pem(bytes.fromhex(TOKENS['seed'])))
    assert signer.public_pem() == TOKENS['publicPem']
    a = case['args']
    run = {
        'sign_in': lambda: signer.sign_in(a['gateway'], a['subject'], a['ttl'], now=a['now'],
                                          terminal_request=a.get('terminal_request'), shell=a.get('shell', False)),
        'bundle': lambda: signer.bundle(a['bundle']),
        'challenge': lambda: signer.challenge(a['challenge'], now=a['now']),
        'verify': lambda: tokens.verify(TOKENS['publicPem'], a['token'], a['typ']),
    }[case['fn']]
    expect(case, run, tokens.TokenError)


_, CLAIM_CASES = load('claims')


@pytest.mark.parametrize('case', CLAIM_CASES)
def test_claims(case):
    a = case['args']

    def parse_qr():
        s = claims.parse_qr(a['text'])
        return None if s is None else s.__dict__

    def prove():
        p = claims.prove(a['secret'], a['stored'], allow_prefix=a['allowPrefix'])
        return {'ok': p.ok, 'upgrade': p.upgrade}

    def verify_hello():
        r = claims.verify_hello(a['stored'], a['eui'], a['nonce'], a['certSha256'], a['sig'], a['now'])
        return list(r) if r else None

    run = {
        'claim_id': lambda: claims.claim_id(a['value']),
        'eui': lambda: claims.eui(a['value']),
        'commitment': lambda: claims.commitment(a['secret']),
        'scan_commitment': lambda: claims.scan_commitment(a['prefix']),
        'prove': prove,
        'state': lambda: claims.state(a['adopted'], a['collected']),
        'hardware_key': lambda: claims.hardware_key(a['serial']),
        'may_spend': lambda: claims.may_spend(a['uses'], a['maxUses'], a['expiresAt'], revoked=a['revoked'],
                                              again=a['again'], now=a['now']),
        'collect_expired': lambda: claims.collect_expired(a['collectedAt'], a['now']),
        'qr': lambda: claims.qr(a['manager'], a['cid']),
        'offline_qr': lambda: claims.offline_qr(a['manager'], a['cid'], a['eui'], a['stored'], a['board']),
        'parse_qr': parse_qr,
        'hello_message': lambda: claims.hello_message(a['eui'], a['nonce'], a['certSha256']).hex(),
        'sign_hello': lambda: claims.sign_hello(a['stored'], a['eui'], a['nonce'], a['certSha256']),
        'verify_hello': verify_hello,
    }[case['fn']]
    expect(case, run)


_, MGMT_CASES = load('mgmt')


@pytest.mark.parametrize('case', MGMT_CASES)
def test_mgmt(case):
    a = case['args']

    def parse_push():
        p = mqtt.parse_push(a['topic'], a['payload'].encode())
        return None if p is None else p.__dict__

    def parse_state():
        r = mqtt.parse_state(a['topic'], a['payload'].encode())
        return list(r) if r else None

    def request():
        doc = mqtt.request(a['op'], **a['args'])
        assert len(doc.pop('id')) == 32
        return doc

    run = {'parse_push': parse_push, 'parse_state': parse_state, 'request': request}[case['fn']]
    if 'error' in case:
        with pytest.raises(ValueError) as e:
            run()
        assert str(e.value) == case['error'][0]
    else:
        assert run() == case['expect']


_, CONSOLE_CASES = load('console')


@pytest.mark.parametrize('case', CONSOLE_CASES)
def test_console(case):
    a = case['args']
    run = {
        'session_headers': lambda: console.session_headers(a['cookie'], a['csrf']),
        'redacted': lambda: console.redacted(a['body']),
    }[case['fn']]
    expect(case, run)


_, LAN_CASES = load('lan')


def _iso(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _iso(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_iso(v) for v in value]
    return value


@pytest.mark.parametrize('case', LAN_CASES)
def test_lan(case):
    a = case['args']
    at = datetime.fromtimestamp(a['at']).astimezone()
    assert _iso(list(documents.lan(a['report'], at))) == case['expect']


_, WIREGUARD_CASES = load('wireguard')


@pytest.mark.parametrize('case', WIREGUARD_CASES)
def test_wireguard(case):
    assert wireguard.version(case['args']['peers']) == case['expect']


_, FACTS_CASES = load('facts')


@pytest.mark.parametrize('case', FACTS_CASES)
def test_facts(case):
    a = case['args']
    if case['fn'] == 'derive_backhaul':
        assert facts.derive_backhaul(a['facts'], a['current']) == case['expect']
    else:
        assert getattr(facts, case['fn'])(a['value']) == case['expect']


# ── manager ─────────────────────────────────────────────────────────────────

MANAGER = json.loads((VECTORS / 'manager.json').read_text())
CLAIM_DEFAULTS = {'adopted': False, 'collected_at': None, 'revoked': False, 'current': False,
                  'source': 'device', 'expired': False, 'seen': None}
CLAIM_FIELDS = ('claim_id', 'eui', 'commitment', 'adopted', 'collected_at', 'revoked', 'current', 'source',
                'expired')
BAD_CODE = 'That adoption code is not valid.'


class SimWorld:
    """The store and hooks conformance/manager.json scripts, over one world."""

    def __init__(self, case):
        self.now = float(case['now'])
        self.claims = [{**CLAIM_DEFAULTS, **c} for c in case['claims']]
        self.gateways = case['gateways']
        self.codes = case['codes']
        self.spent = {}
        self.events = []

    def find(self, cid):
        return next((r for r in self.claims if r['claim_id'] == cid), None)

    def adopt(self, cid, name=None):
        r = self.find(cid)
        if r is None or r['revoked']:
            return
        for o in self.claims:
            if o['eui'] == r['eui'] and o['claim_id'] != cid and not o['revoked'] and o['adopted']:
                o['revoked'], o['current'] = True, False
        r['adopted'], r['current'] = True, True
        if name is not None:
            r['name'] = name


def sim_claim(r):
    return manager_mod.Claim(**{k: r[k] for k in CLAIM_FIELDS}) if r else None


class SimStore:
    def __init__(self, w):
        self.w = w

    def claim(self, claim_id):
        return sim_claim(self.w.find(claim_id))

    def add_claim(self, claim_id, commitment, eui, *, source, board=None, serial=None, version=None, iccid=None):
        self.w.claims.append({**CLAIM_DEFAULTS, 'claim_id': claim_id, 'commitment': commitment, 'eui': eui,
                              'source': source, 'seen': self.w.now if source == 'device' else None,
                              'board': board, 'serial': serial, 'version': version, 'iccid': iccid})

    def touch_claim(self, claim_id, iccid=None):
        r = self.w.find(claim_id)
        r['seen'] = self.w.now
        if iccid:
            r['iccid'] = iccid

    def forget_quiet_claims(self, eui, quiet_seconds):
        before = self.w.now - quiet_seconds
        self.w.claims = [r for r in self.w.claims if not (
            r['eui'] == eui and not r['adopted'] and (r['seen'] is None or r['seen'] < before))]

    def revoked(self, eui, commitment_prefix):
        return any(r['eui'] == eui and r['revoked'] and r['commitment'].startswith(commitment_prefix)
                   for r in self.w.claims)

    def set_commitment(self, claim_id, commitment):
        self.w.find(claim_id)['commitment'] = commitment

    def collected(self, claim_id):
        r = self.w.find(claim_id)
        if r['collected_at'] is None:
            r['collected_at'] = self.w.now

    def waiting_claim(self, eui):
        return sim_claim(next((r for r in reversed(self.w.claims)
                               if r['eui'] == eui and not r['revoked'] and not r['expired']), None))

    def gateway(self, eui):
        return self.w.gateways.get(eui)


class SimHooks:
    def __init__(self, w):
        self.w = w

    def bundle(self, claim):
        return {'eui': claim.eui, 'org': 'Example', 'mqtt': {'username': claim.eui}}

    def adopt_by_code(self, code, claim, name, labels, client_ip):
        if code == 'FORGETFUL':
            return {}
        spent = self.w.spent.get(code)
        if code not in self.w.codes or (spent is not None and spent != claim.claim_id):
            raise manager_mod.Refusal(BAD_CODE, 403)
        if claim.adopted and spent is None:
            raise manager_mod.Refusal(BAD_CODE, 403)
        if spent is None:
            self.w.spent[code] = claim.claim_id
            self.w.adopt(claim.claim_id, name)
        return {**labels, **self.w.codes[code]}

    def report(self, claim, gateway, cleaned, raw, backhaul, client_ip):
        return {'wifiNetworks': '0123456789abcdef', 'network': None, 'cleaned': cleaned}

    def enroll(self, claim, public_key):
        return {'address': '10.99.0.2/32', 'publicKey': public_key}

    def gateway_call(self, route, claim, body, client_ip):
        if route == 'radios':
            return 200, {'route': route, 'ip': client_ip}
        if route == 'lock':
            raise manager_mod.Refusal('No lock here.', 409, why='test')
        raise manager_mod.Refusal('This manager does not offer that.', 404)


@pytest.mark.parametrize('case', [pytest.param(c, id=c['name']) for c in MANAGER['cases']])
def test_manager(case):
    w = SimWorld(case)
    m = manager_mod.Manager(SimStore(w), SimHooks(w), log=lambda event, detail: w.events.append([event, detail]),
                            clock=lambda: w.now)
    for i, step in enumerate(case['steps']):
        if 'adopt' in step:
            w.adopt(step['adopt'])
            continue
        w.now += step.get('advance', 0)
        if 'scan' in step:
            q = step['scan']
            got = m.scanned(claims.Scanned('https://manager.example', q['claim_id'], q['offline'], q.get('eui'),
                                           q.get('prefix'), q.get('board')))
        else:
            got = m.handle(step['path'], step['body'], step.get('ip'))
        assert list(got) == step['expect'], f'step {i}'
    for cid, fields in case['claimsAfter'].items():
        r = w.find(cid)
        if fields is None:
            assert r is None, cid
        else:
            assert r is not None, cid
            assert {k: r.get(k) for k in fields} == fields, cid
    assert w.events == case['events']


_, HOLDS_CASES = load('holds')


@pytest.mark.parametrize('case', HOLDS_CASES)
def test_holds(case):
    a = case['args']

    def outcome():
        try:
            return {'held': holds.outcome(a['status'], a['body'].encode())}
        except holds.Refused as e:
            assert e.status == a['status']
            return {'reason': e.reason, 'message': str(e)}

    expect(case, {'path': lambda: holds.path(a['serial']), 'outcome': outcome}[case['fn']])
