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

from pulzros_manager import claims, console, documents, mqtt, seal, tokens, wireguard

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
        with pytest.raises(ValueError, match=case['error'][0]):
            run()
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


SEAL, SEAL_CASES = load('seal')


@pytest.mark.parametrize('case', SEAL_CASES)
def test_seal(case):
    sealer = seal.Sealer(SEAL['key'])
    a = case['args']
    run = {
        'open': lambda: sealer.open(a['sealed']),
        'open_for': lambda: sealer.open_for(a['sealed'], a['record']),
        'fingerprint': lambda: seal.fingerprint(a['plaintext']),
    }[case['fn']]
    if 'error' in case:
        with pytest.raises(seal.SecretsUnavailable):
            run()
    else:
        assert run() == case['expect']
