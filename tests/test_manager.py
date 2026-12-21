"""The gateway routes end to end, on the reference store."""

import pytest

from pulzros_manager import claims
from pulzros_manager.manager import Manager, Refusal
from pulzros_manager.reference.store import SqliteStore

EUI = '9483c4fffe18a2b0'


class Hooks:
    def __init__(self):
        self.reports = []

    def bundle(self, claim):
        return {'eui': claim.eui, 'org': 'Example', 'recoveryPublicKey': 'PEM',
                'mqtt': {'host': 'mqtt.example.net', 'username': claim.eui, 'password': 'p' * 32}}

    def adopt_by_code(self, code, eui, ip):
        raise Refusal('That code is not valid.', 403)

    def report(self, claim, gateway, cleaned, raw, backhaul, ip):
        self.reports.append(cleaned)
        return {'wifiNetworks': '0123456789abcdef', 'network': None}

    def enroll(self, claim, key):
        return {'address': '10.99.0.2/32'}

    def gateway_call(self, route, claim, body, ip):
        return 200, {'route': route}


@pytest.fixture
def world(tmp_path):
    store = SqliteStore(str(tmp_path / 'm.db'))
    clock = [1797600000.0]
    manager = Manager(store, Hooks(), clock=lambda: clock[0])
    return store, manager, clock


def register(manager, eui=EUI):
    cid, secret, commitment = claims.new_claim()
    assert manager.handle('claim/register', {'claimId': cid, 'commitment': commitment, 'eui': eui}) == \
        (200, {'claimId': cid, 'state': 'pending'})
    return cid, secret


def test_adoption(world):
    store, manager, clock = world
    cid, secret = register(manager)
    assert manager.handle('claim/poll', {'claimId': cid, 'secret': secret}) == (200, {'state': 'pending'})
    store.adopt(cid, 'Bench')
    status, bundle = manager.handle('claim/poll', {'claimId': cid, 'secret': secret})
    assert status == 200 and bundle['state'] == 'adopted' and bundle['mqtt']['username'] == EUI
    # A second poll within the window, for an answer lost on a bad link.
    assert manager.handle('claim/poll', {'claimId': cid, 'secret': secret})[0] == 200


def test_the_bundle_is_collected_once(world, monkeypatch):
    store, manager, _ = world
    cid, secret = register(manager)
    store.adopt(cid, None)
    manager.handle('claim/poll', {'claimId': cid, 'secret': secret})
    manager.clock = lambda: store.claim(cid).collected_at + claims.COLLECT_RETRY + 1
    assert manager.handle('claim/poll', {'claimId': cid, 'secret': secret}) == \
        (409, {'error': 'This gateway collected its bundle already.', 'state': 'collected'})


def test_refusals_are_the_exact_sentences(world):
    store, manager, _ = world
    cid, secret = register(manager)
    assert manager.handle('claim/poll', {'claimId': cid, 'secret': 'wrong'}) == (404, {'error': 'No such claim.'})
    assert manager.handle('claim/poll', {'claimId': '0000-0000-0000', 'secret': 's'}) == \
        (404, {'error': 'No such claim.'})
    # Not adopted yet: the same answer as a wrong secret.
    assert manager.handle('report', {'claimId': cid, 'secret': secret, 'facts': {}}) == \
        (404, {'error': 'No such gateway.'})
    store.adopt(cid, None)
    assert manager.handle('report', {'claimId': cid, 'secret': 'wrong'}) == (404, {'error': 'No such gateway.'})
    assert manager.handle('report', {'claimId': 'x', 'secret': 'y'})[0] == 400


def test_reregistering(world):
    store, manager, _ = world
    cid, secret = register(manager)
    commitment = claims.commitment(secret)
    assert manager.handle('claim/register', {'claimId': cid, 'commitment': commitment, 'eui': EUI}) == \
        (200, {'claimId': cid, 'state': 'pending'})
    _, _, other = claims.new_claim()
    assert manager.handle('claim/register', {'claimId': cid, 'commitment': other, 'eui': EUI})[0] == 409
    for bad in ({'claimId': 'x', 'commitment': other, 'eui': EUI},
                {'claimId': cid, 'commitment': 'x', 'eui': EUI},
                {'claimId': cid, 'commitment': other, 'eui': 'x'}):
        assert manager.handle('claim/register', bad)[0] == 400


def test_reports(world, example):
    store, manager, _ = world
    cid, secret = register(manager)
    store.adopt(cid, None)
    body = example('report.json') | {'claimId': cid, 'secret': secret}
    body['facts']['org'] = 'stolen'
    status, answer = manager.handle('report', body)
    assert status == 200
    assert answer == {'state': 'adopted', 'eui': EUI, 'backhaul': 'ethernet', 'wifiNetworks': '0123456789abcdef'}
    assert 'org' not in manager.hooks.reports[0]


def test_a_new_adoption_revokes_the_old_claim(world):
    store, manager, _ = world
    first, first_secret = register(manager)
    store.adopt(first, None)
    second, second_secret = register(manager)
    store.adopt(second, None)
    assert manager.handle('report', {'claimId': first, 'secret': first_secret})[1] == {'error': 'No such gateway.'}
    assert manager.handle('report', {'claimId': second, 'secret': second_secret})[0] == 200
    # The revoked secret cannot come back under a new id.
    cid, _, _ = claims.new_claim()
    assert manager.handle('claim/register', {'claimId': cid, 'commitment': claims.commitment(first_secret),
                                             'eui': EUI})[0] == 409


def test_release(world):
    store, manager, _ = world
    cid, secret = register(manager)
    store.adopt(cid, None)
    assert store.release(EUI)
    assert manager.handle('report', {'claimId': cid, 'secret': secret}) == (404, {'error': 'No such gateway.'})
    assert manager.handle('claim/poll', {'claimId': cid, 'secret': secret}) == (404, {'error': 'No such claim.'})


def test_an_offline_scan(world):
    store, manager, _ = world
    cid, secret, commitment = claims.new_claim()
    qr = claims.parse_qr(claims.offline_qr('https://m.example', cid, EUI, commitment, 'board'))
    assert manager.scanned(qr) == (200, {'claimId': cid, 'state': 'pending'})
    store.adopt(cid, None)
    assert manager.handle('claim/poll', {'claimId': cid, 'secret': secret})[0] == 200
    assert store.claim(cid).commitment == commitment


def test_gateway_calls_and_tunnel(world):
    store, manager, _ = world
    cid, secret = register(manager)
    store.adopt(cid, None)
    proof = {'claimId': cid, 'secret': secret}
    assert manager.handle('syslog', proof | {'lines': []}) == (200, {'route': 'syslog'})
    assert manager.handle('wireguard/enroll', proof | {'publicKey': 'x'})[0] == 400
    key = 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg='
    assert manager.handle('wireguard/enroll', proof | {'publicKey': key}) == (200, {'address': '10.99.0.2/32'})
    assert manager.handle('adopt', {'code': 'ABC', 'eui': EUI}) == (403, {'error': 'That code is not valid.'})
    assert manager.handle('nothing', {})[0] == 404


def test_hello(world):
    store, manager, clock = world
    cid, secret = register(manager)
    nonce = f'{int(clock[0])}.n'
    sig = claims.sign_hello(claims.commitment(secret), EUI, nonce)
    assert manager.handle('claim/hello', {'eui': EUI, 'nonce': nonce, 'sig': sig}) == \
        (200, {'verified': True, 'claimId': cid, 'state': 'pending'})
    assert manager.handle('claim/hello', {'eui': EUI, 'nonce': nonce, 'sig': '0' * 64})[0] == 403
