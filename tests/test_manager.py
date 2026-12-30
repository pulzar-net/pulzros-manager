"""The gateway routes end to end, on the reference store."""

import pytest

from pulzros_manager import claims
from pulzros_manager.manager import Manager, Refusal
from pulzros_manager.reference.store import SqliteStore

EUI = '9483c4fffe18a2b0'


class Hooks:
    def __init__(self):
        self.reports = []
        self.store = None
        self.codes = {'GOOD-CODE-0001': {'site': 'Lot 4'}}
        self.spent = {}

    def bundle(self, claim):
        return {'eui': claim.eui, 'org': 'Example', 'recoveryPublicKey': 'PEM',
                'mqtt': {'host': 'mqtt.example.net', 'username': claim.eui, 'password': 'p' * 32}}

    def adopt_by_code(self, code, claim, name, labels, ip):
        if code == 'FORGETFUL':
            return {}
        if code not in self.codes or self.spent.get(code, claim.claim_id) != claim.claim_id:
            raise Refusal('That adoption code is not valid.', 403)
        if claim.adopted and code not in self.spent:
            raise Refusal('That adoption code is not valid.', 403)
        if code not in self.spent:
            self.spent[code] = claim.claim_id
            self.store.adopt(claim.claim_id, name)
        return {**labels, **self.codes[code]}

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
    hooks = Hooks()
    hooks.store = store
    manager = Manager(store, hooks, clock=lambda: clock[0])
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


def scan(manager, store):
    """A claim made from an offline QR and adopted, its gateway unheard of."""
    cid, secret, commitment = claims.new_claim()
    manager.scanned(claims.parse_qr(claims.offline_qr('https://m.example', cid, EUI, commitment, 'board')))
    store.adopt(cid, None)
    return cid, secret, commitment


def test_a_scanned_gateway_registers_before_it_polls(world):
    """It does so whenever it first has internet, with the whole commitment."""
    store, manager, _ = world
    cid, secret, commitment = scan(manager, store)
    register = {'claimId': cid, 'eui': EUI}
    assert manager.handle('claim/register', register | {'commitment': 'f' * 64})[0] == 409
    # The QR's digits and an ending of one's own: taken, and nothing kept of it.
    assert manager.handle('claim/register', register | {'commitment': commitment[:24] + 'f' * 40})[0] == 200
    assert store.claim(cid).commitment == claims.scan_commitment(commitment[:24])
    assert manager.handle('claim/register', register | {'commitment': commitment}) == \
        (200, {'claimId': cid, 'state': 'adopted'})
    assert manager.handle('claim/poll', {'claimId': cid, 'secret': secret})[0] == 200
    assert store.claim(cid).commitment == commitment


@pytest.mark.parametrize('route,body', [('report', {'facts': {}}), ('syslog', {'lines': []}), ('claim/poll', {})])
def test_a_scanned_gateway_with_a_carried_bundle(world, route, body):
    """Its bundle was collected for it, so its first proof may be anything."""
    store, manager, _ = world
    cid, secret, commitment = scan(manager, store)
    store.collected(cid)
    assert manager.handle(route, body | {'claimId': cid, 'secret': 'not it'})[0] == 404
    assert store.claim(cid).commitment != commitment
    assert manager.handle(route, body | {'claimId': cid, 'secret': secret})[0] == 200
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
    from pulzros_manager.manager import NO_CLAIM_FOR_CODE
    assert manager.handle('adopt', {'code': 'ABC', 'eui': EUI}) == (400, {'error': NO_CLAIM_FOR_CODE})
    assert manager.handle('nothing', {})[0] == 404


def test_hello(world):
    store, manager, clock = world
    cid, secret = register(manager)
    nonce = f'{int(clock[0])}.n'
    sig = claims.sign_hello(claims.commitment(secret), EUI, nonce)
    assert manager.handle('claim/hello', {'eui': EUI, 'nonce': nonce, 'sig': sig}) == \
        (200, {'verified': True, 'claimId': cid, 'state': 'pending'})
    assert manager.handle('claim/hello', {'eui': EUI, 'nonce': nonce, 'sig': '0' * 64})[0] == 403


def test_adoption_by_code(world, monkeypatch):
    """A code adopts the gateway's own claim, as a scan does; the answer is
    the poll's bundle and the labels, the code's winning."""
    store, manager, clock = world
    monkeypatch.setattr('time.time', lambda: clock[0])
    cid, secret = register(manager)
    ask = {'code': 'good-code-0001', 'eui': EUI, 'claimId': cid, 'secret': secret, 'name': 'Bench',
           'labels': {'site': 'mine', 'row': '3'}}
    # Every way of not being this gateway's claim is one refusal, and spends nothing.
    assert manager.handle('adopt', ask | {'secret': 'wrong'}) == (404, {'error': claims.NO_SUCH_CLAIM})
    assert manager.handle('adopt', ask | {'eui': '0' * 16}) == (404, {'error': claims.NO_SUCH_CLAIM})
    assert manager.handle('adopt', ask | {'labels': {'Bad': 'x'}}) == (400, {'error': "'Bad' is not a label name."})
    assert manager.handle('adopt', ask | {'code': ''})[0] == 400
    assert manager.handle('adopt', ask | {'code': 'NOPE'}) == (403, {'error': 'That adoption code is not valid.'})
    status, bundle = manager.handle('adopt', ask)
    assert status == 200 and bundle['state'] == 'adopted' and bundle['mqtt']['username'] == EUI
    assert bundle['labels'] == {'site': 'Lot 4', 'row': '3'}
    assert store.claim(cid).adopted
    # The same request again, for an answer lost on a bad link.
    assert manager.handle('adopt', ask)[0] == 200
    # Another gateway cannot spend it.
    other, other_secret = register(manager, 'a' * 16)
    assert manager.handle('adopt', ask | {'eui': 'a' * 16, 'claimId': other, 'secret': other_secret}) == \
        (403, {'error': 'That adoption code is not valid.'})
    # Past the retry window the secret no longer buys a broker password.
    clock[0] += 3600
    assert manager.handle('adopt', ask)[0] == 409


def test_an_expired_claim_spends_no_code(world, monkeypatch):
    store, manager, clock = world
    monkeypatch.setattr('time.time', lambda: clock[0])
    cid, secret = register(manager)
    clock[0] += 91 * 86400
    ask = {'code': 'GOOD-CODE-0001', 'eui': EUI, 'claimId': cid, 'secret': secret}
    assert manager.handle('adopt', ask) == (404, {'error': claims.NO_SUCH_CLAIM})
    assert 'GOOD-CODE-0001' not in manager.hooks.spent


def test_labels():
    assert claims.labels(None) == {}
    assert claims.labels({'site': 'Lot 4'}) == {'site': 'Lot 4'}
    for bad in ([], {'a': 1}, {'a': 'x\ny'}, {f'k{i}': 'v' for i in range(33)}, {'a': {1, 2}}):
        with pytest.raises(ValueError):
            claims.labels(bad)


def test_a_hook_that_does_not_adopt_hands_over_nothing(world):
    """No bundle, and no broker password, for a claim nobody adopted."""
    store, manager, _ = world
    cid, secret = register(manager)
    status, answer = manager.handle('adopt', {'code': 'FORGETFUL', 'eui': EUI, 'claimId': cid, 'secret': secret})
    assert status == 500 and 'mqtt' not in answer
    assert not store.claim(cid).adopted


def test_a_claim_adopted_by_scan_spends_no_code(world):
    store, manager, _ = world
    cid, secret = register(manager)
    store.adopt(cid, None)
    ask = {'code': 'GOOD-CODE-0001', 'eui': EUI, 'claimId': cid, 'secret': secret}
    assert manager.handle('adopt', ask) == (403, {'error': 'That adoption code is not valid.'})
    assert 'GOOD-CODE-0001' not in manager.hooks.spent


def test_a_report_hands_the_hook_the_stores_own_gateway(tmp_path):
    import uuid
    from datetime import UTC, datetime
    from decimal import Decimal

    seen_at = datetime(2026, 12, 29, 7, 28, 0, tzinfo=UTC)
    row = {'eui': EUI, 'backhaul': 'wifi', 'id': uuid.UUID(int=7), 'seen': seen_at}

    class RowStore(SqliteStore):
        def gateway(self, eui):
            return row if eui == EUI else None

    class RowHooks(Hooks):
        def report(self, claim, gateway, cleaned, raw, backhaul, ip):
            assert gateway is row
            return {'network': {'since': seen_at, 'id': gateway['id'], 'cost': Decimal('1.50')}}

    store = RowStore(str(tmp_path / 'm.db'))
    hooks = RowHooks()
    hooks.store = store
    manager = Manager(store, hooks)
    cid, secret = register(manager)
    store.adopt(cid, None)
    assert manager.handle('report', {'claimId': cid, 'secret': secret, 'facts': {'modemPresent': True}}) == \
        (200, {'state': 'adopted', 'eui': EUI, 'backhaul': 'wifi',
               'network': {'since': 'Tue, 29 Dec 2026 07:28:00 GMT', 'id': str(uuid.UUID(int=7)), 'cost': '1.50'}})
