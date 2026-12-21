import json

import pytest

from pulzros_manager.console import Console, ConsoleError, Reply, redacted
from pulzros_manager.tokens import Signer

EUI = '9483c4fffe18a2b0'


class Gateway:
    """A console that signs in once per token and expires sessions on demand."""

    def __init__(self):
        self.sessions = {}
        self.calls = []

    def send(self, gateway, method, path, body, headers):
        self.calls.append((method, path, dict(headers)))
        if path == '/api/auth/sso':
            n = str(len(self.sessions) + 1) * 8
            self.sessions[n] = 'csrf' + n
            return Reply(200, {'Set-Cookie': f'pulzr_session={n}; Path=/; HttpOnly'},
                         json.dumps({'subject': 'pat', 'csrf': 'csrf' + n}).encode())
        cookie = headers.get('Cookie', '').split('pulzr_session=')[1].split(';')[0]
        if cookie not in self.sessions:
            return Reply(401, {}, b'{"error": "Sign in."}')
        if method == 'POST' and headers.get('X-Pulzr-CSRF') != self.sessions[cookie]:
            return Reply(403, {}, b'{"error": "CSRF"}')
        return Reply(200, {}, json.dumps({'path': path, 'body': json.loads(body) if body else None}).encode())


def test_calls_sign_in_once_and_again_after_a_reboot():
    gateway, signer = Gateway(), Signer.generate()
    console = Console(gateway, lambda eui, subject: signer.sign_in(eui, subject))
    assert console.call(EUI, 'pat', 'GET', 'lorawan/status') == (200, {'path': '/api/lorawan/status', 'body': None})
    assert console.call(EUI, 'pat', 'POST', 'bluetooth', {'enabled': True})[1]['body'] == {'enabled': True}
    assert sum(1 for c in gateway.calls if c[1] == '/api/auth/sso') == 1
    gateway.sessions.clear()  # rebooted
    assert console.call(EUI, 'pat', 'GET', 'gnss')[0] == 200
    assert sum(1 for c in gateway.calls if c[1] == '/api/auth/sso') == 2


def test_allowed_routes():
    console = Console(Gateway(), lambda e, s: 'x', allowed=frozenset({('GET', 'gnss')}))
    with pytest.raises(ConsoleError):
        console.call(EUI, 'pat', 'POST', 'system/reboot')


def test_a_refused_sign_in():
    class Refusing:
        def send(self, *a):
            return Reply(401, {}, b'{"error": "That handoff token is not valid."}')
    with pytest.raises(ConsoleError, match='not valid'):
        Console(Refusing(), lambda e, s: 'x').call(EUI, 'pat', 'GET', 'gnss')


def test_redacted():
    assert redacted({'ssid': 'x', 'key': 'secret', 'eap': {'identity': 'i', 'password': 'p'}}) == \
        {'ssid': 'x', 'eap': {'identity': 'i'}}
