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

    def open(self, gateway, method, path, body, headers):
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
        if isinstance(body, bytes):
            body = json.loads(body)
        elif body is not None and not isinstance(body, bytes):
            body = body.read().decode()
        return Reply(200, {}, json.dumps({'path': path, 'body': body}).encode())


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
        def open(self, *a):
            return Reply(401, {}, b'{"error": "That handoff token is not valid."}')
    with pytest.raises(ConsoleError, match='not valid'):
        Console(Refusing(), lambda e, s: 'x').call(EUI, 'pat', 'GET', 'gnss')


def test_views_share_sessions_and_keep_their_own_routes():
    gateway, signer = Gateway(), Signer.generate()
    console = Console(gateway, lambda eui, subject: signer.sign_in(eui, subject), allowed=frozenset({('GET', 'gnss')}))
    console.call(EUI, 'pat', 'GET', 'gnss')
    capture = console.via(allowed={('GET', 'capture/download'): None})
    assert capture.call(EUI, 'pat', 'GET', 'capture/download', query='id=1')[0] == 200
    with pytest.raises(ConsoleError):
        capture.call(EUI, 'pat', 'GET', 'gnss')
    other = Gateway()
    other.sessions = gateway.sessions
    assert console.via(other).call(EUI, 'pat', 'GET', 'gnss')[0] == 200
    assert other.calls == [('GET', '/api/gnss', other.calls[0][2])]  # signed in already
    assert sum(1 for c in gateway.calls if c[1] == '/api/auth/sso') == 1


def test_an_open_answer_streams_and_a_401_is_closed_before_the_retry():
    closed = []

    class Streaming(Gateway):
        def open(self, gateway, method, path, body, headers):
            reply = super().open(gateway, method, path, body, headers)

            class Open:
                status, headers = reply.status, reply.headers

                def chunks(self, size=65536):
                    yield from (reply.body[:3], reply.body[3:])

                def close(self):
                    closed.append(reply.status)
            return Open()

    gateway, signer = Streaming(), Signer.generate()
    console = Console(gateway, lambda eui, subject: signer.sign_in(eui, subject))
    console.call(EUI, 'pat', 'GET', 'gnss')
    gateway.sessions.clear()
    closed.clear()
    response = console.open(EUI, 'pat', 'GET', 'capture/download', query='id=1')
    assert json.loads(b''.join(response.chunks()))['path'] == '/api/capture/download?id=1'
    assert closed == [401, 200]  # the 401, then the sign-in; the answer is the caller's to close
    response.close()
    assert closed[-1] == 200


def test_an_upload_streams_a_file_and_keeps_to_the_allowed_routes():
    import io
    gateway, signer = Gateway(), Signer.generate()
    console = Console(gateway, lambda eui, subject: signer.sign_in(eui, subject),
                      allowed=frozenset({('POST', 'system/firmware')}))
    status, answer = console.upload(EUI, 'pat', 'system/firmware', io.BytesIO(b'image'),
                                     {'X-Pulzr-Manifest': 'm'})
    assert (status, answer['body']) == (200, 'image')
    assert gateway.calls[-1][2]['X-Pulzr-Manifest'] == 'm'
    with pytest.raises(ConsoleError):
        console.upload(EUI, 'pat', 'system/reboot', b'')


def test_redacted():
    assert redacted({'ssid': 'x', 'key': 'secret', 'eap': {'identity': 'i', 'password': 'p'}}) == \
        {'ssid': 'x', 'eap': {'identity': 'i'}}


def test_odd_numbers_and_strings_cross():
    """What Python's json reads, a reply may carry: NaN, 1e309, a lone
    surrogate. Each is null (U+FFFD in a string), never the whole answer."""
    reply = Reply(200, {}, b'{"a": NaN, "b": 1e309, "c": "x\\ud800", "d": 1}')
    assert reply.json() == {'a': None, 'b': None, 'c': 'x\ufffd', 'd': 1}
    assert redacted({'level': float('nan'), 'password': 'p', 'name': 'n\udc00'}) == {
        'level': None, 'name': 'n\ufffd'}
