"""The holds client against a manager that is a handler in this process."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pulzros_manager.holds import Holds, Refused

pytest.importorskip('requests')
KEY = 'a-key'


@pytest.fixture
def manager():
    asked, answers = [], []

    class Handler(BaseHTTPRequestHandler):
        def _any(self):
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
            asked.append((self.command, self.path, self.headers['Authorization'], json.loads(body) if body else None))
            status, answer = answers.pop(0)
            data = json.dumps(answer).encode()
            self.send_response(status)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_PUT = do_DELETE = _any

        def log_message(self, *_):
            pass

    server = HTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield Holds(f'http://127.0.0.1:{server.server_port}/api/v1/gateway-ops/', KEY), asked, answers
    server.shutdown()
    server.server_close()


def test_holding_and_letting_go(manager):
    holds, asked, answers = manager
    answers += [(200, {'serial': 'ac1f092636ed', 'held': True}), (200, {'serial': 'ac1f092636ed', 'held': False})]
    assert holds.hold('AC1F092636ED', board='rpi4') is True
    assert holds.release('AC1F092636ED') is False
    where = '/api/v1/gateway-ops/holds/ac1f092636ed'
    assert asked == [('PUT', where, f'Bearer {KEY}', {'board': 'rpi4'}), ('DELETE', where, f'Bearer {KEY}', None)]


def test_refusals(manager):
    holds, asked, answers = manager
    answers.append((409, {'error': 'Another organization holds that hardware.', 'reason': 'held'}))
    with pytest.raises(Refused) as refused:
        holds.hold('ac1f092636ed')
    assert (refused.value.status, refused.value.reason) == (409, 'held')
    with pytest.raises(Refused) as refused:
        holds.hold('000000000000')
    assert refused.value.reason == 'serial'
    assert len(asked) == 1, 'a serial that names nothing is not asked about'


def test_listing(manager):
    holds, _, answers = manager
    one = {'serial': 'ac1f092636ed', 'board': None, 'eui': None, 'source': 'redirect',
           'createdAt': '2026-12-30T07:00:00+00:00'}
    answers += [(200, {'result': [one]}), (401, {'error': 'Missing bearer token'}), (200, {'no': 'result'})]
    assert holds.list() == [one]
    for status in (401, 502):
        with pytest.raises(Refused) as refused:
            holds.list()
        assert refused.value.status == status


def test_an_unreachable_manager_and_the_key():
    holds = Holds('http://127.0.0.1:1/api/v1/gateway-ops', KEY, timeout=2)
    with pytest.raises(Refused) as refused:
        holds.hold('ac1f092636ed')
    assert (refused.value.status, refused.value.reason) == (502, None)
    assert KEY not in repr(holds) + str(refused.value)
