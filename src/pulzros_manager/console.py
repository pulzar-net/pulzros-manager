"""Calling a gateway's own console API as a person (spec/gateway.yaml).

Every setting on a PulzrOS gateway lives behind its console API, with its
validation, audit log, and apply, confirm and roll back. A manager changes a
gateway the way a person at its console would: it signs in as that person
with a one-time token it signs itself (tokens.Signer.sign_in) and calls the
same routes, so the gateway's log names the person, not the manager.

How the bytes reach the gateway is the manager's business: straight over the
management tunnel (HttpTransport), or through a relay of its own. Sessions
are kept per gateway and person for most of their hour, so a page that reads
ten settings signs in once.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

SESSION_SECONDS = 50 * 60
SECRET_FIELDS = frozenset({'key', 'password', 'token'})
_SESSION = re.compile(r'(?:pulzr|parkeze)_session=([0-9a-f]+)')


class ConsoleError(Exception):
    """The gateway could not be signed in to or reached. `status` is the HTTP
    status to answer with where a manager relays it."""

    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.message = message
        self.status = status


@dataclass(frozen=True)
class Reply:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        try:
            return json.loads(self.body or b'{}')
        except ValueError:
            return {}


class Transport(Protocol):
    """Carries one request to one gateway's console and back. `path` starts
    with /api/."""

    def send(self, gateway: str, method: str, path: str, body: bytes | None,
             headers: Mapping[str, str]) -> Reply: ...


@dataclass
class HttpTransport:
    """Straight to the console at the URL `base(gateway)` gives: over the
    management tunnel, `http://<tunnel address>:<tunnelConsolePort>`."""
    base: Callable[[str], str]
    timeout: float = 30
    verify: bool | str = True

    def send(self, gateway: str, method: str, path: str, body: bytes | None,
             headers: Mapping[str, str]) -> Reply:
        import requests
        try:
            r = requests.request(method, self.base(gateway).rstrip('/') + path, data=body,
                                 headers=dict(headers), timeout=self.timeout, verify=self.verify,
                                 allow_redirects=False)
        except requests.RequestException as e:
            raise ConsoleError(f'The gateway could not be reached: {e.__class__.__name__}.') from None
        return Reply(r.status_code, r.headers, r.content)


def session_headers(cookie: str, csrf: str | None = None) -> dict:
    """The cookie, and for a POST the CSRF header, a console session is used
    with. Both names: gateways from before the rename read the parkeze_ ones."""
    headers = {'Cookie': f'pulzr_session={cookie}; parkeze_session={cookie}'}
    if csrf:
        headers.update({'X-Pulzr-CSRF': csrf, 'X-Parkeze-CSRF': csrf})
    return headers


def redacted(body: Mapping[str, Any] | None) -> dict:
    """A request body fit for an audit log: never a passphrase, a password or
    a token, at the top level or one level in."""
    shown: dict = {}
    for k, v in (body or {}).items():
        if k in SECRET_FIELDS:
            continue
        if isinstance(v, dict):
            v = {ik: iv for ik, iv in v.items() if ik not in SECRET_FIELDS}
        shown[k] = v
    return shown


@dataclass
class Console:
    """Signed-in calls to gateways' console APIs.

    `token(gateway, subject)` returns a sign-in token for that person on that
    gateway: `Signer.sign_in` for a manager that holds its key, or a call to
    the service that does. `allowed`, when given, is the (method, path) pairs
    this client may call; anything else is refused before it leaves.
    """
    transport: Transport
    token: Callable[[str, str], str]
    allowed: frozenset[tuple[str, str]] | None = None
    _sessions: dict = field(default_factory=dict, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def sign_in(self, gateway: str, subject: str) -> dict:
        reply = self.transport.send(gateway, 'POST', '/api/auth/sso',
                                    json.dumps({'token': self.token(gateway, subject)}).encode(),
                                    {'Content-Type': 'application/json'})
        answer = reply.json()
        if reply.status != 200:
            raise ConsoleError((answer.get('error') if isinstance(answer, dict) else None)
                               or f'The gateway refused the sign-in ({reply.status}).')
        cookie = _SESSION.search(reply.headers.get('Set-Cookie') or '')
        csrf = answer.get('csrf') if isinstance(answer, dict) else None
        if not cookie or not csrf:
            raise ConsoleError('The gateway did not start a console session.')
        return {'cookie': cookie.group(1), 'csrf': csrf, 'expires': time.monotonic() + SESSION_SECONDS}

    def session(self, gateway: str, subject: str, fresh: bool = False) -> dict:
        key = (gateway, subject)
        with self._lock:
            held = self._sessions.get(key)
            if held and not fresh and time.monotonic() < held['expires']:
                return held
        session = self.sign_in(gateway, subject)
        with self._lock:
            self._sessions[key] = session
        return session

    def forget(self, gateway: str) -> None:
        """Drop every session held on a gateway: after a reboot, a transfer."""
        with self._lock:
            for key in [k for k in self._sessions if k[0] == gateway]:
                del self._sessions[key]

    def call(self, gateway: str, subject: str, method: str, path: str, body: Any = None,
             query: str | None = None) -> tuple[int, Any]:
        """(status, answer) from the gateway's /api/<path>, as `subject`.

        A 401 signs in again once: the gateway rebooted, or the session ran
        out. `query` is appended as given, so build it from checked values.
        """
        method = method.upper()
        if self.allowed is not None and (method, path) not in self.allowed:
            raise ConsoleError('Not available from this manager.', status=404)
        data = json.dumps(body or {}).encode() if method == 'POST' else None
        url = f'/api/{path}' + (f'?{query}' if query else '')
        reply = None
        for attempt in (0, 1):
            session = self.session(gateway, subject, fresh=attempt == 1)
            headers = {'Accept': 'application/json',
                       **session_headers(session['cookie'], session['csrf'] if method == 'POST' else None)}
            if method == 'POST':
                headers['Content-Type'] = 'application/json'
            reply = self.transport.send(gateway, method, url, data, headers)
            if reply.status != 401:
                break
        assert reply is not None
        return reply.status, reply.json()

    def upload(self, gateway: str, subject: str, path: str, data: bytes,
               headers: Mapping[str, str] | None = None) -> tuple[int, Any]:
        """A streamed POST, such as a firmware image to system/firmware."""
        session = self.session(gateway, subject)
        reply = self.transport.send(gateway, 'POST', f'/api/{path}', data, {
            'Content-Type': 'application/octet-stream', 'Accept': 'application/json',
            **session_headers(session['cookie'], session['csrf']), **(headers or {})})
        return reply.status, reply.json()
