"""Calling a gateway's own console API as a person (spec/gateway.yaml).

Every setting on a PulzrOS gateway lives behind its console API, with its
validation, audit log, and apply, confirm and roll back. A manager changes a
gateway the way a person at its console would: it signs in as that person
with a one-time token it signs itself (tokens.Signer.sign_in) and calls the
same routes, so the gateway's log names the person, not the manager.

How the bytes reach the gateway is the manager's business: straight over the
management tunnel (HttpTransport), or through a relay of its own. Sessions
are kept per gateway and person for most of their hour, so a page that reads
ten settings signs in once. A manager whose route to a gateway depends on the
request (which relay, whose network) gets a view with `via()` that shares
those sessions.

The transport is the caller's; the headers, bodies and what a sign-in answer
means are the Rust core's, the same as the crate's reqwest wrapper.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Container, Iterator, Mapping
from dataclasses import dataclass, field
from types import EllipsisType
from typing import IO, Any, Protocol

from . import _core

Body = bytes | IO[bytes] | None

SESSION_SECONDS = _core.CONSOLE_SESSION_SECONDS
SECRET_FIELDS = frozenset(_core.CONSOLE_SECRET_FIELDS)


class ConsoleError(Exception):
    """The gateway could not be signed in to or reached. `status` is the HTTP
    status to answer with where a manager relays it."""

    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.message = message
        self.status = status


class Response(Protocol):
    """A gateway's answer, its body still to be read: streamed (a packet
    capture), or whole."""
    status: int
    headers: Mapping[str, str]

    def chunks(self, size: int = 65536) -> Iterator[bytes]: ...

    def close(self) -> None: ...


@dataclass(frozen=True)
class Reply:
    """An answer read whole. A transport may return one from `open`."""
    status: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(_core.console_reply_json(bytes(self.body or b'')))

    def chunks(self, size: int = 65536) -> Iterator[bytes]:
        for i in range(0, len(self.body), size):
            yield self.body[i:i + size]

    def close(self) -> None:
        pass


def read(response: Response) -> Reply:
    """The whole of a response, closed."""
    try:
        return Reply(response.status, response.headers, b''.join(response.chunks()))
    finally:
        response.close()


class Transport(Protocol):
    """Carries one request to one gateway's console and opens its answer.
    `path` starts with /api/; `body` is bytes or a file to stream."""

    def open(self, gateway: str, method: str, path: str, body: Body,
             headers: Mapping[str, str]) -> Response: ...


@dataclass
class _Streamed:
    status: int
    headers: Mapping[str, str]
    _response: Any

    def chunks(self, size: int = 65536) -> Iterator[bytes]:
        return self._response.iter_content(size)

    def close(self) -> None:
        self._response.close()


@dataclass
class HttpTransport:
    """Straight to the console at the URL `base(gateway)` gives: over the
    management tunnel, `http://<tunnel address>:<tunnelConsolePort>`."""
    base: Callable[[str], str]
    timeout: float = 30
    verify: bool | str = True

    def open(self, gateway: str, method: str, path: str, body: Body,
             headers: Mapping[str, str]) -> Response:
        import requests
        try:
            r = requests.request(method, self.base(gateway).rstrip('/') + path, data=body,
                                 headers=dict(headers), timeout=self.timeout, verify=self.verify,
                                 allow_redirects=False, stream=True)
        except requests.RequestException as e:
            raise ConsoleError(f'The gateway could not be reached: {e.__class__.__name__}.') from None
        return _Streamed(r.status_code, r.headers, r)


def session_headers(cookie: str, csrf: str | None = None) -> dict:
    """The cookie, and for a POST the CSRF header, a console session is used
    with. Both names: gateways from before the rename read the parkeze_ ones."""
    return dict(_core.console_session_headers(cookie, csrf))


def redacted(body: Mapping[str, Any] | None) -> dict:
    """A request body fit for an audit log: never a passphrase, a password or
    a token, at the top level or one level in."""
    return json.loads(_core.console_redacted(json.dumps(dict(body or {}), default=str)))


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
    allowed: Container[tuple[str, str]] | None = None
    _sessions: dict = field(default_factory=dict, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def via(self, transport: Transport | None = None, *,
            allowed: Container[tuple[str, str]] | None | EllipsisType = ...) -> Console:
        """This console through another transport, or with other allowed
        routes, sharing its sessions: for a route to the gateway that is
        decided per request, or a caller with routes of its own."""
        view = Console(transport or self.transport, self.token,
                       self.allowed if allowed is ... else allowed)
        view._sessions, view._lock = self._sessions, self._lock
        return view

    def _check(self, method: str, path: str) -> None:
        if self.allowed is not None and (method, path) not in self.allowed:
            raise ConsoleError(_core.CONSOLE_NOT_ALLOWED, status=404)

    def sign_in(self, gateway: str, subject: str) -> dict:
        reply = read(self.transport.open(gateway, 'POST', '/api/auth/sso',
                                         _core.console_sign_in_body(self.token(gateway, subject)),
                                         {'Content-Type': 'application/json'}))
        try:
            cookie, csrf = _core.console_sign_in_outcome(reply.status, reply.headers.get('Set-Cookie') or '',
                                                         bytes(reply.body))
        except _core.Refused as e:
            raise ConsoleError(*e.args) from None
        return {'cookie': cookie, 'csrf': csrf, 'expires': time.monotonic() + SESSION_SECONDS}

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
        reply = read(self.open(gateway, subject, method, path, body, query))
        return reply.status, reply.json()

    def open(self, gateway: str, subject: str, method: str, path: str, body: Any = None,
             query: str | None = None) -> Response:
        """call(), with the answer left open for the caller to stream (a
        packet capture) and close."""
        method = method.upper()
        self._check(method, path)
        data = _core.console_request_body(method, json.dumps(body or {}, default=str))
        url = _core.console_api_path(path, query)
        for attempt in (0, 1):
            session = self.session(gateway, subject, fresh=attempt == 1)
            headers = dict(_core.console_request_headers(method, session['cookie'], session['csrf']))
            response = self.transport.open(gateway, method, url, data, headers)
            if response.status != 401 or attempt == 1:
                return response
            response.close()
        raise AssertionError('unreachable')

    def upload(self, gateway: str, subject: str, path: str, data: bytes | IO[bytes],
               headers: Mapping[str, str] | None = None) -> tuple[int, Any]:
        """A streamed POST, such as a firmware image to system/firmware. Not
        retried after a 401: a stream cannot be sent twice."""
        self._check('POST', path)
        session = self.session(gateway, subject)
        reply = read(self.transport.open(gateway, 'POST', f'/api/{path}', data, {
            'Content-Type': 'application/octet-stream', 'Accept': 'application/json',
            **session_headers(session['cookie'], session['csrf']), **(headers or {})}))
        return reply.status, reply.json()
