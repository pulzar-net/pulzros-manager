"""The management channel: asking a gateway over MQTT, and hearing what it
pushes (spec/mgmt.yaml).

A PulzrOS gateway holds one broker connection. On it, its agent answers a
closed list of operations, pushes documents when they change, and keeps a
retained state document:

    parkeze/gateway/<eui>/mgmt/request    the manager publishes {id, op, ...}
    parkeze/gateway/<eui>/mgmt/response   the gateway answers {id, ok, result},
                                          and pushes {id: "push", push: kind}
    parkeze/gateway/<eui>/mgmt/state      the gateway's `all`, retained

A broker should let a gateway publish only under its own EUI; then the EUI in
a topic is the gateway's own word, and that is all `parse_push` trusts.
"""

from __future__ import annotations

import json
import queue
import re
import ssl
import threading
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import paho.mqtt.client as paho

PREFIX = 'parkeze/gateway'
REQUEST = PREFIX + '/{eui}/mgmt/request'
RESPONSE = PREFIX + '/{eui}/mgmt/response'
STATE = PREFIX + '/{eui}/mgmt/state'
ANY_RESPONSE = PREFIX + '/+/mgmt/response'
ANY_STATE = PREFIX + '/+/mgmt/state'

READS = frozenset({'status', 'lorawan', 'backhaul', 'storage', 'firmware', 'cellular', 'gps', 'lan', 'dns',
                   'uplinks', 'wireless', 'ports', 'speedtest', 'rak-power', 'addons', 'radios', 'thread',
                   'all'})
ACTIONS = frozenset({'restart-forwarder', 'detect-concentrator', 'detect-gps', 'set-lora-cellular',
                     'radio-identify', 'radio-assign', 'lan-forward', 'lan-unforward', 'lan-announce',
                     'lan-adopted', 'lan-policy', 'lan-reserve', 'lan-address', 'lan-tunnel', 'lan-ignore',
                     'broker-password', 'wifi-networks', 'reboot', 'place'})
OPS = READS | ACTIONS
PUSH_KINDS = ('lan', 'uplinks', 'dns', 'wireless', 'ports', 'power')
# The agent's answers are capped at this; a larger one arrives as a refusal.
MAX_ANSWER = 8192
DEFAULT_TIMEOUT = 15

_EUI = re.compile(r'^[0-9a-f]{16}$')


class Unreachable(RuntimeError):
    """The gateway did not answer in time: the normal outcome for one that is
    off, or on a cellular link slower than the caller would wait."""


class Refused(RuntimeError):
    """The gateway answered no, saying why."""


@dataclass(frozen=True)
class Broker:
    """Where the manager's own MQTT client logs in."""
    host: str
    port: int = 1883
    username: str | None = None
    password: str | None = None
    tls: bool = False
    ca_file: str | None = None
    keepalive: int = 30

    def client(self, client_id: str = '', *, clean_session: bool = True) -> paho.Client:
        """A paho client on MQTT 3.1.1 and the v2 callback API, logged in."""
        c = paho.Client(paho.CallbackAPIVersion.VERSION2, client_id=client_id, clean_session=clean_session)
        if self.username:
            c.username_pw_set(self.username, self.password)
        if self.tls:
            c.tls_set(ca_certs=self.ca_file, cert_reqs=ssl.CERT_REQUIRED)
        return c


def request(op: str, **args: Any) -> dict:
    """The request document for `op`, with a fresh id."""
    if op not in OPS:
        raise ValueError(f'{op} is not an operation a PulzrOS gateway performs.')
    if 'id' in args or 'op' in args:
        raise ValueError('id and op are set here.')
    return {'id': uuid.uuid4().hex, 'op': op, **args}


def ask(broker: Broker, eui: str, op: str, timeout: float = DEFAULT_TIMEOUT, **args: Any) -> dict:
    """Ask one gateway to do one thing, and wait for its answer.

    Returns the `result` the gateway sent. Raises Unreachable if it does not
    answer in time, and Refused, with its sentence, if it answers no.
    """
    eui = eui.lower()
    if not _EUI.match(eui):
        raise ValueError('A gateway is named by its 16-digit EUI.')
    doc = request(op, **args)
    answers: queue.Queue[dict] = queue.Queue()
    subscribed = threading.Event()

    def on_message(_c: Any, _u: Any, message: Any) -> None:
        try:
            payload = json.loads(message.payload.decode('utf-8', 'replace'))
        except ValueError:
            return
        if isinstance(payload, dict) and payload.get('id') == doc['id']:
            answers.put(payload)

    def on_subscribe(*_: Any) -> None:
        subscribed.set()

    c = broker.client()
    c.on_message = on_message
    c.on_subscribe = on_subscribe
    c.connect(broker.host, broker.port, keepalive=broker.keepalive)
    c.loop_start()
    try:
        c.subscribe(RESPONSE.format(eui=eui), qos=1)
        # Published only once the broker has the subscription: an answer
        # quicker than the SUBACK would otherwise be lost.
        if not subscribed.wait(timeout):
            raise Unreachable('The broker did not take the subscription.')
        c.publish(REQUEST.format(eui=eui), json.dumps(doc), qos=1).wait_for_publish(timeout=10)
        try:
            answer = answers.get(timeout=timeout)
        except queue.Empty:
            raise Unreachable('The gateway did not answer. It may be offline, or on a '
                              'cellular link slower than this was willing to wait.') from None
    finally:
        c.loop_stop()
        c.disconnect()
    result = answer.get('result') if isinstance(answer.get('result'), dict) else {}
    if answer.get('ok') is not True:
        raise Refused(result.get('error') or 'The gateway refused that.')
    return result


def _eui_of(topic: str, leaf: str) -> str | None:
    parts = topic.split('/')
    if len(parts) != 5 or parts[:2] != ['parkeze', 'gateway'] or parts[3:] != ['mgmt', leaf]:
        return None
    eui = parts[2].lower()
    return eui if _EUI.match(eui) else None


def _json(payload: bytes | str) -> Any:
    try:
        return json.loads(payload.decode('utf-8', 'replace') if isinstance(payload, bytes) else payload)
    except ValueError:
        return None


@dataclass(frozen=True)
class Push:
    eui: str
    kind: str
    result: dict
    at: int | None = None


def parse_push(topic: str, payload: bytes | str) -> Push | None:
    """A push, or None for anything else: an answer to a request, a refusal,
    or a topic or document that is not one."""
    eui = _eui_of(topic, 'response')
    if eui is None:
        return None
    doc = _json(payload)
    if not isinstance(doc, dict) or doc.get('id') != 'push' or doc.get('ok') is not True:
        return None
    kind, result = doc.get('push'), doc.get('result')
    if kind not in PUSH_KINDS or not isinstance(result, dict):
        return None
    at = doc.get('at')
    return Push(eui, kind, result, at if isinstance(at, int) and not isinstance(at, bool) else None)


def parse_state(topic: str, payload: bytes | str) -> tuple[str, dict | None] | None:
    """(eui, state) for a retained state document; state None when it was
    cleared (an empty retained message). None for anything else."""
    eui = _eui_of(topic, 'state')
    if eui is None:
        return None
    if not payload:
        return eui, None
    doc = _json(payload)
    return (eui, doc) if isinstance(doc, dict) else None


@dataclass
class Listener:
    """Hears every gateway's pushes and state, and hands each to a callback.

    On a persistent session (a stable client id), so a push sent while the
    listener restarts is held by the broker. `on_push` and `on_state` run on
    paho's network thread; an exception in one is passed to `on_error` and
    does not stop the loop.
    """
    broker: Broker
    client_id: str
    on_push: Callable[[Push], None] | None = None
    on_state: Callable[[str, dict | None], None] | None = None
    on_error: Callable[[str, BaseException], None] = lambda topic, e: None
    _stop: threading.Event = field(default_factory=threading.Event, init=False)

    def topics(self) -> Iterable[str]:
        if self.on_push:
            yield ANY_RESPONSE
        if self.on_state:
            yield ANY_STATE

    def _message(self, _c: Any, _u: Any, message: Any) -> None:
        try:
            if self.on_push and (push := parse_push(message.topic, message.payload)):
                self.on_push(push)
            elif self.on_state and (state := parse_state(message.topic, message.payload)):
                self.on_state(*state)
        except Exception as e:  # noqa: BLE001 - one bad message must not stop the rest
            self.on_error(message.topic, e)

    def run(self) -> None:
        """Connect and listen until stop(), reconnecting after a failure."""
        c = self.broker.client(self.client_id, clean_session=False)

        def on_connect(client: Any, _u: Any, _f: Any, reason: Any, _p: Any = None) -> None:
            if not reason.is_failure:
                for topic in self.topics():
                    client.subscribe(topic, qos=1)

        c.on_connect = on_connect
        c.on_message = self._message
        threading.Thread(target=lambda: (self._stop.wait(), c.disconnect()), daemon=True).start()
        while not self._stop.is_set():
            try:
                c.connect(self.broker.host, self.broker.port, keepalive=60)
                c.loop_forever(retry_first_connection=True)
            except Exception as e:  # noqa: BLE001
                self.on_error('', e)
                self._stop.wait(5)

    def stop(self) -> None:
        self._stop.set()
