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

paho carries the bytes; which message is the answer, what it means and what
a push is are the Rust core's, the same as the crate's rumqttc wrapper.
"""

from __future__ import annotations

import json
import queue
import ssl
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import paho.mqtt.client as paho

from . import _core

PREFIX = _core.MGMT_PREFIX
REQUEST = PREFIX + '/{eui}/mgmt/request'
RESPONSE = PREFIX + '/{eui}/mgmt/response'
STATE = PREFIX + '/{eui}/mgmt/state'
ANY_RESPONSE = PREFIX + '/+/mgmt/response'
ANY_STATE = PREFIX + '/+/mgmt/state'

READS = frozenset(_core.MGMT_READS)
ACTIONS = frozenset(_core.MGMT_ACTIONS)
OPS = READS | ACTIONS
PUSH_KINDS = tuple(_core.MGMT_PUSH_KINDS)
# The agent's answers are capped at this; a larger one arrives as a refusal.
MAX_ANSWER = _core.MGMT_MAX_ANSWER
DEFAULT_TIMEOUT = _core.MGMT_DEFAULT_TIMEOUT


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
    try:
        return json.loads(_core.mgmt_request(op, json.dumps(args, default=str)))
    except _core.Refused as e:
        raise ValueError(e.args[0]) from None


def _gateway(eui: str) -> str:
    try:
        return _core.mgmt_gateway(eui)
    except _core.Refused as e:
        raise ValueError(e.args[0]) from None


def ask(broker: Broker, eui: str, op: str, timeout: float = DEFAULT_TIMEOUT, **args: Any) -> dict:
    """Ask one gateway to do one thing, and wait for its answer.

    Returns the `result` the gateway sent. Raises Unreachable if it does not
    answer in time, and Refused, with its sentence, if it answers no.
    """
    eui = _gateway(eui)
    doc = request(op, **args)
    answers: queue.Queue[str] = queue.Queue()
    subscribed = threading.Event()

    def on_message(_c: Any, _u: Any, message: Any) -> None:
        answer = _core.mgmt_answer_for(doc['id'], bytes(message.payload))
        if answer is not None:
            answers.put(answer)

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
            raise Unreachable(_core.MGMT_NOT_SUBSCRIBED)
        c.publish(REQUEST.format(eui=eui), json.dumps(doc), qos=1).wait_for_publish(timeout=10)
        try:
            answer = answers.get(timeout=timeout)
        except queue.Empty:
            raise Unreachable(_core.MGMT_NO_ANSWER) from None
    finally:
        c.loop_stop()
        c.disconnect()
    ok, result = _core.mgmt_outcome(answer)
    if not ok:
        raise Refused(result)
    return json.loads(result)


def _bytes(payload: bytes | str) -> bytes:
    return payload.encode() if isinstance(payload, str) else bytes(payload or b'')


@dataclass(frozen=True)
class Push:
    eui: str
    kind: str
    result: dict
    at: int | None = None


def parse_push(topic: str, payload: bytes | str) -> Push | None:
    """A push, or None for anything else: an answer to a request, a refusal,
    or a topic or document that is not one."""
    push = _core.mgmt_parse_push(topic, _bytes(payload))
    return Push(**json.loads(push)) if push is not None else None


def parse_state(topic: str, payload: bytes | str) -> tuple[str, dict | None] | None:
    """(eui, state) for a retained state document; state None when it was
    cleared (an empty retained message). None for anything else."""
    state = _core.mgmt_parse_state(topic, _bytes(payload))
    if state is None:
        return None
    eui, doc = state
    return eui, json.loads(doc) if doc is not None else None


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
