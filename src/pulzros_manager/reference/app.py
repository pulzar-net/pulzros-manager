"""The reference manager's settings and Flask app."""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass

from flask import Flask, jsonify

from .. import documents, mqtt, routes
from ..console import Console, HttpTransport
from ..manager import Manager
from ..tokens import Signer
from .hooks import Broker, ReferenceHooks, Tunnel
from .store import SqliteStore

log = logging.getLogger('pulzros_manager')


@dataclass
class Settings:
    """From the environment; see README for each."""
    database: str
    key_file: str
    mqtt_host: str
    password_file: str | None
    reload: str | None
    topic_prefix: str
    org: str
    tunnel: Tunnel | None
    broker: mqtt.Broker | None

    @classmethod
    def from_env(cls) -> 'Settings':
        env = os.environ.get
        tunnel = None
        if env('WIREGUARD_INTERFACE'):
            tunnel = Tunnel(env('WIREGUARD_INTERFACE', ''), env('WIREGUARD_ENDPOINT', ''),
                            env('WIREGUARD_NETWORK', '10.99.0.0/24'))
        broker = None
        if env('MANAGER_MQTT_HOST'):
            broker = mqtt.Broker(env('MANAGER_MQTT_HOST', ''), int(env('MANAGER_MQTT_PORT', '1883')),
                                 env('MANAGER_MQTT_USERNAME'), env('MANAGER_MQTT_PASSWORD'),
                                 env('MANAGER_MQTT_TLS') == '1')
        return cls(database=env('PULZROS_MANAGER_DB', 'manager.db'),
                   key_file=env('PULZROS_MANAGER_KEY', 'recovery.pem'),
                   mqtt_host=env('GATEWAY_MQTT_HOST', ''),
                   password_file=env('MOSQUITTO_PASSWORD_FILE'),
                   reload=env('MOSQUITTO_RELOAD'),
                   topic_prefix=env('GATEWAY_MQTT_TOPIC_PREFIX', ''),
                   org=env('PULZROS_MANAGER_ORG', 'reference'),
                   tunnel=tunnel, broker=broker)

    def signer(self) -> Signer:
        with open(self.key_file, 'rb') as f:
            return Signer.from_pem(f.read())


@dataclass
class Parts:
    store: SqliteStore
    signer: Signer
    manager: Manager
    console: Console


def parts(settings: Settings) -> Parts:
    store = SqliteStore(settings.database)
    signer = settings.signer()
    hooks = ReferenceHooks(store, signer, Broker(settings.mqtt_host, settings.password_file, settings.reload,
                                                 settings.topic_prefix), settings.org, settings.tunnel)
    manager = Manager(store, hooks, log=lambda event, detail: store.write_log(event, detail))

    def console_url(eui: str) -> str:
        gateway = store.gateway(eui) or {}
        port = (gateway.get('facts') or {}).get('tunnelConsolePort')
        if not gateway.get('tunnel_address') or not isinstance(port, int):
            raise LookupError('That gateway has no console over the tunnel yet.')
        return f'http://{gateway["tunnel_address"]}:{port}'

    console = Console(HttpTransport(console_url), lambda eui, subject: signer.sign_in(eui, subject))
    return Parts(store, signer, manager, console)


def listen(settings: Settings, store: SqliteStore) -> mqtt.Listener | None:
    """Keep every gateway's pushes, cleaned, beside its report."""
    if settings.broker is None:
        return None

    def on_push(push: mqtt.Push) -> None:
        if store.gateway(push.eui) is None:
            return
        if push.kind == 'lan':
            summary, clients = documents.lan(push.result)
            store.save_document(push.eui, 'lan', {'summary': summary, 'clients': [
                {k: (v.isoformat() if hasattr(v, 'isoformat') else v) for k, v in c.items()} for c in clients]})
        else:
            store.save_document(push.eui, push.kind, documents.clean(push.kind, push.result))

    listener = mqtt.Listener(settings.broker, 'pulzros-manager-reference', on_push=on_push,
                             on_error=lambda topic, e: log.warning('push on %s not kept: %s', topic, e))
    threading.Thread(target=listener.run, name='pushes', daemon=True).start()
    return listener


ADOPT_PAGE = '''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Adopt a gateway</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem}
code{font:14px ui-monospace,monospace;background:#8882;padding:.5rem .75rem;display:block;border-radius:4px}</style>
</head><body><h1>Adopt a gateway</h1><p>On the manager's host, run:</p><code id="cmd"></code>
<script>
const claim = decodeURIComponent(location.hash.slice(1)).replace(/[^A-Za-z0-9._-]/g, '');
document.getElementById('cmd').textContent = claim
  ? `pulzros-manager adopt '${location.href.split('#')[0]}#${claim}'`
  : 'No claim in this link. Scan the code on the gateway again.';
</script></body></html>
'''


def create_app(settings: Settings | None = None) -> Flask:
    settings = settings or Settings.from_env()
    p = parts(settings)
    app = Flask('pulzros_manager.reference')
    app.register_blueprint(routes.blueprint(p.manager))

    @app.get('/adopt')
    def adopt_page():
        # Where a gateway's QR points. Adopting is done at the command line,
        # so the page only shows what to run.
        return ADOPT_PAGE, 200, {'Content-Type': 'text/html; charset=utf-8',
                                 'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; "
                                                            "style-src 'unsafe-inline'"}

    @app.get('/healthz')
    def healthz():
        return jsonify({'ok': True})

    app.extensions['pulzros_manager'] = p
    listen(settings, p.store)
    return app
