"""What the reference manager decides: broker logins in a Mosquitto password
file, tunnel peers on a local WireGuard interface, everything else kept in
SQLite."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import secrets
import shlex
import subprocess
import tempfile
import threading
from dataclasses import dataclass

from .. import documents, facts
from ..manager import Answer, Claim, Refusal
from ..tokens import Signer
from .store import SqliteStore

MAX_SYSLOG = 500


def mosquitto_hash(password: str, iterations: int = 101) -> str:
    """A Mosquitto 2 password-file hash: PBKDF2-SHA512, `$7$`."""
    salt = secrets.token_bytes(12)
    digest = hashlib.pbkdf2_hmac('sha512', password.encode(), salt, iterations)
    return f'$7${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}'


@dataclass
class Broker:
    """The broker gateways log in to, as the gateways are told of it."""
    host: str
    password_file: str | None = None
    reload: str | None = None
    topic_prefix: str = ''

    _lock = threading.Lock()

    def login(self, username: str) -> str:
        """A new password for `username`, written to the password file."""
        if not self.password_file:
            raise Refusal('This manager hands out no broker logins.', 503)
        password = secrets.token_urlsafe(32)
        with self._lock:
            lines = []
            if os.path.exists(self.password_file):
                with open(self.password_file) as f:
                    lines = [line for line in f.read().splitlines() if line and not line.startswith(f'{username}:')]
            lines.append(f'{username}:{mosquitto_hash(password)}')
            folder = os.path.dirname(os.path.abspath(self.password_file))
            with tempfile.NamedTemporaryFile('w', dir=folder, delete=False) as f:
                f.write('\n'.join(lines) + '\n')
            os.chmod(f.name, 0o640)
            os.replace(f.name, self.password_file)
            if self.reload:
                subprocess.run(shlex.split(self.reload), check=False, timeout=30)
        return password


@dataclass
class Tunnel:
    """A WireGuard interface on this host that gateways dial in to."""
    interface: str
    endpoint: str
    network: str

    def hub(self) -> tuple[str, str]:
        """(public key, address) of this end."""
        key = subprocess.run(['wg', 'show', self.interface, 'public-key'], capture_output=True, text=True,
                             check=True, timeout=10).stdout.strip()
        return key, str(next(ipaddress.ip_network(self.network).hosts()))

    def peer(self, public_key: str, address: str, old_key: str | None) -> None:
        if old_key and old_key != public_key:
            subprocess.run(['wg', 'set', self.interface, 'peer', old_key, 'remove'], check=False, timeout=10)
        subprocess.run(['wg', 'set', self.interface, 'peer', public_key, 'allowed-ips', f'{address}/32'],
                       check=True, timeout=10)


@dataclass
class ReferenceHooks:
    store: SqliteStore
    signer: Signer
    broker: Broker
    org: str = 'reference'
    tunnel: Tunnel | None = None

    def bundle(self, claim: Claim) -> dict:
        return {'eui': claim.eui, 'org': self.org, 'recoveryPublicKey': self.signer.public_pem(),
                'mqtt': {'host': self.broker.host, 'topicPrefix': self.broker.topic_prefix,
                         'username': claim.eui, 'password': self.broker.login(claim.eui)}}

    def adopt_by_code(self, code: str, claim: Claim, name: str | None, labels: dict,
                      client_ip: str | None) -> dict:
        raise Refusal('This manager adopts gateways by their claim, not by code.', 404)

    def report(self, claim: Claim, gateway: dict, cleaned: dict, raw: dict, backhaul: str | None,
               client_ip: str | None) -> dict:
        self.store.save_report(claim.eui, cleaned, backhaul)
        before = gateway.get('facts') or {}
        changed = {k: cleaned[k] for k in ('osVersion', 'tunnelVia', 'activeUplink')
                   if k in cleaned and cleaned[k] != before.get(k)}
        if changed:
            self.store.write_log('gateway.report', changed, claim.eui)
        return {}

    def enroll(self, claim: Claim, public_key: str) -> dict:
        if self.tunnel is None:
            raise Refusal('This manager runs no management tunnel.', 409)
        gateway = self.store.gateway(claim.eui) or {}
        address = gateway.get('tunnel_address')
        if not address:
            taken = self.store.tunnel_addresses()
            hosts = ipaddress.ip_network(self.tunnel.network).hosts()
            next(hosts)  # this end's
            address = next((str(a) for a in hosts if str(a) not in taken), None)
            if address is None:
                raise Refusal('The tunnel network is full.', 503)
        self.tunnel.peer(public_key, address, gateway.get('tunnel_key'))
        self.store.set(claim.eui, tunnel_key=public_key, tunnel_address=address)
        hub_key, hub_address = self.tunnel.hub()
        self.store.write_log('gateway.tunnel', {'address': address}, claim.eui)
        return {'address': f'{address}/32', 'endpoint': self.tunnel.endpoint, 'hubPublicKey': hub_key,
                'hubAddress': hub_address}

    def gateway_call(self, route: str, claim: Claim, body: dict, client_ip: str | None) -> Answer:
        if route == 'radios':
            self.store.save_document(claim.eui, 'radios', facts.radios(body.get('radios')))
            return 200, {'ok': True}
        if route == 'lock':
            self.store.save_document(claim.eui, 'lock', facts.lock(body.get('lock')))
            return 200, {'ok': True}
        if route == 'syslog':
            lines = body.get('lines') if isinstance(body.get('lines'), list) else []
            stored = 0
            for line in lines[:MAX_SYSLOG]:
                if isinstance(line, dict) and isinstance(line.get('msg'), str):
                    self.store.write_log('syslog', {'t': documents.count(line.get('t')),
                                                    'l': documents.line(line.get('l'), 8),
                                                    'tag': documents.line(line.get('tag'), 32),
                                                    'msg': documents.line(line['msg'], 1024)}, claim.eui)
                    stored += 1
            return 200, {'stored': stored, 'refused': len(lines) - stored}
        if route == 'broker-password':
            if body.get('confirm') is True:
                return 200, {'ok': True}
            return 200, {'username': claim.eui, 'password': self.broker.login(claim.eui)}
        return 404, {'error': 'This manager does not offer that.'}
