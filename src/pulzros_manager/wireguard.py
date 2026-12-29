"""WireGuard between a manager's hub and its gateways.

A gateway enrols with its claim proof and the public half of a key it made
(POST /wireguard/enroll); the manager picks it a free address in the subnet
it runs the hub on and answers with the tunnel. The hub's peer list is
`peers.json`, written by `PUT /wireguard/peers` on the hub host and read back
as `status.json` (gateway-link's wireguard/hub.sh). Which subnet, and how
hubs are laid out per organization, is the manager's configuration; the
formats and every decision on them are the Rust core's.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections.abc import Iterable

from . import _core

ONLINE_SECONDS = 180


class Refused(ValueError):
    """A peer set or address that must not be used. `status` is 400."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def _nets(values: Iterable) -> list[str]:
    return [str(v) for v in values]


def valid_public_key(key: object) -> bool:
    return isinstance(key, str) and _core.wireguard_valid_public_key(key)


def hub_address(subnet: str | ipaddress.IPv4Network | ipaddress.IPv6Network) -> str | None:
    """The hub's own address: the subnet's first host."""
    return _core.wireguard_hub_address(str(subnet))


def next_free(used: Iterable, subnet: str | ipaddress.IPv4Network | ipaddress.IPv6Network,
              hub: str | None = None) -> str | None:
    """The lowest host of `subnet` that is neither the hub nor in `used`
    (addresses, or interfaces like 100.96.0.7/32), or None when it is full."""
    return _core.wireguard_next_free([str(u) for u in used if u], str(subnet), str(hub) if hub else None)


def tunnel(address: str, endpoint: str, hub_public_key: str, hub: str) -> dict:
    """What POST /wireguard/enroll answers with."""
    return json.loads(_core.wireguard_tunnel(str(address), endpoint, hub_public_key, str(hub)))


def version(peers: list[dict]) -> str:
    """The peer set's version: the same for the same peers in any order."""
    return _core.wireguard_version(json.dumps(peers))


def check_reachable(host: str, allowed: Iterable, excluded: Iterable = (), own: Iterable = ()) -> str:
    """`host` if the hub may route to it, else Refused."""
    try:
        return _core.wireguard_check_reachable(host or '', _nets(allowed), _nets(excluded), _nets(own))
    except _core.Refused as e:
        raise Refused(*e.args) from None


def peer_set(body: object, allowed: Iterable, excluded: Iterable = (), own: Iterable = ()) -> tuple[dict, int]:
    """A PUT /wireguard/peers body made safe to write as peers.json, and how
    many rows were left out."""
    try:
        out, left_out = _core.wireguard_peer_set(json.dumps(body, default=str), _nets(allowed), _nets(excluded),
                                                 _nets(own))
    except _core.Refused as e:
        raise Refused(*e.args) from None
    return json.loads(out), left_out


def peer_config(peers: dict) -> str:
    """The [Peer] sections of a peer set, for `wg syncconf`."""
    return _core.wireguard_peer_config(json.dumps(peers))


def parse_dump(dump: str, version: str, public_key: str) -> dict:
    """`wg show <if> dump` as status.json."""
    return json.loads(_core.wireguard_parse_dump(dump, version, public_key))


def status_for(status: dict, keys: object) -> dict:
    """The rows of `status` for the public keys asked about."""
    try:
        return json.loads(_core.wireguard_status_for(json.dumps(status), json.dumps(keys, default=str)))
    except _core.Refused as e:
        raise Refused(*e.args) from None


def online(latest_handshake: int, now: float | None = None) -> bool:
    return _core.wireguard_online(max(int(latest_handshake or 0), 0), now if now is not None else time.time())
