"""Holding a gateway's hardware at the manager its image names
(spec/holds.yaml), so that after a factory reset it is still its owner's.

    holds = Holds('https://manager.example/api/v1/gateway-ops', key)
    holds.hold(serial, board='rpi4', eui=eui)   # once it collected its bundle
    holds.release(serial)                       # when it is let go

What to ask and what an answer means come from the Rust core. Needs
`requests` (the `console` extra).
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from . import _core


class Refused(Exception):
    """The hold was not made, or not ended. `reason`, when there is one, is
    `held` (another organization holds it: tell the owner), `limit` or
    `serial`; without one, the request itself failed and may be tried again."""

    def __init__(self, message: str, status: int, reason: str | None = None):
        super().__init__(message)
        self.status = status
        self.reason = reason


def path(serial: object) -> str | None:
    """`/holds/<serial>`, or None for a serial that names no single gateway."""
    return _core.holds_path(serial) if isinstance(serial, str) else None


def outcome(status: int, body: bytes) -> bool:
    """Whether the hardware is held now, from the answer to a hold or a
    release; Refused says why not."""
    held, reason, message = _core.holds_outcome(status, body)
    if held is None:
        raise Refused(message, status, reason)
    return held


@dataclass
class Holds:
    """`base` is the image's manager's `https://…/api/v1/gateway-ops`, and
    `key` the organization's API key there."""
    base: str
    key: str
    timeout: float = 15

    def __repr__(self) -> str:
        return f'Holds({self.base!r})'

    def _ask(self, method: str, where: str, body: dict | None = None) -> tuple[int, bytes]:
        import requests
        try:
            r = requests.request(method, self.base.rstrip('/') + where, json=body, timeout=self.timeout,
                                 headers={'Authorization': f'Bearer {self.key}'}, allow_redirects=False)
        except requests.RequestException:
            raise Refused("The image's manager could not be reached.", 502) from None
        return r.status_code, r.content

    def _of(self, serial: object) -> str:
        where = path(serial)
        if where is None:
            raise Refused('That serial does not name one gateway.', 400, 'serial')
        return where

    def hold(self, serial: object, *, board: str | None = None, eui: str | None = None) -> bool:
        """Hold a gateway's hardware for the organization the key is of."""
        body = {k: v for k, v in (('board', board), ('eui', eui)) if v is not None}
        return outcome(*self._ask('PUT', self._of(serial), body))

    def release(self, serial: object) -> bool:
        """Let it go. Fine for hardware that is not held."""
        return outcome(*self._ask('DELETE', self._of(serial)))

    def list(self) -> list[dict]:
        """The hardware the organization holds."""
        status, body = self._ask('GET', '/holds')
        try:
            result = json.loads(body)['result']
        except (ValueError, KeyError, TypeError):
            result = None
        if status != 200 or not isinstance(result, list):
            outcome(status if status != 200 else 502, body)
        return result
