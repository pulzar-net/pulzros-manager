"""Secrets a manager keeps for its gateways, sealed at rest.

One Fernet key (AES-128-CBC with HMAC-SHA256) seals each secret; a record's
secret is sealed bound to the record it belongs to, so a sealed value copied
onto another row does not open there. The key comes from the manager's own
configuration; this module never reads the environment.
"""

from __future__ import annotations

from . import _core


class SecretsUnavailable(RuntimeError):
    """No key, a key that does not parse, or a value it did not seal (503)."""

    status = 503


class Sealer:
    def __init__(self, key: str | bytes):
        if isinstance(key, bytes):
            key = key.decode()
        try:
            self._sealer = _core.Sealer(key)
        except _core.Refused as e:
            raise SecretsUnavailable(e.args[0]) from None

    @staticmethod
    def generate_key() -> str:
        return _core.Sealer.generate_key()

    def seal(self, plaintext: str) -> str:
        return self._sealer.seal(plaintext)

    def open(self, sealed: str | None) -> str | None:
        try:
            return self._sealer.open(sealed)
        except _core.Refused as e:
            raise SecretsUnavailable(e.args[0]) from None

    def seal_for(self, record: object, secret: str) -> str:
        """`secret` sealed for one record, by its id."""
        return self._sealer.seal_for(str(record), secret)

    def open_for(self, sealed: str | None, record: object) -> str | None:
        """The secret sealed for `record`, or SecretsUnavailable."""
        try:
            return self._sealer.open_for(sealed, str(record))
        except _core.Refused as e:
            raise SecretsUnavailable(e.args[0]) from None


def fingerprint(plaintext: str) -> str:
    """A short, stable id for a secret, to tell whether it changed without
    keeping it."""
    return _core.seal_fingerprint(plaintext)
