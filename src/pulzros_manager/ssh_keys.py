"""SSH public keys: which are accepted, and proof that a client holds one.

  - `parse` turns a pasted `ssh-ed25519 AAAA... comment` into the normalized
    line, its type and its SHA256 fingerprint, and refuses what is not worth
    registering: DSA, RSA under 3072 bits, certificates, authorized_keys
    options.

  - `verify_userauth` checks the signature an SSH client made to log in
    (RFC 4252 section 7), independently of whatever terminated the
    connection. The signature covers the SSH session identifier, which only
    the two ends of one real connection share, so a front door that relays a
    login cannot claim one it did not see.

Hardware keys (`sk-*`, FIDO) are accepted and must have been touched: the
user-presence flag is required in their signatures. Both are the Rust core's.
"""

from __future__ import annotations

from . import _core

ED25519 = 'ssh-ed25519'
RSA = 'ssh-rsa'
SK_ED25519 = 'sk-ssh-ed25519@openssh.com'
SK_ECDSA = 'sk-ecdsa-sha2-nistp256@openssh.com'
TYPES = (ED25519, SK_ED25519, 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', SK_ECDSA, RSA)
MIN_RSA_BITS = 3072


class KeyRefused(ValueError):
    """A key, or a proof, that is not accepted. The message says why."""


def fingerprint(blob: bytes) -> str:
    return _core.ssh_keys_fingerprint(bytes(blob))


def parse(line: str | None) -> dict:
    """{'type', 'publicKey', 'fingerprint', 'comment', 'blob'} for a pasted
    public key line, or KeyRefused."""
    try:
        kind, public_key, print_, comment, blob = _core.ssh_keys_parse(line or '')
    except _core.Refused as e:
        raise KeyRefused(e.args[0]) from None
    return {'type': kind, 'publicKey': public_key, 'fingerprint': print_, 'comment': comment, 'blob': blob}


def blob_of(public_key: str) -> bytes:
    return _core.ssh_keys_blob_of(public_key)


def verify_userauth(public_key: str, username: str, session_id: bytes, request: bytes, signature: bytes) -> None:
    """Raise KeyRefused unless `signature` is `public_key`'s signature over
    this login: `request` is the userauth request as the client sent it (from
    its message type to the key), for `username` on the ssh-connection
    service, and `session_id` is the connection's exchange hash.
    """
    try:
        _core.ssh_keys_verify_userauth(public_key, username, bytes(session_id or b''), bytes(request),
                                       bytes(signature))
    except _core.Refused as e:
        raise KeyRefused(e.args[0]) from None
