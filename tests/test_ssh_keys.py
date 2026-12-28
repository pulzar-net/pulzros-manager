"""Which SSH keys are accepted, and a login's proof.

  - which keys register: Ed25519, ECDSA, RSA from 3072 bits, FIDO; never DSA,
    short RSA, a certificate, authorized_keys options or a mismatched type;
  - a login's proof verifies only as made: for that user name, the
    ssh-connection service, a signed public-key request, that key, that
    session; a FIDO key's only when it was touched, an RSA key's only with
    SHA-2.
"""

import base64
import hashlib
import os
import struct

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from pulzros_manager import ssh_keys

USER = 'tech'


def s(data):
    return struct.pack('>I', len(data)) + data


def mpint(n):
    return s(n.to_bytes((n.bit_length() + 8) // 8, 'big') if n else b'')


def openssh(public_key):
    return public_key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def request_for(user, kind, blob, service=b'ssh-connection', method=b'publickey', signed=1):
    return bytes([50]) + s(user.encode()) + s(service) + s(method) + bytes([signed]) + s(kind.encode()) + s(blob)


def signature_for(private, kind, data):
    if kind == 'ssh-ed25519':
        return s(kind.encode()) + s(private.sign(data))
    if kind.startswith('ecdsa-'):
        digest = {'nistp256': hashes.SHA256(), 'nistp384': hashes.SHA384(),
                  'nistp521': hashes.SHA512()}[kind.split('-')[-1]]
        r, s_ = decode_dss_signature(private.sign(data, ec.ECDSA(digest)))
        return s(kind.encode()) + s(mpint(r) + mpint(s_))
    digest = {'rsa-sha2-512': hashes.SHA512(), 'rsa-sha2-256': hashes.SHA256()}.get(kind, hashes.SHA1())
    return s(kind.encode()) + s(private.sign(data, padding.PKCS1v15(), digest))


def login(private, line, user=USER, algorithm=None, session=None, **request):
    session = session or os.urandom(32)
    algorithm = algorithm or line.split()[0]
    req = request_for(user, algorithm, ssh_keys.blob_of(line), **request)
    return session, req, signature_for(private, algorithm, s(session) + req)


def sk_ed25519():
    """A FIDO Ed25519 key, as an authenticator would hold it."""
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    blob = s(b'sk-ssh-ed25519@openssh.com') + s(raw) + s(b'ssh:')
    return private, f'sk-ssh-ed25519@openssh.com {base64.b64encode(blob).decode()}'


def sk_login(private, line, flags):
    session = os.urandom(32)
    req = request_for(USER, 'sk-ssh-ed25519@openssh.com', ssh_keys.blob_of(line))
    counter = 7
    signed = (hashlib.sha256(b'ssh:').digest() + bytes([flags]) + struct.pack('>I', counter)
              + hashlib.sha256(s(session) + req).digest())
    sig = s(b'sk-ssh-ed25519@openssh.com') + s(private.sign(signed)) + bytes([flags]) + struct.pack('>I', counter)
    return session, req, sig


def verifies(line, *proof, user=USER):
    try:
        ssh_keys.verify_userauth(line, user, *proof)
    except ssh_keys.KeyRefused:
        return False
    return True


ED = Ed25519PrivateKey.generate()
ED_LINE = openssh(ED.public_key())
BIG = rsa.generate_private_key(65537, 3072)


def test_an_ed25519_key():
    parsed = ssh_keys.parse(ED_LINE + ' tech@laptop')
    assert parsed['type'] == 'ssh-ed25519' and parsed['comment'] == 'tech@laptop'
    assert parsed['fingerprint'].startswith('SHA256:') and '=' not in parsed['fingerprint']
    assert parsed['publicKey'] == ED_LINE
    assert ssh_keys.fingerprint(parsed['blob']) == parsed['fingerprint']


@pytest.mark.parametrize('curve', [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()], ids=lambda c: c.name)
def test_ecdsa_keys(curve):
    assert ssh_keys.parse(openssh(ec.generate_private_key(curve).public_key()))['type'].startswith('ecdsa-sha2-nistp')


def test_rsa_from_3072_bits():
    assert ssh_keys.parse(openssh(BIG.public_key()))['type'] == 'ssh-rsa'
    with pytest.raises(ssh_keys.KeyRefused):
        ssh_keys.parse(openssh(rsa.generate_private_key(65537, 2048).public_key()))


def test_fido():
    _, line = sk_ed25519()
    assert ssh_keys.parse(line)['type'] == 'sk-ssh-ed25519@openssh.com'


@pytest.mark.parametrize('line', [
    'ssh-dss ' + base64.b64encode(s(b'ssh-dss') + mpint(23) + mpint(11) + mpint(4) + mpint(8)).decode(),
    'ssh-ed25519-cert-v01@openssh.com ' + base64.b64encode(s(b'ssh-ed25519-cert-v01@openssh.com')
                                                           + s(os.urandom(32))).decode(),
    'command="sh" ' + ED_LINE,
    'ecdsa-sha2-nistp256 ' + ED_LINE.split()[1],
    '', 'ssh-ed25519', 'ssh-ed25519 !!!', 'ssh-ed25519 ' + ED_LINE.split()[1][:-4],
], ids=['dsa', 'certificate', 'options', 'mismatched', 'empty', 'no-key', 'not-base64', 'truncated'])
def test_refused_keys(line):
    with pytest.raises(ssh_keys.KeyRefused):
        ssh_keys.parse(line)


def test_an_ed25519_login():
    session, req, sig = login(ED, ED_LINE)
    assert verifies(ED_LINE, session, req, sig)
    assert not verifies(ED_LINE, session, req, sig, user='other')
    assert not verifies(ED_LINE, os.urandom(32), req, sig)
    assert not verifies(openssh(Ed25519PrivateKey.generate().public_key()), session, req, sig)
    assert not verifies(ED_LINE, session, req + b'x', sig)


@pytest.mark.parametrize('field,value', [('service', b'ssh-userauth'), ('method', b'hostbased'), ('signed', 0)])
def test_only_a_signed_public_key_login(field, value):
    assert not verifies(ED_LINE, *login(ED, ED_LINE, **{field: value}))


@pytest.mark.parametrize('curve', [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()], ids=lambda c: c.name)
def test_ecdsa_logins(curve):
    key = ec.generate_private_key(curve)
    line = openssh(key.public_key())
    assert verifies(line, *login(key, line))


def test_rsa_logins_need_sha2():
    line = openssh(BIG.public_key())
    for algorithm in ('rsa-sha2-256', 'rsa-sha2-512'):
        assert verifies(line, *login(BIG, line, algorithm=algorithm)), algorithm
    assert not verifies(line, *login(BIG, line, algorithm='ssh-rsa'))


def test_fido_logins_need_a_touch():
    sk, line = sk_ed25519()
    assert verifies(line, *sk_login(sk, line, 0x01))
    assert not verifies(line, *sk_login(sk, line, 0x00))
