"""The SSH CA's certificates, read back by OpenSSH's own ssh-keygen.

A certificate is only right if the reference implementation agrees:

  - `ssh-keygen -L` reads it as an ssh-ed25519 user certificate signed by the
    CA (the fingerprint it prints is the CA's own);
  - the only principal is the one gateway;
  - it is valid five minutes forward and one back, never more forward;
  - a terminal certificate permits a PTY and nothing else, a command one
    nothing at all;
  - a tui certificate permits a PTY and forces the console's command;
  - a source address is a critical option sshd enforces.

Where sshd is installed, a throwaway one that trusts only this CA admits the
gateway's principal and refuses another, and holds a port-forward certificate
to TCP forwards once socket forwards are off.
"""

import os
import re
import shutil
import socket
import subprocess
import threading
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pulzros_manager import sshca

GATEWAY = 'ac1f09fffe0a1b2c'
pytestmark = pytest.mark.skipif(not shutil.which('ssh-keygen'), reason='ssh-keygen is not installed')


def openssh_private(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption())


def openssh_public(key):
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def keygen_list(certificate, tmp):
    path = tmp / 'id-cert.pub'
    path.write_text(certificate + '\n')
    return subprocess.run(['ssh-keygen', '-L', '-f', str(path)], check=True, capture_output=True, text=True).stdout


def section(listing, name):
    """The indented lines under `name:` in ssh-keygen -L output."""
    lines = listing.splitlines()
    for i, line in enumerate(lines):
        if line.strip().startswith(name + ':'):
            rest = line.split(':', 1)[1].strip()
            if rest:
                return [rest]
            out = []
            for following in lines[i + 1:]:
                if following.startswith(' ' * 16) and following.strip():
                    out.append(following.strip())
                else:
                    break
            return out
    raise AssertionError(f'{name} not in:\n{listing}')


def fingerprint(public_line, tmp):
    path = tmp / 'ca.pub'
    path.write_text(public_line + '\n')
    return subprocess.run(['ssh-keygen', '-l', '-f', str(path)], check=True, capture_output=True,
                          text=True).stdout.split()[1]


@pytest.fixture
def ca():
    return sshca.CA.from_openssh(openssh_private(Ed25519PrivateKey.generate()))


@pytest.fixture
def user():
    return openssh_public(Ed25519PrivateKey.generate())


def test_the_key_round_trips(ca):
    again = sshca.CA.from_openssh(ca.private_openssh())
    assert again.public_line() == ca.public_line()
    one_line = __import__('base64').b64encode(ca.private_openssh().encode())
    assert sshca.CA.from_openssh(one_line).public_line() == ca.public_line()


def test_a_terminal_certificate(ca, user, tmp_path):
    before = int(time.time())
    body = ca.certify({'gatewayId': GATEWAY.upper(), 'purpose': 'terminal', 'requester': 'sub-123',
                       'publicKey': user, 'ttlSeconds': 3600})
    listing = keygen_list(body['certificate'], tmp_path)
    assert 'ssh-ed25519-cert-v01@openssh.com user certificate' in section(listing, 'Type')[0], listing
    assert section(listing, 'Signing CA')[0].split()[1] == fingerprint(ca.public_line(), tmp_path), listing
    assert section(listing, 'Principals') == [GATEWAY], listing
    assert section(listing, 'Critical Options') == ['(none)'], listing
    assert section(listing, 'Extensions') == ['permit-pty'], listing
    assert section(listing, 'Key ID')[0].strip('"') == body['keyId']
    assert body['keyId'].startswith(f'pulzr-net:{GATEWAY}:terminal:sub-123:')
    # Asked for an hour, given five minutes.
    assert body['validBefore'] - body['validAfter'] == sshca.MAX_TTL + sshca.BACKDATE
    assert before - sshca.BACKDATE <= body['validAfter'] <= before - sshca.BACKDATE + 2
    assert re.match(r'from \d{4}-\d\d-\d\dT[\d:]+ to \d{4}-\d\d-\d\dT[\d:]+$', section(listing, 'Valid')[0]), listing


def test_command_and_tui_certificates(ca, user, tmp_path):
    body = ca.certify({'gatewayId': GATEWAY, 'purpose': 'command', 'requester': 'sub-123', 'publicKey': user,
                       'sourceAddress': '100.96.0.1'})
    listing = keygen_list(body['certificate'], tmp_path)
    assert section(listing, 'Extensions') == ['(none)'], listing
    assert section(listing, 'Critical Options') == ['source-address 100.96.0.1/32'], listing

    body = ca.certify({'gatewayId': GATEWAY, 'purpose': 'tui', 'requester': 'sub-123', 'publicKey': user,
                       'sourceAddress': '100.96.0.1'})
    listing = keygen_list(body['certificate'], tmp_path)
    assert section(listing, 'Extensions') == ['permit-pty'], listing
    assert section(listing, 'Critical Options') == [f'force-command {sshca.TUI_COMMAND}',
                                                    'source-address 100.96.0.1/32'], listing

    body = ca.certify({'gatewayId': GATEWAY, 'purpose': 'tui', 'requester': 's', 'publicKey': user},
                      tui_command='exec /bin/console', key_id_prefix='acme')
    listing = keygen_list(body['certificate'], tmp_path)
    assert section(listing, 'Critical Options') == ['force-command exec /bin/console'], listing
    assert body['keyId'].startswith(f'acme:{GATEWAY}:tui:s:')


@pytest.mark.parametrize('purpose,extensions', [('ssh-pty', ['permit-pty']), ('ssh', ['(none)'])])
def test_the_front_door(ca, user, tmp_path, purpose, extensions):
    body = ca.certify({'gatewayId': GATEWAY, 'purpose': purpose, 'requester': 'tech@example.com',
                       'publicKey': user, 'sourceAddress': '100.96.0.1'})
    listing = keygen_list(body['certificate'], tmp_path)
    assert section(listing, 'Extensions') == extensions, listing
    assert section(listing, 'Critical Options') == ['source-address 100.96.0.1/32'], listing
    assert body['keyId'].startswith(f'pulzr-net:{GATEWAY}:{purpose}:tech@example.com:')


def test_port_forward(ca, user, tmp_path):
    # Forwards only: no terminal, and a shell or command asked for ends at once.
    body = ca.certify({'gatewayId': GATEWAY, 'purpose': 'port-forward', 'requester': 'proxy@example.org',
                       'publicKey': user, 'sourceAddress': '100.96.0.1'})
    listing = keygen_list(body['certificate'], tmp_path)
    assert section(listing, 'Extensions') == ['permit-port-forwarding'], listing
    assert section(listing, 'Critical Options') == [f'force-command {sshca.FORWARD_COMMAND}',
                                                    'source-address 100.96.0.1/32'], listing
    assert body['keyId'].startswith(f'pulzr-net:{GATEWAY}:port-forward:proxy@example.org:')


@pytest.mark.parametrize('bad', [
    {'gatewayId': f'{GATEWAY},0000000000000000'},
    {'gatewayId': '*'},
    {'purpose': 'forward'},
    {'requester': ''},
    {'requester': 'two words'},
    # A colon would let a requester write the key ID's later fields, and an
    # escape would reach whoever reads the gateway's log.
    {'requester': f'sub:{GATEWAY}:terminal'},
    {'requester': 'sub\x1b[2J'},
    {'requester': 'x' * 201},
    {'publicKey': 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ'},
    {'sourceAddress': 'not-an-address'},
    # A port-forward certificate is never usable from anywhere.
    {'purpose': 'port-forward'},
    {'purpose': 'port-forward', 'sourceAddress': ''},
])
def test_refusals(ca, user, bad):
    with pytest.raises(sshca.CAError) as refused:
        ca.certify({'gatewayId': GATEWAY, 'purpose': 'command', 'requester': 's', 'publicKey': user, **bad})
    assert refused.value.status == 400


def test_not_ed25519():
    with pytest.raises(sshca.CAError):
        sshca.CA.from_openssh(b'not a key')


def test_sshd_admits_only_the_gateway(ca, tmp_path):
    sshd = shutil.which('sshd') or '/usr/sbin/sshd'
    if not os.path.exists(sshd):
        pytest.skip('no sshd here')
    user = os.environ.get('USER') or subprocess.run(['id', '-un'], capture_output=True, text=True).stdout.strip()
    host_key = tmp_path / 'host_ed25519'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(host_key)], check=True)
    (tmp_path / 'ca_trusted.pub').write_text(ca.public_line() + '\n')
    principals = tmp_path / 'principals'
    principals.mkdir()
    (principals / user).write_text(GATEWAY + '\n')
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    config = tmp_path / 'sshd_config'
    config.write_text(f"""Port {port}
ListenAddress 127.0.0.1
HostKey {host_key}
PidFile {tmp_path}/sshd.pid
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile none
TrustedUserCAKeys {tmp_path}/ca_trusted.pub
AuthorizedPrincipalsFile {principals}/%u
""")
    server = subprocess.Popen([sshd, '-D', '-e', '-f', str(config)], stderr=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, text=True)
    try:
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.skip('sshd would not start as this user')

        def login(principal):
            key = Ed25519PrivateKey.generate()
            path = tmp_path / f'id_{principal}'
            path.write_bytes(openssh_private(key))
            path.chmod(0o600)
            now = int(time.time())
            cert = ca.issue(sshca.ed25519_public(openssh_public(key)), 'test', [principal], now - 60, now + 300)
            (tmp_path / f'id_{principal}-cert.pub').write_text(cert + '\n')
            return subprocess.run(
                ['ssh', '-F', '/dev/null', '-p', str(port), '-i', str(path), '-o', 'IdentitiesOnly=yes',
                 '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', f'UserKnownHostsFile={tmp_path}/kh',
                 f'{user}@127.0.0.1', 'echo certified'], capture_output=True, text=True, timeout=20)

        good = login(GATEWAY)
        if 'certified' not in good.stdout:
            pytest.skip(f'sshd refused even the right certificate here: {good.stderr.strip()[-200:]}')
        bad = login('0000000000000000')
        assert bad.returncode != 0 and 'certified' not in bad.stdout, bad
    finally:
        server.terminate()
        server.wait(timeout=5)


def test_sshd_holds_a_port_forward_certificate_to_tcp(ca, tmp_path):
    # With socket forwards off in sshd, as a gateway must run for this purpose
    # to mean only TCP: a TCP forward carries, a socket forward is refused,
    # and a command ends at once.
    sshd = shutil.which('sshd') or '/usr/sbin/sshd'
    unusable = pytest.fail if os.environ.get('CI') else pytest.skip
    if not os.path.exists(sshd):
        unusable('no sshd here')
    user = os.environ.get('USER') or subprocess.run(['id', '-un'], capture_output=True, text=True).stdout.strip()
    host_key = tmp_path / 'host_ed25519'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(host_key)], check=True)
    (tmp_path / 'ca_trusted.pub').write_text(ca.public_line() + '\n')
    principals = tmp_path / 'principals'
    principals.mkdir()
    (principals / user).write_text(GATEWAY + '\n')

    def free_port():
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            return probe.getsockname()[1]

    port = free_port()
    config = tmp_path / 'sshd_config'
    config.write_text(f"""Port {port}
ListenAddress 127.0.0.1
HostKey {host_key}
PidFile {tmp_path}/sshd.pid
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile none
TrustedUserCAKeys {tmp_path}/ca_trusted.pub
AuthorizedPrincipalsFile {principals}/%u
AllowTcpForwarding local
AllowStreamLocalForwarding no
""")

    # What the forwards are aimed at: a TCP and a unix-socket server that
    # each answer one line.
    def answering(server, line):
        def run():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                with conn:
                    conn.sendall(line)

        threading.Thread(target=run, daemon=True).start()

    tcp = socket.socket()
    tcp.bind(('127.0.0.1', 0))
    tcp.listen()
    answering(tcp, b'over tcp\n')
    unix_path = str(tmp_path / 'target.sock')
    unix = socket.socket(socket.AF_UNIX)
    unix.bind(unix_path)
    unix.listen()
    answering(unix, b'over a socket\n')

    key = Ed25519PrivateKey.generate()
    identity = tmp_path / 'id_forward'
    identity.write_bytes(openssh_private(key))
    identity.chmod(0o600)
    issued = ca.certify({'gatewayId': GATEWAY, 'purpose': 'port-forward', 'requester': 'proxy@example.org',
                         'publicKey': openssh_public(key), 'sourceAddress': '127.0.0.1'})
    (tmp_path / 'id_forward-cert.pub').write_text(issued['certificate'] + '\n')
    ssh = ['ssh', '-F', '/dev/null', '-p', str(port), '-i', str(identity), '-o', 'IdentitiesOnly=yes',
           '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', f'UserKnownHostsFile={tmp_path}/kh']

    def read_through(connect, address):
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                with socket.socket(*connect) as c:
                    c.settimeout(3)
                    c.connect(address)
                    return c.recv(100)
            except OSError:
                time.sleep(0.2)
        return None

    server = subprocess.Popen([sshd, '-D', '-e', '-f', str(config)], stderr=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, text=True)
    tunnels = []
    try:
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            unusable('sshd would not start as this user')

        command = subprocess.run([*ssh, f'{user}@127.0.0.1', 'echo ran'], capture_output=True, text=True,
                                 timeout=20)
        if 'Permission denied' in command.stderr:
            unusable(f'sshd refused the certificate here: {command.stderr.strip()[-200:]}')
        assert command.returncode == 1 and 'ran' not in command.stdout, command

        local = free_port()
        tunnels.append(subprocess.Popen(
            [*ssh, '-N', '-o', 'ExitOnForwardFailure=yes', '-L',
             f'127.0.0.1:{local}:127.0.0.1:{tcp.getsockname()[1]}', f'{user}@127.0.0.1'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        assert read_through((socket.AF_INET,), ('127.0.0.1', local)) == b'over tcp\n'

        local_sock = str(tmp_path / 'local.sock')
        tunnels.append(subprocess.Popen(
            [*ssh, '-N', '-L', f'{local_sock}:{unix_path}', f'{user}@127.0.0.1'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        deadline = time.time() + 10
        while not os.path.exists(local_sock) and time.time() < deadline:
            time.sleep(0.1)
        assert os.path.exists(local_sock), 'ssh never listened for the socket forward'
        # The client listens locally either way; sshd refuses the channel, so
        # nothing comes back.
        assert not read_through((socket.AF_UNIX,), local_sock)
    finally:
        for t in tunnels:
            t.terminate()
            t.wait(timeout=5)
        server.terminate()
        server.wait(timeout=5)
        tcp.close()
        unix.close()
