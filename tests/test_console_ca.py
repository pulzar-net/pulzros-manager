"""The console and device CAs: what they sign, and what they refuse, read
back by cryptography and by `openssl x509 -text`.

A throwaway CA, made here. A device certificate chains to its CA, carries
the EUI as its CN and its own serial in the subject, is for client auth only
and lasts a year; a console certificate is for server auth, named
<eui>.gateway.internal. A CSR that is not P-256 or not self-signed is refused.
"""

import datetime
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pulzros_manager import console_ca

NOW = datetime.datetime(2026, 10, 26, tzinfo=datetime.UTC)


def make_ca(name):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(NOW - datetime.timedelta(days=1))
            .not_valid_after(NOW + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(ski, critical=False)
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return console_ca.CA.from_pem(key_pem, cert.public_bytes(serialization.Encoding.PEM)), cert


def csr(key):
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ignored')]))
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


@pytest.fixture(scope='module')
def cas():
    return make_ca('Test device CA'), make_ca('Test console CA')


def test_a_device_certificate(cas):
    (device, device_cert), _ = cas
    key = ec.generate_private_key(ec.SECP256R1())
    issued = device.sign_client(csr(key), 'a8610afffe330001', now=NOW.timestamp())
    cert = x509.load_pem_x509_certificate(issued['certificate'].encode())
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == 'a8610afffe330001'
    assert cert.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)[0].value == format(cert.serial_number, 'x')
    assert issued['serial'] == format(cert.serial_number, 'x')
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    cert.verify_directly_issued_by(device_cert)
    assert (cert.not_valid_after_utc - NOW).days == 365
    assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == \
        [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert issued['fingerprint'] == cert.fingerprint(hashes.SHA256()).hex()
    assert datetime.datetime.fromisoformat(issued['notAfter']) == cert.not_valid_after_utc


def test_a_console_certificate(cas):
    (_, device_cert), (console, console_cert) = cas
    key = ec.generate_private_key(ec.SECP256R1())
    issued = console.sign_console(csr(key), '9483c4fffe9aead1')
    cert = x509.load_pem_x509_certificate(issued['certificate'].encode())
    cert.verify_directly_issued_by(console_cert)
    with pytest.raises((ValueError, InvalidSignature)):
        cert.verify_directly_issued_by(device_cert)
    assert cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value \
        .get_values_for_type(x509.DNSName) == ['9483c4fffe9aead1.gateway.internal']
    assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == \
        [ExtendedKeyUsageOID.SERVER_AUTH]
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    assert console_ca.console_name('9483c4fffe9aead1') == '9483c4fffe9aead1.gateway.internal'


@pytest.mark.skipif(not shutil.which('openssl'), reason='openssl is not installed')
def test_openssl_reads_it(cas, tmp_path):
    _, (console, _) = cas
    issued = console.sign_console(csr(ec.generate_private_key(ec.SECP256R1())), '9483c4fffe9aead1')
    path = tmp_path / 'console.pem'
    path.write_text(issued['certificate'])
    text = subprocess.run(['openssl', 'x509', '-in', str(path), '-noout', '-text'], check=True, capture_output=True,
                          text=True).stdout
    assert 'Subject: CN=9483c4fffe9aead1' in text, text
    assert 'Issuer: CN=Test console CA' in text, text
    assert 'DNS:9483c4fffe9aead1.gateway.internal' in text, text
    assert 'TLS Web Server Authentication' in text, text
    assert 'CA:FALSE' in text, text
    assert 'Digital Signature' in text, text
    assert 'X509v3 Authority Key Identifier' in text, text
    assert 'ecdsa-with-SHA256' in text, text


@pytest.mark.parametrize('request_pem', [
    lambda: csr(ec.generate_private_key(ec.SECP384R1())),
    lambda: csr(rsa.generate_private_key(65537, 2048)),
    lambda: '-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n',
    lambda: 7,
], ids=['p384', 'rsa', 'not-a-csr', 'not-text'])
def test_refused_requests(cas, request_pem):
    (device, _), _ = cas
    with pytest.raises(console_ca.CAError) as refused:
        device.sign_client(request_pem(), 'a8610afffe330001')
    assert refused.value.status == 400


@pytest.mark.parametrize('eui', ['A8610AFFFE330001', 'a8610a', None])
def test_refused_euis(cas, eui):
    (device, _), _ = cas
    with pytest.raises(console_ca.CAError) as refused:
        device.sign_client(csr(ec.generate_private_key(ec.SECP256R1())), eui)
    assert refused.value.message == 'eui must be 16 lower-case hex digits'
