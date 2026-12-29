import base64
import json

import pytest

from pulzros_manager import tokens
from pulzros_manager.tokens import Signer, TokenError

EUI = '9483c4fffe18a2b0'


def test_sign_in_token_is_what_a_gateway_verifies():
    signer = Signer.generate()
    token = signer.sign_in(EUI.upper(), 'pat@example.net', ttl=99999, now=1000)
    encoded, signature = token.split('.')
    # Compact JSON, sorted keys: the exact text signed is the base64 itself.
    assert base64.b64decode(encoded) == b'{"device":"9483c4fffe18a2b0","exp":4600,"sub":"pat@example.net","typ":"sso"}'
    signer.key.public_key().verify(base64.b64decode(signature), encoded.encode())
    assert tokens.verify(signer.public_pem(), token, 'sso')['exp'] == 1000 + tokens.MAX_TTL
    assert tokens.verify(signer.public_pem(), token, 'bundle') is None
    assert tokens.verify(Signer.generate().public_pem(), token, 'sso') is None


def test_terminal_tokens():
    signer = Signer.generate()
    payload = tokens.verify(signer.public_pem(), signer.sign_in(EUI, 'pat', terminal_request='r1', shell=True), 'sso')
    assert payload['aud'] == 'terminal' and payload['req'] == 'r1' and payload['shell'] is True
    with pytest.raises(TokenError):
        signer.sign_in(EUI, 'pat', shell=True)
    with pytest.raises(TokenError):
        signer.sign_in('nope', 'pat')
    with pytest.raises(TokenError):
        signer.sign_in(EUI, '')
    # A caller's stray type is a refusal it can answer, never a TypeError.
    for gateway, subject in ((EUI, 5), (EUI, None), (None, 'pat'), (12, 'pat')):
        with pytest.raises(TokenError):
            signer.sign_in(gateway, subject)


def test_bundles_say_they_are_bundles():
    signer = Signer.generate()
    signed = signer.bundle({'eui': EUI, 'typ': 'sso', 'org': 'x'})
    payload = json.loads(base64.b64decode(signed['bundle']))
    assert payload['typ'] == 'bundle'
    assert tokens.verify(signer.public_pem(), f"{signed['bundle']}.{signed['signature']}", 'bundle')
    with pytest.raises(TokenError):
        signer.bundle({'org': 'x'})


def test_recovery_challenges():
    signer = Signer.generate()
    challenge = f'{EUI}.{"a" * 24}.1000'
    signature = signer.challenge(challenge, now=1000)
    signer.key.public_key().verify(base64.b64decode(signature), challenge.encode())
    signer.challenge(challenge + '.shell', now=1000)
    for bad, now, status in ((challenge, 1000 + 86401, 410), (challenge, 1000 - 3601, 400), ('x.y.z', 1000, 400)):
        with pytest.raises(TokenError) as refused:
            signer.challenge(bad, now=now)
        assert refused.value.status == status
    for bad, words in ((f'{challenge}.root', 'That is not a recovery challenge.'),
                       (f'{EUI[:15]}.{"a" * 24}.1000', 'That challenge does not name a gateway.'),
                       (f'{EUI}.{"g" * 24}.1000', 'Malformed challenge nonce.'),
                       (f'{EUI}.{"a" * 24}.soon', 'Malformed challenge timestamp.')):
        with pytest.raises(TokenError) as refused:
            signer.challenge(bad, now=1000)
        assert refused.value.message == words


def test_keys_round_trip():
    signer = Signer.generate()
    again = Signer.from_pem(signer.private_pem())
    assert again.public_pem() == signer.public_pem()
