import base64
import hashlib

from pulzros_manager import claims
from pulzros_manager.reference import cli
from pulzros_manager.reference.hooks import Broker, mosquitto_hash


def test_mosquitto_hashes():
    h = mosquitto_hash('hunter2')
    _, seven, rounds, salt, digest = h.split('$')
    assert seven == '7' and rounds == '101'
    assert base64.b64decode(digest) == hashlib.pbkdf2_hmac('sha512', b'hunter2', base64.b64decode(salt), 101)


def test_broker_logins_replace_the_line(tmp_path):
    broker = Broker('mqtt.example.net', str(tmp_path / 'passwd'))
    broker.login('a')
    broker.login('b')
    broker.login('a')
    lines = (tmp_path / 'passwd').read_text().splitlines()
    assert [line.split(':')[0] for line in lines] == ['b', 'a']


def test_the_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv('PULZROS_MANAGER_DB', str(tmp_path / 'm.db'))
    monkeypatch.setenv('PULZROS_MANAGER_KEY', str(tmp_path / 'key.pem'))
    monkeypatch.setenv('MOSQUITTO_PASSWORD_FILE', str(tmp_path / 'passwd'))
    monkeypatch.setenv('GATEWAY_MQTT_HOST', 'mqtt.example.net')
    assert cli.main(['keygen']) == 0
    assert 'BEGIN PUBLIC KEY' in capsys.readouterr().out
    assert cli.main(['keygen']) == 1

    from pulzros_manager.reference.app import create_app
    client = create_app().test_client()
    cid, secret, commitment = claims.new_claim()
    eui = '9483c4fffe18a2b0'
    client.post('/api/v1/gateway-ops/claim/register', json={'claimId': cid, 'commitment': commitment, 'eui': eui})
    assert cli.main(['claims']) == 0
    assert cid in capsys.readouterr().out
    assert cli.main(['adopt', f'https://m.example/adopt#{cid}', '--name', 'Bench']) == 0
    bundle = client.post('/api/v1/gateway-ops/claim/poll', json={'claimId': cid, 'secret': secret}).get_json()
    assert bundle['state'] == 'adopted' and 'BEGIN PUBLIC KEY' in bundle['recoveryPublicKey']
    assert bundle['mqtt'] == {'host': 'mqtt.example.net', 'topicPrefix': '', 'username': eui,
                              'password': bundle['mqtt']['password']}
    assert (tmp_path / 'passwd').read_text().startswith(f'{eui}:$7$')
    answer = client.post('/api/v1/gateway-ops/report', json={'claimId': cid, 'secret': secret,
                                                             'facts': {'wiredUsable': True}}).get_json()
    assert answer['backhaul'] == 'ethernet'
    assert client.post('/api/v1/gateway-ops/wireguard/enroll',
                       json={'claimId': cid, 'secret': secret,
                             'publicKey': 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg='}).status_code == 409
    assert client.get('/adopt').status_code == 200
    assert cli.main(['release', eui]) == 0
    assert client.post('/api/v1/gateway-ops/report', json={'claimId': cid, 'secret': secret}).get_json() == \
        {'error': 'No such gateway.'}
