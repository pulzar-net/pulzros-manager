import json

import pytest

from pulzros_manager import mqtt

EUI = '9483c4fffe18a2b0'


def test_requests():
    doc = mqtt.request('lan-policy', mac='a8:61:0a:33:00:01', policy='internet')
    assert doc['op'] == 'lan-policy' and len(doc['id']) == 32
    with pytest.raises(ValueError) as e:
        mqtt.request('exec', command='reboot')
    assert str(e.value) == 'exec is not an operation a PulzrOS gateway performs.'
    with pytest.raises(ValueError) as e:
        mqtt.request('status', id='mine')
    assert str(e.value) == 'id and op are set here.'
    assert not isinstance(e.value, mqtt._core.Refused)


def test_pushes(example):
    push = mqtt.parse_push(f'parkeze/gateway/{EUI.upper()}/mgmt/response', json.dumps(example('push-uplinks.json')))
    assert push.eui == EUI and push.kind == 'uplinks' and push.at == 1797600000
    answer = json.dumps({'id': 'abc', 'ok': True, 'result': {}})
    assert mqtt.parse_push(f'parkeze/gateway/{EUI}/mgmt/response', answer) is None
    assert mqtt.parse_push(f'parkeze/gateway/{EUI}/mgmt/request', json.dumps(example('push-uplinks.json'))) is None
    assert mqtt.parse_push('parkeze/gateway/zz/mgmt/response', json.dumps(example('push-uplinks.json'))) is None
    assert mqtt.parse_push(f'parkeze/gateway/{EUI}/mgmt/response', b'\xff') is None
    bad_kind = example('push-uplinks.json') | {'push': 'secrets'}
    assert mqtt.parse_push(f'parkeze/gateway/{EUI}/mgmt/response', json.dumps(bad_kind)) is None


def test_state():
    assert mqtt.parse_state(f'parkeze/gateway/{EUI}/mgmt/state', b'') == (EUI, None)
    assert mqtt.parse_state(f'parkeze/gateway/{EUI}/mgmt/state', b'{"lan": {}}') == (EUI, {'lan': {}})
    assert mqtt.parse_state(f'parkeze/gateway/{EUI}/mgmt/state', b'[]') is None


def test_a_power_push_has_no_clock_time(example):
    push = mqtt.parse_push(f'parkeze/gateway/{EUI}/mgmt/response', json.dumps(example('push-power.json')))
    assert push.kind == 'power' and push.at is None and push.result == {'input': 'lost', 'uptime': 86412}


def test_a_push_with_odd_numbers(example):
    """A gateway's 1e309 or NaN is null, not a lost push."""
    doc = example('push-uplinks.json')
    text = json.dumps(doc)[:-1] + ', "extra": [NaN, 1e309, Infinity]}'
    push = mqtt.parse_push(f'parkeze/gateway/{EUI}/mgmt/response', text)
    assert push is not None and push.kind == 'uplinks'
