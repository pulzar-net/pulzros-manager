from pulzros_manager import facts


def test_a_report_keeps_what_is_well_formed(example):
    cleaned = facts.clean(example('report.json')['facts'])
    assert cleaned['osVersion'] == '0.7.21'
    assert cleaned['wiredUsable'] is True
    assert cleaned['consolePort'] == 443 and cleaned['tunnelConsolePort'] == 8080
    assert cleaned['listening'] == [22, 443]
    assert cleaned['system']['features'] == 'wifi,lan,dns,failover,speedtest,apply,lock'
    assert cleaned['wiredRouters'] == [{'iface': 'wan', 'address': '192.168.8.1', 'mac': '94:83:c4:18:a2:01'}]
    assert cleaned['stats'] == {'cpuPercent': 4.5, 'memoryUsedPercent': 38.2, 'temperatureC': 51.0}
    assert cleaned['simIccid'] is None and cleaned['modemKind'] is None


def test_a_bad_value_costs_that_value_only():
    cleaned = facts.clean({'osVersion': '0.7.21', 'consolePort': True, 'sshPort': 70000, 'modemKind': 'telepathy',
                           'consoleScheme': 'gopher', 'listening': 'all', 'stats': {'cpuPercent': 900},
                           'system': {'uptime': 5, 'secret': 'x', 'board': 'b' * 100}, 'org': 'mine'})
    assert cleaned['osVersion'] == '0.7.21'
    assert cleaned['consolePort'] is None and cleaned['sshPort'] is None
    assert cleaned['modemKind'] is None and cleaned['consoleScheme'] is None
    assert cleaned['listening'] is None
    assert cleaned['stats'] == {}
    assert cleaned['system'] == {'uptime': '5', 'board': 'b' * 64}
    assert 'org' not in cleaned


def test_absent_is_not_empty():
    assert facts.clean({}) == {}
    assert facts.clean(None) == {}
    assert 'addons' not in facts.clean({'osVersion': '1'})
    assert facts.clean({'addons': None}) == {'addons': None}


def test_backhaul_is_derived_and_sticky():
    assert facts.derive_backhaul({'wiredUsable': True}, None) == 'ethernet'
    # A wired site whose switch reboots stays wired.
    assert facts.derive_backhaul({'wiredUsable': False, 'modemPresent': True}, 'ethernet') == 'ethernet'
    assert facts.derive_backhaul({'tunnelVia': 'wifi', 'modemPresent': True}, 'cellular') == 'wifi'
    assert facts.derive_backhaul({'modemPresent': True}, 'wifi') == 'wifi'
    assert facts.derive_backhaul({'modemPresent': True}, None) == 'cellular'
    assert facts.derive_backhaul({}, 'mesh') == 'mesh'
    assert facts.derive_backhaul({}, None) is None


def test_setup_ap():
    assert facts.setup_ap(False) is False
    assert facts.setup_ap({'ssid': 'Pulzr-1234', 'key': 'abcd1234'}) == {'ssid': 'Pulzr-1234', 'key': 'abcd1234'}
    assert facts.setup_ap({'ssid': 'Pulzr-1234', 'key': 'short'}) is None
    assert facts.setup_ap(None) is None


def test_radios_are_clipped():
    radios = facts.radios({'detected': [
        {'id': 'usb-1-1', 'bus': 'usb', 'state': 'free', 'label': 'Dongle\x00' + 'x' * 200,
         'protocols': ['zigbee', 'x']},
        {'id': 'usb-1-1', 'bus': 'usb', 'state': 'free'},
        {'id': 'nope', 'bus': 'usb', 'state': 'free'},
    ]})
    assert len(radios['detected']) == 1
    assert len(radios['detected'][0]['label']) == 120 and '\x00' not in radios['detected'][0]['label']
    assert radios['detected'][0]['protocols'] == ['zigbee']
    assert radios['modems'] is None and radios['usb'] is None


def test_a_usb_concentrator_keeps_its_protocol():
    radios = facts.radio_list({'detected': [
        {'id': 'usb-0483_5740-335837503035', 'bus': 'usb', 'state': 'in-use', 'adapter': 'semtech-sx130x-usb',
         'label': 'LoRaWAN concentrator (USB)', 'protocol': 'lorawan', 'protocols': ['lorawan'], 'ncp': 'sx130x'},
    ]})
    assert (radios[0]['protocol'], radios[0]['protocols'], radios[0]['ncp']) == ('lorawan', ['lorawan'], 'sx130x')


def test_lock():
    lock = facts.lock({'usb': {'locked': 2, 'off': True}, 'sim': {'pinned': True, 'state': 'ok'},
                       'blocked': [{'at': 5, 'kind': 'usb', 'port': '1-1', 'id': '0bda:8153:x', 'label': '<b>'}]})
    assert lock['usb'] == {'locked': 2, 'off': 0, 'allow': 0}
    assert lock['sim'] == {'pinned': True, 'state': 'ok'}
    assert lock['blocked'][0]['label'] == 'b'


def test_feature_words_are_all_known_or_unreadable():
    assert facts.features({'features': 'lorawan, gnss,cellular'}) == ['lorawan', 'gnss', 'cellular']
    assert facts.features({'features': 'cellularwifilan'}) is None
    assert facts.features({}) is None


def test_a_modem_kind_is_a_known_word_or_none():
    assert facts.modem_kind('hilink') == 'hilink'
    for bad in (None, '', 'QMI', 'hilink ', 1, True, ['at'], {'kind': 'at'}):
        assert facts.modem_kind(bad) is None


def test_reboots():
    raw = [{'boot': 'b2', 'cause': 'power', 'detail': 'The input power failed.', 'by': '', 'uptime': 900,
            'at': 1797600000},
           {'boot': 'b1', 'cause': 'unknown', 'detail': None, 'by': None, 'uptime': None, 'at': 5},
           {'boot': 'b1', 'cause': 'asked'}, {'boot': 'x', 'cause': 'sideways'}, 'no']
    assert facts.clean({'reboots': raw})['reboots'] == [
        {'boot': 'b2', 'cause': 'power', 'detail': 'The input power failed.', 'by': None, 'uptime': 900,
         'at': 1797600000},
        {'boot': 'b1', 'cause': 'unknown', 'detail': None, 'by': None, 'uptime': None, 'at': None}]
    assert facts.clean({'reboots': None}) == {'reboots': None}
    assert len(facts.reboots([{'boot': str(i), 'cause': 'asked'} for i in range(20)])) == 10


def test_power():
    raw = {'input': 'lost', 'lostAgo': 4, 'battery': None,
           'history': [{'at': 1797600000, 'boot': 'b2', 'uptime': 50, 'outcome': 'restored', 'outSeconds': 3},
                       {'at': None, 'boot': 'b1', 'uptime': 900, 'outcome': 'rebooted', 'outSeconds': 7},
                       {'boot': 'b0', 'outcome': 'exploded'}]}
    assert facts.clean({'power': raw})['power'] == {
        'input': 'lost', 'lostAgo': 4, 'battery': None,
        'history': [{'at': 1797600000, 'boot': 'b2', 'uptime': 50, 'outcome': 'restored', 'outSeconds': 3},
                    {'at': None, 'boot': 'b1', 'uptime': 900, 'outcome': 'rebooted', 'outSeconds': None}]}
    assert facts.power({'input': 'mains', 'lostAgo': 9, 'history': 'x'}) == \
        {'input': 'mains', 'lostAgo': None, 'battery': None, 'history': []}
    assert facts.clean({'power': None}) == {'power': None}
    assert facts.power({'input': 'nuclear'}) is None
