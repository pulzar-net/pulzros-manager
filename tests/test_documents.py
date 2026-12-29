from datetime import UTC, datetime

from pulzros_manager import documents


def test_uplinks(example):
    up = documents.uplinks(example('push-uplinks.json')['result'])
    assert up['order'] == ['wan', 'wwifi'] and up['active'] == 'wan'
    assert up['tracking'] == {'ips': ['1.1.1.1', '8.8.8.8'], 'interval': 5, 'down': 3, 'up': 3}
    assert up['uplinks'][0]['state'] == 'online' and up['uplinks'][1]['up'] is False
    assert documents.uplinks({'uplinks': [{'iface': 'eth0; reboot'}]})['uplinks'] == []
    assert documents.uplinks({}) is None


def test_dns(example):
    dns = documents.dns(example('push-dns.json')['result'])
    assert dns['upstream']['servers'] == ['192.168.8.1', '2001:db8::1']
    assert dns['hosts'] == [{'name': 'plc.lan', 'ip': '192.168.10.20'}]
    assert dns['rebind'] == {'protection': True, 'allowed': ['example.net']}


def test_ports():
    ports = documents.ports({'ports': [
        {'name': 'wan', 'label': 'WAN<script>', 'role': 'uplink', 'link': {'up': True, 'speed': 1000},
         'addressing': {'mode': 'static', 'address': '192.0.2.2', 'netmask': '255.255.255.0',
                        'gateway': '192.0.2.1', 'dns': ['192.0.2.1', 'x']},
         'uplink': {'iface': 'wan', 'state': {'up': True, 'address': '192.0.2.2/24'}}},
        {'name': 'lan1', 'role': 'bridge'},
    ], 'pending': {'until': 1797600060}})
    wan, lan1 = ports['ports']
    assert wan['label'] == 'WANscript'
    assert wan['addressing']['dns'] == ['192.0.2.1']
    assert wan['uplink']['state']['address'] == '192.0.2.2/24'
    assert lan1['role'] == 'none' and lan1['uplink'] is None
    assert ports['pending'] == {'until': 1797600060}


def test_lan():
    at = datetime(2026, 12, 21, tzinfo=UTC)
    summary, clients = documents.lan({
        'configured': True, 'address': '192.168.10.1', 'prefix': 24,
        'clients': [{'mac': 'A8-61-0A-33-00-01', 'ip': '192.168.10.20', 'hostname': 'plc', 'online': True,
                     'firstSeen': 1797500000, 'services': [80, 9999]},
                    {'mac': 'not a mac'}],
        'tunnels': [{'name': 'site', 'address': '10.0.0.2/24', 'latestHandshake': int(at.timestamp()) - 10}],
    }, at)
    assert summary['prefix'] == 24
    assert summary['tunnels'][0]['up'] is True
    assert len(clients) == 1
    assert clients[0]['mac'] == 'a8:61:0a:33:00:01' and clients[0]['services'] == [80]
    assert clients[0]['first_seen'].year == 2026
    assert documents.lan({'configured': False}) == (None, [])


def test_console_reads():
    assert documents.lorawan({'region': 'US915', 'backhaul': {'allowCellular': False}}) == {
        'region': 'US915', 'regionPlan': None, 'allowCellular': False, 'sending': None, 'buffer': None,
        'persistent': None, 'brokerRunning': None}
    cell = documents.cellular({'cellular': {'enabled': True, 'modem': {
        'present': True, 'model': 'EG25-G',
        'slots': [{'slot': 1, 'present': True, 'active': True}, {'slot': 2, 'present': False}]}}})
    assert cell['slot'] == 1 and cell['modem']['model'] == 'EG25-G'
    lock = documents.lock_status({'usb': {'ports': [{'port': '1-1', 'mode': 'locked'}]}})
    assert lock['usb']['ports'][0]['mode'] == 'locked'


def test_region_plan():
    plan = documents.lorawan({'region': 'US915', 'regionPlan': {
        'region': 'US915', 'setBy': 'detected', 'band': '902-928', 'bandSource': 'factory', 'factoryPlan': 'US915',
        'country': 'AU', 'countrySource': 'map', 'plan': None, 'planSource': None,
        'choices': ['AU915', 'AS923_2', 'not a plan'], 'mismatch': 'plan'}})['regionPlan']
    assert plan['band'] == '902-928' and plan['country'] == 'AU' and plan['countrySource'] == 'map'
    assert plan['choices'] == ['AU915', 'AS923_2'] and plan['mismatch'] == 'plan'
    odd = documents.region_plan({'setBy': 'root', 'band': '915 MHz', 'country': 'usa', 'choices': 'US915'})
    assert odd['setBy'] is None and odd['band'] is None and odd['country'] is None and odd['choices'] == []


def test_a_station_rate_is_whole_megabits():
    stations = [{'id': 'sta', 'rate': 433}, {'id': 'sta2', 'rate': 0}, {'id': 'sta3', 'rate': 1.5}]
    raw = {'radios': [], 'interfaces': stations}
    assert [i['rate'] for i in documents.wireless(raw)['interfaces']] == [433, None, None]


def test_radios():
    page = documents.radios({
        'radios': [{'id': 'radio0', 'band': '2g', 'present': True, 'hardware': 'SF19A28\x07',
                    'channel': {'configured': 'auto', 'current': 6}, 'width': {'configured': 20, 'htmode': 'HE20'},
                    'txpower': {'configured': None, 'current': 20, 'max': 20},
                    'capabilities': {'known': True, 'modes': ['AP', 'managed', '<x>'], 'widths': [20, 40],
                                     'channels': [{'channel': 6, 'mhz': 2437, 'dfs': False}, {'channel': 'x'}],
                                     'room': {'ap': True, 'uplink': False}},
                    'interfaces': [{'id': 'pulzr_ap_0', 'role': 'ap', 'owner': 'console', 'ssid': 'Doonie Shed',
                                    'security': 'sae-mixed', 'key': 'hunter22', 'up': True,
                                    'networks': [{'id': 'lan', 'label': 'LAN'}],
                                    'clients': [{'mac': 'AA:BB:CC:DD:EE:FF', 'signal': -50}, {'mac': 'nope'}]},
                                   {'id': 'pulzr_sta', 'role': 'uplink', 'ssid': 'Site'}]}],
        'uplinks': [{'id': 'pulzr_sta2', 'iface': 'wwifi2', 'radio': 'radio1', 'ssid': 'Site', 'up': True,
                     'address': '10.0.0.9'}, {'iface': 'eth9', 'radio': 'radio1'}],
        'handover': {'state': 'joining', 'iface': 'wwifi2', 'radio': 'radio1'}})
    r = page['radios'][0]
    assert r['hardware'] == 'SF19A28' and r['channel'] == {'configured': 'auto', 'current': 6, 'mhz': None}
    assert r['capabilities']['modes'] == ['AP', 'managed']
    assert r['capabilities']['channels'] == [{'channel': 6, 'mhz': 2437, 'maxDbm': None, 'dfs': False}]
    ap, sta = r['interfaces']
    assert ap['clients'] == [{'mac': 'aa:bb:cc:dd:ee:ff', 'signal': -50, 'inactive': None, 'rx': None, 'tx': None}]
    assert sta['clients'] is None, 'not said is not nobody'
    assert [u['iface'] for u in page['uplinks']] == ['wwifi2'] and page['handover']['state'] == 'joining'
    assert 'hunter22' not in repr(page)
    bad = {'radios': [], 'handover': {'state': 'joining', 'iface': 'eth0; reboot'}}
    assert documents.radios(bad)['handover'] is None
    assert documents.radios({}) is None


def test_power_push():
    assert documents.power_push({'input': 'lost', 'uptime': 86412}) == \
        {'input': 'lost', 'uptime': 86412, 'outSeconds': None, 'battery': None}
    assert documents.power_push({'input': 'mains', 'uptime': 86415, 'outSeconds': 3})['outSeconds'] == 3
    assert documents.power_push({'input': 'battery', 'uptime': 1, 'battery': {
        'state': 'ok', 'remainingPercent': 82, 'voltage': 12.6, 'secret': 'x'}})['battery'] == \
        {'state': 'ok', 'remainingPercent': 82, 'voltage': 12.6}
    assert documents.power_push({'input': 'sideways'}) is None
    assert documents.power_push('lost') is None


def test_one_odd_value_costs_only_itself():
    """NaN, infinity and a lone surrogate cross to the core as null (U+FFFD in
    a string): the client keeps everything else."""
    at = datetime(2026, 12, 21, tzinfo=UTC)
    summary, clients = documents.lan({
        'configured': True, 'address': '192.168.10.1', 'prefix': 24,
        'clients': [{'mac': 'a8:61:0a:33:00:01', 'ip': '192.168.10.20', 'hostname': 'plc\ud800',
                     'online': True, 'firstSeen': float('nan'), 'services': [80, float('inf')]}],
    }, at)
    assert summary['prefix'] == 24
    assert len(clients) == 1 and clients[0]['ip'] == '192.168.10.20'
    assert clients[0]['first_seen'] is None
