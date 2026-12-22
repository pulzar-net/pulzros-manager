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
        'region': 'US915', 'allowCellular': False, 'sending': None, 'buffer': None}
    cell = documents.cellular({'cellular': {'enabled': True, 'modem': {
        'present': True, 'model': 'EG25-G',
        'slots': [{'slot': 1, 'present': True, 'active': True}, {'slot': 2, 'present': False}]}}})
    assert cell['slot'] == 1 and cell['modem']['model'] == 'EG25-G'
    lock = documents.lock_status({'usb': {'ports': [{'port': '1-1', 'mode': 'locked'}]}})
    assert lock['usb']['ports'][0]['mode'] == 'locked'


def test_a_station_rate_is_whole_megabits():
    stations = [{'id': 'sta', 'rate': 433}, {'id': 'sta2', 'rate': 0}, {'id': 'sta3', 'rate': 1.5}]
    raw = {'radios': [], 'interfaces': stations}
    assert [i['rate'] for i in documents.wireless(raw)['interfaces']] == [433, None, None]
