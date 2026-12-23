"""A gateway's report, read the way a manager can trust it.

Everything here takes what a gateway sent and returns only what is well
formed: each value checked against what PulzrOS sends (spec/schemas/
facts.yaml), clipped, or dropped. A bad value costs that value, never the
report: a gateway that sends one odd reading is still reporting, and a
manager that refused the whole report would lose every other fact in it.

Nothing here decides anything about trust except `derive_backhaul`, which
is the one conclusion a manager draws rather than takes, and `TAKEN`, the
facts a gateway may state at all. A gateway may state facts about itself; it
never states who owns it, what it is called, or where a person is sent to
reach it, and nothing in a report can say any of those.
"""

from __future__ import annotations

import math
import re
from typing import Any

from . import documents

# ── the report as a whole ───────────────────────────────────────────────────

# Facts kept as they come, after a type check: a word, a flag, a port.
WORDS = ('board', 'osVersion', 'modemModel', 'tunnelState', 'tunnelVia', 'wifiUplink',
         'sshHostKey', 'concentrator', 'region')
FLAGS = ('modemPresent', 'wiredUsable', 'sshCa')
PORTS = ('consolePort', 'sshPort', 'tunnelConsolePort')

MODEM_KINDS = frozenset({'qmi', 'mbim', 'at', 'hilink', 'tether'})
# A USB Ethernet modem: no SIM the gateway can read, so none is waited for.
SIMLESS_MODEM_KINDS = frozenset({'hilink', 'tether'})

_ICCID = re.compile(r'^[0-9]{18,22}$')
_UPLINK = documents.UPLINK
_SETUP_AP_KEY = re.compile(r'^[A-Za-z0-9]{8,63}$')
_FINGERPRINT = re.compile(r'^[0-9a-f]{64}$')
_CSR = re.compile(r'^[A-Za-z0-9+/=]+$')
MAX_CSR = 4096


def clean(facts: Any) -> dict:
    """Every fact this module knows, each checked; unknown keys dropped.

    A key is in the answer only if it was in the report, so a manager can
    tell "not said" (older firmware) from "said, and empty". A value that is
    present but unusable comes back as None.
    """
    if not isinstance(facts, dict):
        return {}
    out: dict = {}
    for key in WORDS:
        if key in facts:
            value = facts[key]
            out[key] = value[:256] if isinstance(value, str) and value else None
    for key in FLAGS:
        if key in facts:
            out[key] = facts[key] if isinstance(facts[key], bool) else None
    for key in PORTS:
        if key in facts:
            out[key] = port(facts[key])
    if 'consoleScheme' in facts:
        out['consoleScheme'] = facts['consoleScheme'] if facts['consoleScheme'] in ('http', 'https') else None
    if 'modemKind' in facts:
        out['modemKind'] = modem_kind(facts['modemKind'])
    if 'simIccid' in facts:
        out['simIccid'] = iccid(facts['simIccid'])
    if 'activeUplink' in facts:
        out['activeUplink'] = documents.uplink(facts['activeUplink'])
    if 'apply' in facts:
        out['apply'] = facts['apply'] in (1, True)
    if 'wifi' in facts:
        wifi = facts['wifi'] if isinstance(facts['wifi'], dict) else {}
        out['wifi'] = {'ssid': documents.line(wifi.get('ssid'), 32)}
    if 'system' in facts:
        out['system'] = system(facts['system'])
    if 'simSlots' in facts:
        out['simSlots'] = sim_slots(facts['simSlots'])
    if 'speedtest' in facts:
        out['speedtest'] = speedtest_latest(facts['speedtest'])
    if 'rakPower' in facts:
        out['rakPower'] = rak_power(facts['rakPower'])
    if 'reboots' in facts:
        out['reboots'] = reboots(facts['reboots'])
    if 'power' in facts:
        out['power'] = power(facts['power'])
    if 'stats' in facts:
        out['stats'] = stats(facts['stats'])
    if 'addons' in facts:
        out['addons'] = addons(facts['addons'])
    if 'thread' in facts:
        out['thread'] = thread(facts['thread'])
    if 'radios' in facts:
        out['radios'] = radios(facts['radios'])
    if 'lock' in facts:
        out['lock'] = lock(facts['lock'])
    if 'listening' in facts:
        out['listening'] = documents.services(facts['listening'])
    if 'wiredRouters' in facts:
        out['wiredRouters'] = wired_routers(facts['wiredRouters'])
    if 'setupAp' in facts:
        out['setupAp'] = setup_ap(facts['setupAp'])
    if 'consoleCertificate' in facts:
        out['consoleCertificate'] = console_certificate(facts['consoleCertificate'])
    if 'consoleCsr' in facts:
        csr = facts['consoleCsr']
        out['consoleCsr'] = csr if isinstance(csr, str) and len(csr) <= MAX_CSR and _CSR.match(csr) else None
    return out


def derive_backhaul(facts: dict, current: str | None) -> str | None:
    """How the gateway reaches the internet, decided by the manager.

    The gateway reports what it sees (a modem, a usable wired path, which
    uplink the tunnel is on); this turns that into the one word a manager
    acts on. Not taken from the gateway as a finished answer: backhaul is what
    a person reads to decide whether an operation costs data, and a gateway
    that named its own could make a metered link look free.

    Ethernet is sticky. `wiredUsable` is a live reading, so a wired site whose
    switch reboots reports false for a minute; flipping to cellular then would
    make every wired-with-SIM-backup site flap. Once wired, only a person moves
    it off. Wi-Fi is sticky the same way and outranks a SIM, because a site
    that joined somebody's Wi-Fi did it to stop paying for data. Cellular is
    concluded only for a gateway with a modem that has never had a wired path.
    `mesh` is set by a person and kept.
    """
    if current == 'ethernet' or facts.get('wiredUsable') is True:
        return 'ethernet'
    if current == 'mesh':
        return current
    if facts.get('tunnelVia') == 'wifi':
        return 'wifi'
    if current in ('cellular', 'wifi'):
        return current
    if facts.get('modemPresent') is True:
        return 'cellular'
    return None


# ── single facts ────────────────────────────────────────────────────────────

def port(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 1 <= value <= 65535 else None


def iccid(value: Any) -> str | None:
    return value if isinstance(value, str) and _ICCID.match(value) else None


def modem_kind(value: Any) -> str | None:
    return value if isinstance(value, str) and value in MODEM_KINDS else None


SYSTEM_KEYS = ('parkeze_version', 'parkeze_build', 'openwrt', 'board',
               'uptime', 'wan_ip', 'cellular_ip', 'tunnel_ip', 'concentrator',
               # on, off, or absent: whether the gateway scans for beacons.
               'bluetooth',
               # The image's feature words: what it was built to be. A router
               # is an image without lorawan.
               'features',
               # Its Wi-Fi radios' bands, 2g,5g,6g.
               'wifi_bands',
               # What its add-ons can do for a codec, comma separated.
               'capabilities')
FEATURE_WORDS = frozenset(('lorawan', 'gnss', 'bluetooth', 'cellular', 'wifi', 'lan',
                           'dns', 'failover', 'speedtest', 'apply',
                           'modbus', 'zigbee', 'zwave', 'matter', 'thread',
                           'lock'))


def system(value: Any) -> dict:
    """pulzr-gateway-facts: the allowlisted keys, each a string of at most 64."""
    if not isinstance(value, dict):
        return {}
    return {
        key: str(value[key])[:64]
        for key in SYSTEM_KEYS
        if isinstance(value.get(key), (str, int)) and str(value[key]) != ''
    }


def features(system_facts: dict) -> list | None:
    """The feature words a gateway's image was built with, or None when it did
    not say or said it in a form that cannot be read. Comma separated; the
    first builds sent them with their spaces stripped ("cellularwifilan"),
    which would read as one unknown word, so any unknown word makes the whole
    list unreadable rather than quietly smaller."""
    words = [w for w in re.split(r'[,\s]+', (system_facts or {}).get('features') or '') if w]
    if not words or not set(words) <= FEATURE_WORDS:
        return None
    return words


def sim_slots(value: Any) -> list | None:
    """A modem's SIM holders, or None for a modem with one or none: a choice
    of slot is offered only where there is one."""
    if not isinstance(value, list) or not 2 <= len(value) <= 4:
        return None
    out = []
    for s in value:
        if not isinstance(s, dict) or not isinstance(s.get('slot'), int) or isinstance(s.get('slot'), bool) \
                or not 1 <= s['slot'] <= 9:
            return None
        out.append({'slot': s['slot'], 'present': s.get('present') is True, 'iccid': iccid(s.get('iccid')),
                    'active': s.get('active') is True})
    return out


def wired_routers(value: Any) -> list:
    out = []
    for r in (value if isinstance(value, list) else [])[:8]:
        if not isinstance(r, dict):
            continue
        mac = r.get('mac').lower() if isinstance(r.get('mac'), str) else None
        out.append({'iface': documents.uplink(r.get('iface')), 'address': documents.ipv4(r.get('address')),
                    'mac': mac if mac and documents.MAC.match(mac) else None})
    return [r for r in out if r['mac'] or r['address']]


def setup_ap(value: Any) -> dict | bool | None:
    """The setup access point's network and passphrase; False when the gateway
    cannot raise one; None when it could not be read this time, which must
    not drop a passphrase already held."""
    if value is False:
        return False
    if not isinstance(value, dict):
        return None
    ssid, key = value.get('ssid'), value.get('key')
    if not isinstance(ssid, str) or not 1 <= len(ssid) <= 32 \
            or not isinstance(key, str) or not _SETUP_AP_KEY.match(key):
        return None
    return {'ssid': ssid, 'key': key}


def console_certificate(value: Any) -> dict | None:
    """The fingerprint of the certificate the console serves, or None for its
    own self-signed one."""
    if not isinstance(value, dict):
        return None
    fingerprint = str(value.get('fingerprint') or '').lower()
    return {'fingerprint': fingerprint} if _FINGERPRINT.match(fingerprint) else None


# ── speed tests ─────────────────────────────────────────────────────────────

_SPEED_TEXT = re.compile(r'[^A-Za-z0-9 ,.()&/+_-]')
SPEEDTEST_KEEP = 120


def _num(value: Any, hi: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return round(float(value), 2) if 0 <= value <= hi else None


def _int(value: Any, lo: int = 0, hi: int = 2 ** 40) -> int | None:
    # bool is an int in Python, and True is not a count.
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if lo <= value <= hi else None


def _speed_text(value: Any, limit: int) -> str | None:
    return (_SPEED_TEXT.sub('', value)[:limit] or None) if isinstance(value, str) else None


def speedtest_result(r: Any) -> dict | None:
    """One test, or None for something that is not one."""
    if not isinstance(r, dict) or r.get('test') not in ('direct', 'tunnel') or not _int(r.get('at')):
        return None
    device = r.get('device')
    return {
        'at': r['at'],
        'test': r['test'],
        'iface': documents.uplink(r.get('iface')),
        'kind': r.get('kind') if r.get('kind') in documents.UPLINK_KINDS else None,
        'metered': r.get('metered') is True,
        'device': device if isinstance(device, str) and documents.DEVICE.match(device) else None,
        'via': r.get('via') if r.get('via') in ('wired', 'wifi') else None,
        'server': _speed_text(r.get('server'), 80),
        'secure': r.get('secure') is True,
        'downloadMbps': _num(r.get('downloadMbps'), 100000),
        'uploadMbps': _num(r.get('uploadMbps'), 100000),
        'pingMs': _num(r.get('pingMs'), 60000),
        'jitterMs': _num(r.get('jitterMs'), 60000),
        'error': _speed_text(r.get('error'), 120),
    }


def speedtest_latest(value: Any) -> list | None:
    """The report's `speedtest`: the last test of each kind on each uplink."""
    if not isinstance(value, list):
        return None
    return [c for c in (speedtest_result(r) for r in value[:16]) if c]


def _estimates(value: Any) -> list | None:
    if not isinstance(value, list):
        return None
    out = []
    for e in value[:4]:
        if not isinstance(e, dict) or not documents.uplink(e.get('iface')):
            continue
        out.append({'iface': e['iface'], 'seconds': _int(e.get('seconds'), 0, 60),
                    'estimateMB': _int(e.get('estimateMB'), 0, 100000),
                    'from': e.get('from') if e.get('from') in ('last test', 'assumed') else None})
    return out


def speedtest_status(value: Any) -> dict | None:
    """The `speedtest` operation's answer: the schedule, whether one is
    running, and the history."""
    if not isinstance(value, dict) or not isinstance(value.get('history'), list):
        return None
    sched = value.get('schedule') if isinstance(value.get('schedule'), dict) else {}
    at = sched.get('at') if isinstance(sched.get('at'), str) and re.match(r'^\d\d:\d\d$', sched['at']) else None
    running = value.get('running') if isinstance(value.get('running'), dict) else None
    return {
        'schedule': {'every': sched.get('every') if sched.get('every') in ('off', 'daily', 'weekly') else None,
                     'at': at},
        'running': running is not None,
        # The uplink a test of one alone runs on; None for a full run.
        'runningIface': documents.uplink(running.get('iface')) if running else None,
        # What a test of each metered uplink would cost, from firmware that
        # tests one uplink alone.
        'metered': _estimates(value.get('metered')),
        'history': [c for c in (speedtest_result(r) for r in value['history'][-SPEEDTEST_KEEP:]) if c],
    }


# ── RAK power board ─────────────────────────────────────────────────────────

POWER_PORT_STATES = ('open', 'closed', 'absent', 'error')
WATCHDOG_STATES = ('starting', 'fed', 'failing', 'absent')
BATTERY_STATES = ('starting', 'ok', 'absent', 'unanswered', 'error')


def _text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str) or value == '':
        return None
    return value[:limit]


def _number(value: Any) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _drop_none(d: dict) -> dict:
    return {k: v for k, v in d.items() if v is not None}


def rak_power(value: Any) -> dict | None:
    """A RAK power board's port, watchdog and battery, or None when the
    gateway sent none."""
    if not isinstance(value, dict):
        return None
    out: dict = {'running': value.get('running') is True,
                 'updatedAgo': _int(value.get('updatedAgo'), 0, 2 ** 31)}
    p = value.get('port')
    if isinstance(p, dict):
        out['port'] = _drop_none({
            'state': p.get('state') if p.get('state') in POWER_PORT_STATES else None,
            'device': _text(p.get('device'), 32),
            'error': _text(p.get('error'), 120),
        })
    wd = value.get('watchdog')
    if isinstance(wd, dict):
        out['watchdog'] = _drop_none({
            'state': wd.get('state') if wd.get('state') in WATCHDOG_STATES else None,
            'fedAgo': _int(wd.get('fedAgo'), 0, 2 ** 31),
            'failures': _int(wd.get('failures'), 0, 2 ** 31),
            'error': _text(wd.get('error'), 120),
        })
    bat = value.get('battery')
    if isinstance(bat, dict):
        out['battery'] = _drop_none({
            'state': bat.get('state') if bat.get('state') in BATTERY_STATES else None,
            'readAgo': _int(bat.get('readAgo'), 0, 2 ** 31),
            'voltage': _number(bat.get('voltage')),
            'healthPercent': _number(bat.get('healthPercent')),
            'remainingPercent': _number(bat.get('remainingPercent')),
            'remaining': _number(bat.get('remaining')),
            'fullCharge': _number(bat.get('fullCharge')),
            'error': _text(bat.get('error'), 120),
        })
    return _drop_none(out)


# ── stats ───────────────────────────────────────────────────────────────────

def _bounded(value: Any, lo: float = 0, hi: float = 1e18) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return float(value) if lo <= value <= hi else None


STAT_GAUGES = (('cpuPercent', 0, 100), ('memoryUsedPercent', 0, 100), ('temperatureC', -60, 200),
               ('storageUsedPercent', 0, 100), ('bufferDepth', 0, 1e9))
TRAFFIC_UPLINKS = ('wired', 'wifi', 'cellular')


def stats(value: Any) -> dict:
    """The gauges and counters for a manager's metrics, each in range."""
    if not isinstance(value, dict):
        return {}
    out: dict = {}
    for key, lo, hi in STAT_GAUGES:
        v = _bounded(value.get(key), lo, hi)
        if v is not None:
            out[key] = v
    signal = value.get('signalDbm')
    if isinstance(signal, dict):
        dbm = {k: _bounded(signal.get(k), -150, 0) for k in ('wifi', 'cellular')}
        dbm = _drop_none(dbm)
        if dbm:
            out['signalDbm'] = dbm
    traffic = value.get('traffic')
    if isinstance(traffic, dict):
        counted = {}
        for uplink in TRAFFIC_UPLINKS:
            counts = traffic.get(uplink)
            if isinstance(counts, dict):
                c = _drop_none({k: _bounded(counts.get(k)) for k in ('rxBytes', 'txBytes')})
                if c:
                    counted[uplink] = c
        if counted:
            out['traffic'] = counted
    return out


# ── add-ons ─────────────────────────────────────────────────────────────────

ADDON_STATES = ('installed', 'downloading', 'installing', 'removing', 'reverted', 'failed',
                'pending-restore', 'unavailable')
ADDON_NAME = re.compile(r'^[a-z0-9][a-z0-9-]{0,40}$')
_WORD = re.compile(r'^[a-z0-9-]{1,24}$')


def _words(value: Any, limit: int = 16) -> list:
    return sorted({w for w in (value or [])[:limit] if isinstance(w, str) and _WORD.match(w)}) \
        if isinstance(value, list) else []


def addons(value: Any) -> dict | None:
    """The add-ons wanted, refused and installed, or None when the gateway
    said it cannot tell."""
    if not isinstance(value, dict):
        return None
    items = {}
    raw_items = value.get('items') if isinstance(value.get('items'), dict) else {}
    for name, item in list(raw_items.items())[:16]:
        if not (isinstance(name, str) and ADDON_NAME.match(name) and isinstance(item, dict)):
            continue
        items[name] = {
            'state': item.get('state') if item.get('state') in ADDON_STATES else 'unavailable',
            'version': item.get('version') if isinstance(item.get('version'), str) else None,
            'builtIn': item.get('builtIn') is True,
            'health': item.get('health') if item.get('health') in ('ok', 'idle', 'failing') else None,
            'since': item.get('since') if isinstance(item.get('since'), (int, str)) else None,
            'error': item.get('error')[:300] if isinstance(item.get('error'), str) else None,
        }
    wanted = [n for n in (value.get('wanted') or [])[:16] if isinstance(n, str) and ADDON_NAME.match(n)] \
        if isinstance(value.get('wanted'), list) else []
    free = value.get('free') if isinstance(value.get('free'), int) and not isinstance(value.get('free'), bool) \
        and value['free'] >= 0 else None
    return {'wanted': wanted, 'deny': _words(value.get('deny')), 'items': items, 'free': free}


# ── Thread ──────────────────────────────────────────────────────────────────

THREAD_ROLES = ('disabled', 'detached', 'child', 'router', 'leader')
_HEX16 = re.compile(r'^[0-9a-f]{16}$')
_RLOC = re.compile(r'^[0-9a-f]{4}$')


def thread(value: Any) -> dict | None:
    """pulzr-thread's brief status, its snake_case keys in camelCase."""
    if not isinstance(value, dict):
        return None
    ds = value.get('dataset') if isinstance(value.get('dataset'), dict) else {}

    def hex16(v: Any) -> str | None:
        return v if isinstance(v, str) and _HEX16.match(v) else None

    def count(v: Any) -> int | None:
        return v if isinstance(v, int) and not isinstance(v, bool) else None
    return {
        'enabled': value.get('enabled') is True,
        'radio': value['radio'] if isinstance(value.get('radio'), str) and RADIO_ID.match(value['radio']) else None,
        'agent': value.get('agent') if value.get('agent') in ('running', 'stopped') else None,
        'role': value.get('role') if value.get('role') in THREAD_ROLES else None,
        'extAddress': hex16(value.get('ext_address')),
        'rloc16': value['rloc16'] if isinstance(value.get('rloc16'), str) and _RLOC.match(value['rloc16']) else None,
        'datasetId': hex16(ds.get('dataset_id')),
        'extPanId': hex16(ds.get('ext_pan_id')),
        'channel': count(ds.get('channel')),
        'routers': count(value.get('routers')),
        'borderRouters': count(value.get('border_routers')),
        'children': count(value.get('children')),
        'rcp': str(value['rcp'])[:64] if isinstance(value.get('rcp'), str) else None,
    }


# ── radios, modems and USB devices ──────────────────────────────────────────

RADIO_ID = re.compile(r'^(usb|uart|lan)-[a-z0-9._-]{1,96}$')
_ADAPTER = re.compile(r'^[a-z0-9][a-z0-9-]{1,62}$')
_HEX4 = re.compile(r'^[0-9a-f]{4}$')
BUSES = ('usb', 'uart', 'lan')
# lorawan: a USB concentrator pulzr-probe names (a RAK5146's STM32). It was
# dropped here, and the console listed the concentrator again beside its
# LoRaWAN row as a radio it could not name.
PROTOCOLS = ('zigbee', 'zwave', 'thread', 'ble', 'lorawan')
NCPS = ('ezsp', 'znp', 'deconz', 'zwave-serial', 'spinel', 'hci', 'sx130x')
RADIO_STATES = ('free', 'unidentified', 'in-use', 'missing', 'unsupported', 'failed')
PROBES = ('ok', 'no-answer', 'unavailable', 'not-allowed', 'error')
USES = ('modbus',)
MAX_RADIOS = 32
MODEM_HARDWARE = ('mbim', 'vendor', 'acm', 'mode-switch', 'ethernet', 'iphone')
_DRIVER = re.compile(r'^[a-z0-9_-]{1,32}$')
MAX_MODEMS = 8
MAX_USB = 16
_SERIAL = re.compile(r'^[a-z0-9._-]{1,40}$')


def _printable(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    value = ''.join(c for c in value if c.isprintable()).strip()
    return value[:limit] or None


def _one_of(value: Any, allowed: tuple) -> Any:
    return value if value in allowed else None


def radios(value: Any) -> dict | None:
    """The report's `radios`: detected radios, modems and other USB devices,
    or None when it says nothing usable."""
    detected = radio_list(value)
    if detected is None:
        return None
    return {'detected': detected, 'modems': modems(value), 'usb': usb_devices(value),
            'networks': [n for n in (value.get('networks') or [])[:8]
                         if isinstance(n, dict) and isinstance(n.get('radio'), str)]
            if isinstance(value.get('networks'), list) else None}


def radio_list(value: Any) -> list | None:
    """`radios.detected`, every field a person is shown checked or clipped: a
    gateway does not get to put arbitrary text in front of an admin."""
    if not isinstance(value, dict) or not isinstance(value.get('detected'), list):
        return None
    out, seen = [], set()
    for r in value['detected'][:MAX_RADIOS]:
        if not isinstance(r, dict):
            continue
        rid = r.get('id')
        if not isinstance(rid, str) or not RADIO_ID.match(rid) or rid in seen:
            continue
        bus, state = _one_of(r.get('bus'), BUSES), _one_of(r.get('state'), RADIO_STATES)
        if bus is None or state is None:
            continue
        seen.add(rid)
        usb = r.get('usb') if isinstance(r.get('usb'), dict) else None
        if usb is not None:
            usb = {k: v for k, v in {
                'vid': usb.get('vid') if _HEX4.match(str(usb.get('vid', ''))) else None,
                'pid': usb.get('pid') if _HEX4.match(str(usb.get('pid', ''))) else None,
                'manufacturer': _printable(usb.get('manufacturer'), 128),
                'product': _printable(usb.get('product'), 128),
                'serial': _printable(usb.get('serial'), 128),
            }.items() if v is not None} or None
        adapter = r.get('adapter') if isinstance(r.get('adapter'), str) and _ADAPTER.match(r['adapter']) else None
        protocols = [p for p in (r.get('protocols') or []) if p in PROTOCOLS] \
            if isinstance(r.get('protocols'), list) else []
        ezsp = r.get('ezsp')
        out.append({
            'id': rid, 'bus': bus, 'state': state,
            'port': _printable(r.get('port'), 64),
            'path': _printable(r.get('path'), 64),
            'adapter': adapter,
            'label': _printable(r.get('label'), 120) or 'Radio',
            'protocol': _one_of(r.get('protocol'), PROTOCOLS),
            'protocols': list(dict.fromkeys(protocols)),
            'ncp': _one_of(r.get('ncp'), NCPS),
            'firmware': _printable(r.get('firmware'), 64),
            'ezsp': ezsp if isinstance(ezsp, int) and not isinstance(ezsp, bool) and 0 <= ezsp <= 255 else None,
            'chip': _printable(r.get('chip'), 64),
            'address': _printable(r.get('address'), 64),
            'usb': usb,
            'probe': _one_of(r.get('probe'), PROBES),
            'use': _one_of(r.get('use'), USES),
        })
    return out


def modems(value: Any) -> list | None:
    """`radios.modems`, or None from firmware that predates it."""
    if not isinstance(value, dict) or not isinstance(value.get('modems'), list):
        return None
    out, seen = [], set()
    for m in value['modems'][:MAX_MODEMS]:
        if not isinstance(m, dict):
            continue
        mid = m.get('id')
        if not isinstance(mid, str) or not RADIO_ID.match(mid) or mid in seen:
            continue
        kind = _one_of(m.get('kind'), MODEM_HARDWARE)
        if kind is None:
            continue
        seen.add(mid)
        usb = m.get('usb') if isinstance(m.get('usb'), dict) else {}
        driver = m.get('driver')
        out.append({
            'id': mid, 'kind': kind,
            'label': _printable(m.get('label'), 120) or 'USB modem',
            'port': _printable(m.get('port'), 64),
            'driver': driver if isinstance(driver, str) and _DRIVER.match(driver) else None,
            'vid': usb.get('vid') if _HEX4.match(str(usb.get('vid', ''))) else None,
            'pid': usb.get('pid') if _HEX4.match(str(usb.get('pid', ''))) else None,
        })
    return out


def _private_router(value: Any) -> str | None:
    """A USB network device's next hop: a private IPv4 address, or None."""
    address = documents.ipv4_address(value)
    return str(address) if address and address.is_private and not address.is_loopback else None


def usb_devices(value: Any) -> list | None:
    """`radios.usb`, or None from firmware that predates it."""
    if not isinstance(value, dict) or not isinstance(value.get('usb'), list):
        return None
    out, seen = [], set()
    for m in value['usb'][:MAX_USB]:
        if not isinstance(m, dict) or not isinstance(m.get('id'), str) or not RADIO_ID.match(m['id']):
            continue
        if m['id'] in seen:
            continue
        usb = m.get('usb') if isinstance(m.get('usb'), dict) else {}
        vid, pid = str(usb.get('vid', '')), str(usb.get('pid', ''))
        if not (_HEX4.match(vid) and _HEX4.match(pid)):
            continue
        seen.add(m['id'])
        serial, driver = usb.get('serial'), m.get('driver')
        out.append({
            'id': m['id'], 'vid': vid, 'pid': pid,
            'label': _printable(m.get('label'), 120) or f'USB device {vid}:{pid}',
            'port': _printable(m.get('port'), 64),
            'serial': serial if isinstance(serial, str) and _SERIAL.match(serial) else None,
            'driver': driver if isinstance(driver, str) and _DRIVER.match(driver) else None,
            'router': _private_router(m.get('router')),
        })
    return out


# ── the lock ────────────────────────────────────────────────────────────────

SIM_STATES = ('unpinned', 'absent', 'ok', 'mismatch')
_LOCK_LABEL = re.compile(r'[^A-Za-z0-9 ._:@()/+-]')


def _lock_label(value: Any, size: int = 64) -> str:
    return _LOCK_LABEL.sub('', value)[:size] if isinstance(value, str) else ''


def lock(value: Any) -> dict | None:
    """pulzr-lock facts: counts of what is locked, the SIM pin, and the last
    twenty things it kept off. None from a gateway without the lock."""
    if not isinstance(value, dict):
        return None
    usb = value.get('usb') if isinstance(value.get('usb'), dict) else {}
    sim = value.get('sim') if isinstance(value.get('sim'), dict) else {}
    ethernet = value.get('ethernet') if isinstance(value.get('ethernet'), dict) else {}

    def count(v: Any) -> int:
        return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1000 else 0
    blocked = []
    for b in (value.get('blocked') or [])[-20:] if isinstance(value.get('blocked'), list) else []:
        if not isinstance(b, dict) or b.get('kind') not in ('usb', 'ethernet', 'sim'):
            continue
        at = b.get('at')
        if not isinstance(at, int) or isinstance(at, bool) or at <= 0:
            continue
        blocked.append({'at': at, 'kind': b['kind'], 'port': _lock_label(b.get('port'), 32),
                        'id': _lock_label(b.get('id'), 64), 'label': _lock_label(b.get('label')) or None})
    return {
        'usb': {'locked': count(usb.get('locked')), 'off': count(usb.get('off')), 'allow': count(usb.get('allow'))},
        'ethernet': {'locked': count(ethernet.get('locked'))},
        'sim': {'pinned': sim.get('pinned') is True,
                'state': sim.get('state') if sim.get('state') in SIM_STATES else 'unpinned'},
        'blocked': blocked,
    }


# ── reboots and power ───────────────────────────────────────────────────────

# Why it went down (pulzr-reboot): recorded before it did (asked, install,
# health, recovery; power when the power-fail input fired), or worked out at
# the next boot (watchdog; unknown when nothing was recorded and the
# watchdog did not fire). PulzrOS before 0.7.35 filed that last as power.
REBOOT_CAUSES = ('asked', 'install', 'health', 'recovery', 'power', 'watchdog', 'unknown')
MAX_REBOOTS = 10
# A clock time before this is a gateway whose clock was not set yet.
_SET_CLOCK = 1_600_000_000


def _unix(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > _SET_CLOCK else None


def reboots(value: Any) -> list | None:
    """The gateway's reboots, newest first, each boot once and at most ten;
    None for anything that is not a list."""
    if not isinstance(value, list):
        return None
    out: list = []
    seen: set = set()
    for r in value:
        if not isinstance(r, dict):
            continue
        boot, cause = _text(r.get('boot'), 64), r.get('cause')
        if not boot or cause not in REBOOT_CAUSES or boot in seen:
            continue
        seen.add(boot)
        out.append({
            'boot': boot, 'cause': cause,
            'detail': documents.line(r.get('detail'), 200), 'by': documents.line(r.get('by'), 80),
            'uptime': _int(r.get('uptime'), 0, 2 ** 31), 'at': _unix(r.get('at')),
        })
        if len(out) == MAX_REBOOTS:
            break
    return out


# What the gateway runs on (pulzr-power): mains; lost, the input gone and
# only its stored charge holding it up; battery.
POWER_INPUTS = ('mains', 'lost', 'battery')
POWER_OUTCOMES = ('restored', 'rebooted')


def battery(value: Any) -> dict | None:
    """The battery holding a gateway up, as its board reads it."""
    if not isinstance(value, dict):
        return None
    return _drop_none({
        'state': value.get('state') if value.get('state') in BATTERY_STATES else None,
        'readAgo': _int(value.get('readAgo'), 0, 2 ** 31),
        'voltage': _number(value.get('voltage')),
        'remainingPercent': _number(value.get('remainingPercent')),
    })


def power(value: Any) -> dict | None:
    """The input power now and the losses before it, newest first; None on a
    gateway without a power-fail input. A loss it lived through is restored,
    with how long the input was out; one its charge did not outlast is
    rebooted, and its boot is the reboot's in `reboots`."""
    if not isinstance(value, dict) or value.get('input') not in POWER_INPUTS:
        return None
    history: list = []
    for e in value.get('history') if isinstance(value.get('history'), list) else []:
        if not isinstance(e, dict) or e.get('outcome') not in POWER_OUTCOMES:
            continue
        boot = _text(e.get('boot'), 64)
        if not boot:
            continue
        history.append({
            'at': _unix(e.get('at')), 'boot': boot, 'uptime': _int(e.get('uptime'), 0, 2 ** 31),
            'outcome': e['outcome'],
            'outSeconds': _int(e.get('outSeconds'), 0, 2 ** 31) if e['outcome'] == 'restored' else None,
        })
        if len(history) == MAX_REBOOTS:
            break
    return {
        'input': value['input'],
        'lostAgo': _int(value.get('lostAgo'), 0, 2 ** 31) if value['input'] != 'mains' else None,
        'battery': battery(value.get('battery')),
        'history': history,
    }
