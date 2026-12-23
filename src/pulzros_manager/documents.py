"""The documents a gateway answers with, pushes, and serves on its console.

`uplinks`, `dns`, `ports`, `wireless` and `lan` are what the MQTT agent
pushes when they change and answers with when asked (spec/schemas/
channel.yaml). The rest are console API reads (spec/gateway.yaml) a manager
shows on a gateway's settings.

Each takes what arrived and returns only what is well formed, the same way
facts.py does: a bad value is dropped or clipped, never the document. These
are a device's words, shown on pages people trust.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

UPLINK = re.compile(r'^(wan(_[A-Za-z0-9_]{1,24})?|wwifi2?|wwan|usbwan)$')
UPLINK_KINDS = ('ethernet', 'wifi', 'cellular', 'usb-cellular')
UPLINK_STATES = ('down', 'online', 'offline', 'portal', 'unchecked', 'untracked')
DEVICE = re.compile(r'^[A-Za-z0-9._-]{1,15}$')
MAC = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')
MAX_UPLINKS = 16
PORT_ROLES = ('uplink', 'devices', 'none')
SECURITY = ('psk', 'open', 'eap')
WIFI_BANDS = ('2g', '5g', '6g', '60g')
WIFI_ROLES = ('uplink', 'setup', 'ap', 'client', 'mesh', 'monitor', 'adhoc', 'other')
GNSS_SOURCES = ('auto', 'modem', 'concentrator', 'device')

_PORT = re.compile(r'^[A-Za-z0-9-]{1,12}$')
_CIDR = re.compile(r'^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$')
_LABEL = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$')
_TEXT = re.compile(r'[^A-Za-z0-9 ,.()&/+:_-]')
_REGION = re.compile(r'^[A-Z]{2,3}[0-9]{3}(_[A-Z0-9]{1,8})?$')
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')
_MODEM = re.compile(r'[^A-Za-z0-9 ,.()&/+:_-]')
_ICCID = re.compile(r'^[0-9]{18,22}$')
_WIFI_ID = re.compile(r'^[A-Za-z0-9_]{1,32}$')
_WIFI_SECURITY = re.compile(r'^[a-z0-9+-]{1,24}$')
_HEX12 = re.compile(r'^[0-9a-f]{12}$')


# ── values ──────────────────────────────────────────────────────────────────

def uplink(value: Any) -> str | None:
    return value if isinstance(value, str) and UPLINK.match(value) else None


def ipv4_address(value: Any) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(value) if isinstance(value, str) else None
    except ValueError:
        return None


def ipv4(value: Any) -> str | None:
    address = ipv4_address(value)
    return str(address) if address else None


def address(value: Any) -> str | None:
    """An IPv4 or IPv6 address, as the standard library spells it."""
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) and value else None
    except ValueError:
        return None


def cidrs(value: Any, limit: int = 16) -> list:
    """Every IPv4 address an interface holds, a.b.c.d/nn."""
    out = []
    for v in (value if isinstance(value, list) else [])[:limit]:
        try:
            if isinstance(v, str) and _CIDR.match(v):
                out.append(str(ipaddress.IPv4Interface(v)))
        except ValueError:
            continue
    return out


def subnet(value: Any) -> str | None:
    """'10.0.0.2/24' as PulzrOS takes another subnet on its LAN bridge: the
    gateway's own address there and a prefix from /8 to /30, neither the
    network nor the broadcast address."""
    if not isinstance(value, str) or '/' not in value:
        return None
    try:
        iface = ipaddress.IPv4Interface(value.strip())
    except ValueError:
        return None
    net = iface.network
    if not 8 <= net.prefixlen <= 30 or iface.ip in (net.network_address, net.broadcast_address):
        return None
    return str(iface)


def hostname(value: Any) -> str | None:
    if not isinstance(value, str) or not 0 < len(value) <= 253:
        return None
    return value if all(len(label) <= 63 and _LABEL.match(label) for label in value.split('.')) else None


def line(value: Any, limit: int) -> str | None:
    """One line of a device's text: control characters removed, clipped."""
    return (_CONTROL.sub('', value)[:limit] or None) if isinstance(value, str) else None


def text(value: Any, limit: int) -> str | None:
    return (_TEXT.sub('', value)[:limit] or None) if isinstance(value, str) else None


def count(value: Any, lo: int = 0, hi: int = 2 ** 31) -> int | None:
    # bool is an int in Python, and True is not a count.
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if lo <= value <= hi else None


def number(value: Any, lo: float = -1e9, hi: float = 1e9) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if lo <= value <= hi else None


def flag(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def mac(value: Any) -> str | None:
    """`a8:61:0a:33:00:01` from any common spelling of a MAC-48: colons,
    dashes, dots or none, either case."""
    if value is None:
        return None
    digits = re.sub(r'[^0-9A-Fa-f]', '', str(value)).lower()
    return ':'.join(digits[i:i + 2] for i in range(0, 12, 2)) if _HEX12.match(digits) else None


SERVICE_PORTS = (22, 23, 80, 443, 8080, 8443)
WEB_PORTS = (80, 443, 8080, 8443)


def services(value: Any) -> list | None:
    """The management ports in a scan's answer, sorted, or None when there
    was no answer: unknown is not the same as nothing open."""
    if not isinstance(value, list):
        return None
    return sorted({p for p in value if isinstance(p, int) and not isinstance(p, bool) and p in SERVICE_PORTS})


# ── uplinks ─────────────────────────────────────────────────────────────────

def uplinks(raw: Any) -> dict | None:
    """The uplinks in failover order with their state and tracking, or None
    from a gateway without failover."""
    if not isinstance(raw, dict) or not isinstance(raw.get('uplinks'), list):
        return None
    found = []
    for u in raw['uplinks'][:MAX_UPLINKS]:
        if not isinstance(u, dict) or not uplink(u.get('iface')):
            continue
        device = u.get('device')
        found.append({
            'iface': u['iface'],
            'kind': u.get('kind') if u.get('kind') in UPLINK_KINDS else None,
            'metered': u.get('metered') is True,
            'up': u.get('up') is True,
            'device': device if isinstance(device, str) and DEVICE.match(device) else None,
            'tracked': u.get('tracked') is True,
            'state': u.get('state') if u.get('state') in UPLINK_STATES else None,
            # Unix seconds on the gateway's clock, right once NTP has answered.
            'since': count(u.get('since')),
        })
    t = raw.get('tracking') if isinstance(raw.get('tracking'), dict) else {}
    ips = [ip for ip in (ipv4(i) for i in (t.get('ips') or [])[:4]) if ip]
    order = list(dict.fromkeys(i for i in (raw.get('order') or []) if uplink(i)))[:MAX_UPLINKS]
    return {
        'order': order,
        'active': uplink(raw.get('active')),
        'tracking': {'ips': ips, 'interval': count(t.get('interval'), 1, 3600),
                     'down': count(t.get('down'), 1, 100), 'up': count(t.get('up'), 1, 100)},
        'uplinks': found,
    }


# ── DNS ─────────────────────────────────────────────────────────────────────

def dns(raw: Any) -> dict | None:
    """The resolver as set at the gateway, or None from a gateway without it."""
    if not isinstance(raw, dict) or not isinstance(raw.get('upstream'), dict):
        return None
    up = raw['upstream']
    rebind = raw.get('rebind') if isinstance(raw.get('rebind'), dict) else {}
    hosts = []
    for h in (raw.get('hosts') or [])[:64]:
        if isinstance(h, dict) and hostname(h.get('name')) and ipv4(h.get('ip')):
            hosts.append({'name': h['name'], 'ip': ipv4(h['ip'])})
    return {
        'upstream': {
            'mode': up.get('mode') if up.get('mode') in ('auto', 'custom') else None,
            # Automatic lists what the uplinks' leases handed out, which can
            # be an IPv6 resolver.
            'servers': [s for s in (up.get('servers') or [])[:8] if address(s)],
        },
        'hosts': hosts,
        'rebind': {
            'protection': rebind.get('protection') is not False,
            'allowed': [d for d in (rebind.get('allowed') or [])[:16] if hostname(d)],
        },
    }


# ── ports ───────────────────────────────────────────────────────────────────

def addressing(raw: Any) -> dict:
    a = raw if isinstance(raw, dict) else {}
    if a.get('mode') != 'static':
        return {'mode': 'dhcp'}
    return {
        'mode': 'static',
        'address': ipv4(a.get('address')),
        'netmask': ipv4(a.get('netmask')),
        'gateway': ipv4(a.get('gateway')),
        'dns': [d for d in (ipv4(x) for x in (a.get('dns') or [])[:3]) if d],
    }


def _link_state(raw: Any) -> dict:
    st = raw if isinstance(raw, dict) else {}
    held = st.get('address')
    return {
        'up': st.get('up') is True,
        'address': held if isinstance(held, str) and _CIDR.match(held) else None,
        'addresses': cidrs(st.get('addresses')),
        'gateway': ipv4(st.get('gateway')),
    }


def _port_uplink(raw: Any) -> dict | None:
    if not isinstance(raw, dict) or not uplink(raw.get('iface')):
        return None
    router = raw.get('router') if isinstance(raw.get('router'), dict) else None
    internet = raw.get('internet') if isinstance(raw.get('internet'), dict) else None
    provider = internet.get('provider') if internet and isinstance(internet.get('provider'), dict) else None
    router_mac = router.get('mac') if router and isinstance(router.get('mac'), str) else None
    return {
        'iface': raw['iface'],
        'state': _link_state(raw.get('state')),
        # The router at the end of it, named by its maker (the manager's
        # answer to a report, echoed back), and the public side.
        'router': {'address': ipv4(router.get('address')),
                   'mac': router_mac if router_mac and MAC.match(router_mac) else None,
                   'maker': text(router.get('maker'), 64)} if router else None,
        'internet': {'address': address(internet.get('address')),
                     'provider': text(provider.get('name'), 80) if provider else None} if internet else None,
    }


def _neighbors(raw: Any) -> list:
    """What announced itself on a port over LLDP or CDP, clipped."""
    out = []
    for n in (raw or [])[:4] if isinstance(raw, list) else []:
        if not isinstance(n, dict):
            continue
        out.append({
            'protocol': text(n.get('protocol'), 8),
            'name': text(n.get('name'), 64),
            'description': text(n.get('description'), 160),
            'port': text(n.get('port'), 64),
            'portDescription': text(n.get('portDescription'), 96),
            'managementAddress': text(n.get('managementAddress'), 64),
            'capabilities': [c for c in (text(c, 16) for c in (n.get('capabilities') or [])[:6]) if c],
        })
    return out


def ports(raw: Any) -> dict | None:
    """Each port's role, VLANs and addressing, or None from a gateway without them."""
    if not isinstance(raw, dict) or not isinstance(raw.get('ports'), list):
        return None
    found = []
    for p in raw['ports'][:8]:
        if not isinstance(p, dict) or not isinstance(p.get('name'), str) or not _PORT.match(p['name']):
            continue
        link = p.get('link') if isinstance(p.get('link'), dict) else {}
        label = p.get('label') if isinstance(p.get('label'), str) else ''
        vlans = []
        for v in (p.get('vlans') or [])[:8]:
            vid = count(v.get('vid'), 1, 4094) if isinstance(v, dict) else None
            if vid is None or v.get('role') not in ('uplink', 'devices'):
                continue
            vlans.append({'vid': vid, 'role': v['role'], 'addressing': addressing(v.get('addressing')),
                          'addresses': cidrs(v.get('addresses')),
                          'uplink': _port_uplink(v.get('uplink')) if v['role'] == 'uplink' else None})
        found.append({
            'name': p['name'],
            'label': re.sub(r'[^A-Za-z0-9 ]', '', label)[:24] or p['name'],
            'primary': p.get('primary') is True,
            'link': {'up': link.get('up') is True, 'speed': count(link.get('speed'), 1, 400000)},
            'role': p.get('role') if p.get('role') in PORT_ROLES else 'none',
            'addressing': addressing(p.get('addressing')),
            'addresses': cidrs(p.get('addresses')),
            'uplink': _port_uplink(p.get('uplink')) if p.get('role') == 'uplink' else None,
            'neighbors': _neighbors(p.get('neighbors')),
            'vlans': vlans,
        })
    pending = raw.get('pending') if isinstance(raw.get('pending'), dict) else None
    return {
        'ports': found,
        'console': raw['console'] if isinstance(raw.get('console'), str) and _PORT.match(raw['console']) else None,
        # A change applied at the gateway and not yet confirmed there: undone
        # on its own unless somebody keeps it.
        'pending': {'until': count(pending.get('until'))} if pending else None,
    }


# ── Wi-Fi ───────────────────────────────────────────────────────────────────

def _wifi_id(value: Any) -> str | None:
    return value if isinstance(value, str) and _WIFI_ID.match(value) else None


def wireless(raw: Any) -> dict | None:
    """Each Wi-Fi radio's band and channel, and each access point and station
    on it, or None from a gateway without Wi-Fi. Never a key: the gateway
    sends none."""
    if not isinstance(raw, dict) or not isinstance(raw.get('radios'), list):
        return None
    radios = []
    for r in raw['radios'][:8]:
        if not isinstance(r, dict) or not _wifi_id(r.get('id')):
            continue
        radios.append({'id': r['id'], 'band': r.get('band') if r.get('band') in WIFI_BANDS else None,
                       'channel': count(r.get('channel'), 1, 255), 'up': r.get('up') is True,
                       'enabled': r.get('enabled') is not False})
    ifaces = []
    for i in (raw.get('interfaces') or [])[:16]:
        if not isinstance(i, dict) or not _wifi_id(i.get('id')):
            continue
        ifname, security = i.get('ifname'), i.get('security')
        ifaces.append({
            'id': i['id'],
            'radio': _wifi_id(i.get('radio')),
            'role': i.get('role') if i.get('role') in WIFI_ROLES else 'other',
            'iface': uplink(i.get('iface')),
            'ssid': line(i.get('ssid'), 32),
            'security': security if isinstance(security, str) and _WIFI_SECURITY.match(security) else None,
            'hidden': i.get('hidden') is True,
            'networks': [n for n in (i.get('networks') or [])[:4] if _wifi_id(n)],
            'enabled': i.get('enabled') is not False,
            'ifname': ifname if isinstance(ifname, str) and DEVICE.match(ifname) else None,
            'up': i.get('up') is True,
            'channel': count(i.get('channel'), 1, 255),
            'addresses': cidrs(i.get('addresses')),
            'clients': count(i.get('clients'), 0, 4096),
            'signal': count(i.get('signal'), -150, 0),
            # A station's link rate, Mb/s.
            'rate': count(i.get('rate'), 1, 100000),
        })
    return {'radios': radios, 'interfaces': ifaces}


# ── the radios page (GET /api/radios) ───────────────────────────────────────

RADIO_ROLES = ('uplink', 'ap', 'client', 'mesh', 'monitor', 'adhoc', 'other')
RADIO_OWNERS = ('uplink', 'setup', 'console', 'radios', 'other')
HANDOVER_STATES = ('joining', 'done', 'failed')
ROUTE_VIA = ('wifi', 'ethernet', 'cellular', 'usb-cellular', 'other')
_COUNTRY = re.compile(r'^([A-Z]{2}|00)$')
_HTMODE = re.compile(r'^[A-Z]{1,4}[0-9]{2,3}[+-]?$')
_STANDARD = re.compile(r'^[a-z0-9]{1,4}$')
_MODE = re.compile(r'^[A-Za-z]{1,16}$')
_FAILURE = re.compile(r'^[a-z_]{1,32}$')


def _country(value: Any) -> str | None:
    return value if isinstance(value, str) and _COUNTRY.match(value) else None


def _device(value: Any) -> str | None:
    return value if isinstance(value, str) and DEVICE.match(value) else None


def _failure(raw: Any) -> dict | None:
    if not isinstance(raw, dict) or not isinstance(raw.get('code'), str) or not _FAILURE.match(raw['code']):
        return None
    return {'code': raw['code'], 'detail': line(raw.get('detail'), 200), 'at': line(raw.get('at'), 40)}


def _station(c: Any) -> dict | None:
    address = mac(c.get('mac')) if isinstance(c, dict) else None
    if not address:
        return None
    return {'mac': address, 'signal': count(c.get('signal'), -150, 0), 'inactive': count(c.get('inactive')),
            'rx': count(c.get('rx'), 0, 10 ** 8), 'tx': count(c.get('tx'), 0, 10 ** 8)}


def _radio_interface(i: Any) -> dict | None:
    if not isinstance(i, dict) or not _wifi_id(i.get('id')):
        return None
    security, clients = i.get('security'), i.get('clients')
    return {
        'id': i['id'],
        'role': i.get('role') if i.get('role') in RADIO_ROLES else 'other',
        'owner': i.get('owner') if i.get('owner') in RADIO_OWNERS else 'other',
        'mode': line(i.get('mode'), 16),
        'ssid': line(i.get('ssid'), 32),
        'meshId': line(i.get('meshId'), 32),
        'security': security if isinstance(security, str) and _WIFI_SECURITY.match(security) else 'none',
        'networks': [{'id': n['id'], 'label': line(n.get('label'), 40) or n['id']}
                     for n in (i.get('networks') or [])[:4] if isinstance(n, dict) and _wifi_id(n.get('id'))],
        'hidden': i.get('hidden') is True,
        'isolate': i.get('isolate') is True,
        'enabled': i.get('enabled') is not False,
        'ifname': _device(i.get('ifname')),
        'up': i.get('up') is True,
        # None, not [], when the gateway did not say: an access point that
        # could not be read is not one nobody is on.
        'clients': [x for x in map(_station, clients[:128]) if x] if isinstance(clients, list) else None,
        'signal': count(i.get('signal'), -150, 0),
        'bssid': mac(i.get('bssid')),
        'channel': count(i.get('channel'), 1, 255),
    }


def _radio(r: Any) -> dict | None:
    if not isinstance(r, dict) or not _wifi_id(r.get('id')):
        return None
    channel = r.get('channel') if isinstance(r.get('channel'), dict) else {}
    width = r.get('width') if isinstance(r.get('width'), dict) else {}
    power = r.get('txpower') if isinstance(r.get('txpower'), dict) else {}
    caps = r.get('capabilities') if isinstance(r.get('capabilities'), dict) else {}
    room = caps.get('room') if isinstance(caps.get('room'), dict) else {}
    configured, htmode, standards = channel.get('configured'), width.get('htmode'), r.get('standards')
    return {
        'id': r['id'],
        'phy': _device(r.get('phy')),
        'present': r.get('present') is True,
        'band': r.get('band') if r.get('band') in WIFI_BANDS else '2g',
        'hardware': line(r.get('hardware'), 80),
        'standards': ([s for s in standards[:8] if isinstance(s, str) and _STANDARD.match(s)]
                      if isinstance(standards, list) else None),
        'enabled': r.get('enabled') is not False,
        'up': r.get('up') is True,
        'channel': {'configured': 'auto' if configured == 'auto' else (count(configured, 1, 255) or 'auto'),
                    'current': count(channel.get('current'), 1, 255), 'mhz': count(channel.get('mhz'), 2000, 70000)},
        'width': {'configured': count(width.get('configured'), 5, 320) or 20,
                  'htmode': htmode if isinstance(htmode, str) and _HTMODE.match(htmode) else None},
        'txpower': {k: count(power.get(k), 0, 40) for k in ('configured', 'current', 'max')},
        'country': _country(r.get('country')),
        'sharedChannel': r.get('sharedChannel') is True,
        'capabilities': {
            'known': caps.get('known') is True,
            'modes': [m for m in (caps.get('modes') or [])[:8] if isinstance(m, str) and _MODE.match(m)],
            'channels': [{'channel': c['channel'], 'mhz': count(c.get('mhz'), 2000, 70000),
                          'maxDbm': count(c.get('maxDbm'), 0, 40), 'dfs': c.get('dfs') is True}
                         for c in (caps.get('channels') or [])[:80]
                         if isinstance(c, dict) and count(c.get('channel'), 1, 255)],
            'widths': [w for w in (caps.get('widths') or [])[:6] if count(w, 5, 320)],
            'family': line(caps.get('family'), 24),
            'room': {k: room.get(k) is True for k in ('ap', 'uplink', 'known')},
        },
        'interfaces': [x for x in map(_radio_interface, (r.get('interfaces') or [])[:16]) if x],
    }


def radios(raw: Any) -> dict | None:
    """The console's radios page: each radio, its settings and what it can
    do, each network it hosts or joins with the stations on it, and the Wi-Fi
    uplinks and their handover. None from a gateway without the page. Never a
    key: the gateway sends none."""
    if not isinstance(raw, dict) or not isinstance(raw.get('radios'), list):
        return None
    route = raw.get('route') if isinstance(raw.get('route'), dict) else {}
    handover = raw.get('handover') if isinstance(raw.get('handover'), dict) else None
    if handover and not (handover.get('state') in HANDOVER_STATES and uplink(handover.get('iface'))):
        handover = None
    uplinks_ = []
    for u in (raw.get('uplinks') or [])[:4]:
        if isinstance(u, dict) and uplink(u.get('iface')) and _wifi_id(u.get('radio')):
            uplinks_.append({'id': _wifi_id(u.get('id')) or u['iface'], 'iface': u['iface'], 'radio': u['radio'],
                             'ssid': line(u.get('ssid'), 32) or '', 'up': u.get('up') is True,
                             'address': ipv4(u.get('address'))})
    return {
        'radios': [x for x in map(_radio, raw['radios'][:8]) if x],
        'country': _country(raw.get('country')),
        'sae': raw.get('sae') is True,
        'networks': [{'id': n['id'], 'label': line(n.get('label'), 40) or n['id'], 'address': ipv4(n.get('address'))}
                     for n in (raw.get('networks') or [])[:8] if isinstance(n, dict) and _wifi_id(n.get('id'))],
        'route': {'via': route.get('via') if route.get('via') in ROUTE_VIA else None,
                  'iface': _device(route.get('iface'))},
        'hostname': hostname(raw.get('hostname')),
        'uplink': _wifi_id(raw.get('uplink')),
        'uplinks': uplinks_,
        'handover': {
            'iface': handover['iface'], 'state': handover['state'],
            'radio': _wifi_id(handover.get('radio')) or '',
            'fromRadio': _wifi_id(handover.get('fromRadio')) or '',
            'from': uplink(handover.get('from')) or '', 'ssid': line(handover.get('ssid'), 32) or '',
            'startedAt': count(handover.get('startedAt')), 'endedAt': count(handover.get('endedAt')),
            'reason': line(handover.get('reason'), 200), 'failure': _failure(handover.get('failure')),
        } if handover else None,
    }


# ── the LAN ─────────────────────────────────────────────────────────────────

LAN_POLICIES = ('parkeze', 'internet')
MAX_CLIENTS = 256
_LAN_PORT = re.compile(r'^[A-Za-z0-9._-]{1,16}$')
_EPOCH = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
_TUNNEL = re.compile(r'^[a-z][a-z0-9]{0,9}$')
_ENDPOINT = re.compile(r'^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$')
WIREGUARD_KEY = re.compile(r'^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$')
# A tunnel is up while its last handshake is this recent: a session's 180 s
# and WireGuard's 90 s of renewing it, for firmware that does not say `up`.
HANDSHAKE_FRESH = 270


def _when(value: Any) -> datetime | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    return datetime.fromtimestamp(value, UTC)


def _lan_port(value: Any) -> str | None:
    return value if isinstance(value, str) and _LAN_PORT.match(value) else None


def _traffic(value: Any) -> dict:
    out = {}
    for name, counts in (value or {}).items() if isinstance(value, dict) else ():
        if isinstance(name, str) and len(name) <= 16 and isinstance(counts, dict):
            out[name] = {k: int(counts[k]) for k in ('txBytes', 'rxBytes')
                         if isinstance(counts.get(k), int) and not isinstance(counts.get(k), bool)}
    return out


def _links(value: Any) -> list:
    """Each LAN port's link: up, Mb/s, duplex, and carrier changes since boot."""
    out = []
    for link in (value if isinstance(value, list) else [])[:16]:
        if not isinstance(link, dict) or not _lan_port(link.get('name')):
            continue
        up = link.get('up') is True
        out.append({'name': link['name'], 'up': up,
                    'speed': count(link.get('speed')) if up else None,
                    'duplex': link.get('duplex') if up and link.get('duplex') in ('full', 'half') else None,
                    'carrierChanges': count(link.get('carrierChanges'))})
    return out


def _wireguard_key(value: Any) -> str | None:
    return value if isinstance(value, str) and WIREGUARD_KEY.match(value) else None


def tunnels(value: Any, at: datetime) -> list:
    """The WireGuard tunnels the gateway dials out to a customer's own
    servers, as of `at`, the report's time. Public keys only: the gateway
    never sends a private one."""
    out = []
    for t in (value if isinstance(value, list) else [])[:4]:
        if not isinstance(t, dict) or not isinstance(t.get('name'), str) or not _TUNNEL.match(t['name']):
            continue
        handshake = count(t.get('latestHandshake'))
        up = t.get('up') if isinstance(t.get('up'), bool) else (
            handshake is not None and at.timestamp() - handshake < HANDSHAKE_FRESH)
        endpoint = t.get('endpoint')
        out.append({
            'name': t['name'],
            'address': subnet(t.get('address')),
            'endpoint': endpoint if isinstance(endpoint, str) and _ENDPOINT.match(endpoint) else None,
            'serverKey': _wireguard_key(t.get('serverKey')),
            'publicKey': _wireguard_key(t.get('publicKey')),
            'internet': t.get('internet') is True,
            'reach': t.get('reach') if t.get('reach') in ('none', 'lan', 'devices') else 'none',
            'devices': [a for a in map(address, (t.get('devices') or [])[:32]) if a],
            'latestHandshake': handshake,
            'up': up,
            'rxBytes': count(t.get('rxBytes')),
            'txBytes': count(t.get('txBytes')),
        })
    return out


def lan(report: Any, at: datetime | None = None) -> tuple[dict | None, list]:
    """(summary, clients) from a `lan` document, or (None, []) when the
    gateway has no LAN. `at` is when it was reported, for a tunnel's
    handshake age. Times come back as aware datetimes."""
    if not isinstance(report, dict) or not report.get('configured'):
        return None, []
    scanned = _when(report.get('scannedAt'))
    prefix = count(report.get('prefix'))
    summary = {
        'configured': True,
        'address': address(report.get('address')),
        'ports': [p for p in report.get('ports') or [] if isinstance(p, str) and len(p) <= 16][:16],
        'prefix': prefix if prefix is not None and 8 <= prefix <= 32 else None,
        'links': _links(report.get('links')),
        # The gateway's own address on each other subnet of the bridge.
        'addresses': [a for a in map(subnet, report.get('addresses') or []) if a][:8],
        # Ports exposed to a client; one pointing at a client stays listed
        # while it is off.
        'exposed': [{'proto': e.get('proto') if e.get('proto') in ('tcp', 'udp') else None,
                     'port': count(e.get('port')), 'ip': address(e.get('ip')),
                     'dport': count(e.get('dport')),
                     # Turned off without being forgotten; absent before PulzrOS 0.7.22, which is on.
                     'enabled': e.get('enabled') is not False}
                    for e in report.get('exposed') or [] if isinstance(e, dict)][:32],
        'forwards': [{'port': count(f.get('port'), 40000, 40015), 'ip': address(f.get('ip')),
                      'dport': count(f.get('dport'), 1, 65535), 'expiresIn': count(f.get('expiresIn'))}
                     for f in report.get('forwards') or [] if isinstance(f, dict)][:16],
        'scannedAt': scanned.isoformat() if scanned else None,
        # Each client's traffic is a running total within this.
        'usageEpoch': report['usageEpoch'] if isinstance(report.get('usageEpoch'), str)
        and _EPOCH.match(report['usageEpoch']) else None,
        'tunnels': tunnels(report.get('tunnels'), at or datetime.now(UTC)),
    }
    clients = []
    for c in (report.get('clients') or [])[:MAX_CLIENTS]:
        if not isinstance(c, dict):
            continue
        client_mac = mac(c.get('mac'))
        if client_mac is None:
            continue
        name = c.get('hostname') if isinstance(c.get('hostname'), str) else None
        clients.append({
            'mac': client_mac,
            'ip': address(c.get('ip')),
            'hostname': name[:64] if name else None,
            'reserved': address(c.get('reserved')),
            'policy': c.get('policy') if c.get('policy') in LAN_POLICIES else None,
            'online': c.get('online') is True,
            # The port the bridge last learned it on.
            'port': _lan_port(c.get('port')),
            # Its address came from its own ARP, not a lease: a static device.
            # on_lan False is one no subnet of the LAN reaches yet.
            'learned': c.get('learned') is True,
            'on_lan': c.get('onLan') if isinstance(c.get('onLan'), bool) and c.get('learned') is True else None,
            'first_seen': _when(c.get('firstSeen')),
            'last_seen': _when(c.get('lastSeen')),
            'lease_expires': _when(c.get('leaseExpires')),
            'traffic': _traffic(c.get('traffic')),
            'services': services(c.get('services')),
            # Hidden from the client list by a person (lan-ignore).
            'ignored_at': _when(c.get('ignoredAt')),
        })
    return summary, clients


# ── console reads ───────────────────────────────────────────────────────────

def _plan(value: Any) -> str | None:
    return value if isinstance(value, str) and _REGION.match(value) else None


def _one_of(value: Any, allowed: tuple[str, ...]) -> str | None:
    return value if value in allowed else None


_BAND = re.compile(r'^[0-9]{3}(-[0-9]{3})?$')
_COUNTRY = re.compile(r'^[A-Z]{2}$')


def region_plan(raw: Any) -> dict | None:
    """`regionPlan` of GET /api/lorawan/status (PulzrOS 0.7.30+): the band the
    card was built for, the country the gateway is in, the plan they settle
    on, and the plans a person may still choose between. None before it."""
    if not isinstance(raw, dict):
        return None
    country = raw.get('country')
    choices = raw.get('choices')
    return {
        'region': _plan(raw.get('region')),
        'setBy': _one_of(raw.get('setBy'), ('person', 'detected', 'board')),
        'band': raw.get('band') if isinstance(raw.get('band'), str) and _BAND.match(raw['band']) else None,
        'bandSource': _one_of(raw.get('bandSource'), ('factory',)),
        'factoryPlan': _plan(raw.get('factoryPlan')),
        'country': country if isinstance(country, str) and _COUNTRY.match(country) else None,
        'countrySource': _one_of(raw.get('countrySource'), ('gnss', 'modem', 'map')),
        'plan': _plan(raw.get('plan')),
        'planSource': _one_of(raw.get('planSource'), ('factory', 'country')),
        'choices': [p for p in choices if _plan(p)][:16] if isinstance(choices, list) else [],
        'mismatch': _one_of(raw.get('mismatch'), ('band', 'plan', 'unsupported')),
    }


def lorawan(status: Any) -> dict | None:
    """GET /api/lorawan/status: the region and how it was detected, whether
    uplinks may use cellular, and whether they wait for a free link."""
    if not isinstance(status, dict):
        return None
    backhaul = status.get('backhaul') if isinstance(status.get('backhaul'), dict) else {}
    buffer = status.get('buffer') if isinstance(status.get('buffer'), dict) else {}
    return {
        'region': _plan(status.get('region')),
        'regionPlan': region_plan(status.get('regionPlan')),
        'allowCellular': flag(backhaul.get('allowCellular')),
        'sending': flag(backhaul.get('sending')),
        'buffer': flag(buffer.get('enabled')),
        # Holding needs storage for its queue, and a broker to run it on.
        'persistent': flag(buffer.get('persistent')),
        'brokerRunning': flag(buffer.get('running')),
    }


def bluetooth(status: Any) -> dict | None:
    """GET /api/bluetooth/status."""
    if not isinstance(status, dict):
        return None
    heard = status.get('heard') if isinstance(status.get('heard'), dict) else None
    return {'enabled': flag(status.get('enabled')), 'running': flag(status.get('running')),
            'rebootRequired': flag(status.get('rebootRequired')),
            'oui': line(status.get('oui'), 200),
            'heard': {'at': count(heard.get('at')), 'beacons': count(heard.get('beacons'))} if heard else None}


def access_ap(access: Any) -> dict | None:
    """`ap` of GET /api/access/status. The passphrase is not in it."""
    ap = access.get('ap') if isinstance(access, dict) else None
    if not isinstance(ap, dict):
        return None
    return {
        'capable': ap.get('capable') is True,
        'enabled': flag(ap.get('enabled')),
        'up': flag(ap.get('up')),
        'ssid': line(ap.get('ssid'), 32),
        'fallback': flag(ap.get('fallback')),
        'fallbackAfter': number(ap.get('fallbackAfter'), 0, 86400),
    }


def access_wifi(access: Any, detail: Any = None) -> dict | None:
    """The Wi-Fi uplink: `wifi` of GET /api/access/status, and the saved
    networks of GET /api/access/wifi."""
    wifi = access.get('wifi') if isinstance(access, dict) else None
    if not isinstance(wifi, dict):
        return None
    detail = detail if isinstance(detail, dict) else {}
    saved = []
    for n in (detail.get('saved') or [])[:16]:
        ssid = line(n.get('ssid'), 32) if isinstance(n, dict) else None
        if ssid:
            saved.append({'ssid': ssid, 'security': n.get('security') if n.get('security') in SECURITY else None,
                          'identity': line(n.get('identity'), 64), 'active': n.get('active') is True,
                          # Its manager's network, fetched: kept there, not forgotten here.
                          'org': n.get('org') is True})
    return {
        'configured': wifi.get('configured') is True,
        'ssid': line(wifi.get('ssid'), 32),
        'security': wifi.get('security') if wifi.get('security') in SECURITY else None,
        'up': flag(wifi.get('up')),
        'address': ipv4(wifi.get('address')),
        'addresses': cidrs(wifi.get('addresses')),
        'signal': number(wifi.get('signal'), -200, 0),
        'identity': line(detail.get('identity'), 64),
        'certSubject': line(detail.get('certSubject'), 160),
        'certHash': line(detail.get('certHash'), 128),
        'saved': saved,
    }


def sim_slots(raw: Any) -> list | None:
    from .facts import sim_slots as slots
    return slots(raw)


def cellular(status: Any) -> dict | None:
    """`cellular` of GET /api/network/status."""
    found = status.get('cellular') if isinstance(status, dict) else None
    if not isinstance(found, dict):
        return None
    modem = found.get('modem') if isinstance(found.get('modem'), dict) else {}
    model = modem.get('model')
    slots = sim_slots(modem.get('slots'))
    return {
        'enabled': flag(found.get('enabled')),
        'apn': line(found.get('apn'), 64),
        'up': flag(found.get('up')),
        'address': ipv4(found.get('address')),
        'addresses': cidrs(found.get('addresses')),
        'modem': {'present': flag(modem.get('present')),
                  'model': (_MODEM.sub('', model)[:64] or None) if isinstance(model, str) else None},
        'slots': slots,
        # The slot in use, what a change of slot is checked against.
        'slot': next((s['slot'] for s in slots or [] if s['active']), None),
    }


def gnss(raw: Any) -> dict | None:
    """GET /api/gnss: the fix, the recorded position and where it is read from."""
    if not isinstance(raw, dict):
        return None
    ref = raw.get('reference') if isinstance(raw.get('reference'), dict) else {}
    config = raw.get('config') if isinstance(raw.get('config'), dict) else {}
    return {
        'present': flag(raw.get('present')),
        'fix': flag(raw.get('fix')),
        'latitude': number(raw.get('latitude'), -90, 90),
        'longitude': number(raw.get('longitude'), -180, 180),
        'altitude': number(raw.get('altitude'), -1000, 100000),
        'reference': {'latitude': line(ref.get('latitude'), 16), 'longitude': line(ref.get('longitude'), 16),
                      'source': line(ref.get('source'), 16)},
        'source': config.get('source') if config.get('source') in GNSS_SOURCES else None,
        'slot': count(config.get('slot'), 0, 16),
        'device': line(config.get('device'), 64),
        'baud': count(config.get('baud'), 300, 4000000),
    }


_USB_PORT = re.compile(r'^\d{1,2}-\d{1,2}(\.\d{1,2}){0,5}$')
_ETH_PORT = re.compile(r'^[A-Za-z0-9._-]{1,16}$')
_USB_ID = re.compile(r'^[0-9a-f]{4}:[0-9a-f]{4}:[A-Za-z0-9@._-]{1,48}$')
_LOCK_LABEL = re.compile(r'[^A-Za-z0-9 ._:@()/+-]')
LOCK_SIM_STATES = ('unpinned', 'absent', 'ok', 'mismatch')


def _lock_label(value: Any, size: int = 64) -> str:
    return _LOCK_LABEL.sub('', value)[:size] if isinstance(value, str) else ''


def _macs(values: Any, cap: int = 64) -> list:
    return [m for m in (v.lower() for v in (values or [])[:cap] if isinstance(v, str)) if MAC.match(m)]


def _modes(values: Any, allowed: tuple) -> list:
    return [m for m in values if m in allowed] if isinstance(values, list) else []


def lock_status(raw: Any) -> dict | None:
    """GET /api/lock/status: each USB and Ethernet port's mode and what is
    allowed, and the SIM pin. None from a gateway without the lock."""
    if not isinstance(raw, dict) or not isinstance(raw.get('usb'), dict):
        return None
    usb = []
    for p in (raw['usb'].get('ports') or [])[:32]:
        if not isinstance(p, dict) or not _USB_PORT.match(str(p.get('port', ''))):
            continue
        d = p.get('device') if isinstance(p.get('device'), dict) else None
        usb.append({
            'port': p['port'],
            'power': p.get('power') if p.get('power') in ('port', 'shared', 'none') else 'none',
            'mode': p.get('mode') if p.get('mode') in ('open', 'locked', 'off') else 'open',
            'modes': _modes(p.get('modes'), ('open', 'locked', 'off')),
            'reason': _lock_label(p.get('reason'), 120) or None,
            'device': {'id': d['id'], 'label': _lock_label(d.get('label')) or None,
                       'authorized': d.get('authorized') is not False}
            if d and _USB_ID.match(str(d.get('id', ''))) else None,
        })
    eth = []
    for p in ((raw.get('ethernet') or {}).get('ports') or [])[:16]:
        if not isinstance(p, dict) or not _ETH_PORT.match(str(p.get('name', ''))):
            continue
        eth.append({
            'name': p['name'],
            'role': p.get('role') if p.get('role') in PORT_ROLES else None,
            'mode': p.get('mode') if p.get('mode') in ('open', 'allowlist', 'off') else 'open',
            'modes': _modes(p.get('modes'), ('open', 'allowlist', 'off')),
            'allow': _macs(p.get('allow')),
            'required': _macs(p.get('required'), 8),
            'dropped': _macs(p.get('dropped'), 32),
        })
    out: dict = {'usb': {'ports': usb,
                         'allow': [a for a in (raw['usb'].get('allow') or [])[:64]
                                   if isinstance(a, str) and _USB_ID.match(a)]},
                 'ethernet': {'ports': eth}}
    sim = raw.get('sim')
    if isinstance(sim, dict):
        out['sim'] = {
            'iccid': sim['iccid'] if _ICCID.match(str(sim.get('iccid', ''))) else None,
            'pinned': sim['pinned'] if _ICCID.match(str(sim.get('pinned', ''))) else None,
            'state': sim.get('state') if sim.get('state') in LOCK_SIM_STATES else 'unpinned',
        }
    return out


# The pushed and asked-for documents, by the name the agent uses.
PUSHED = {'uplinks': uplinks, 'dns': dns, 'ports': ports, 'wireless': wireless}


def clean(kind: str, raw: Any) -> dict | None:
    """uplinks, dns, ports or wireless, by name. `lan` has its own shape,
    see lan()."""
    return PUSHED[kind](raw)


# ── power ───────────────────────────────────────────────────────────────────

def power_push(raw: Any) -> dict | None:
    """A `power` push: the moment the input power failed (lost), the battery
    took over (battery, with its charge) or it came back before the charge
    ran out (mains, with how long it was out). None for anything else.

    Sent by the power-fail handler while the gateway runs on seconds of
    stored charge, so it carries the gateway's uptime and no clock time: the
    manager's own receipt time is when it happened."""
    from . import facts
    if not isinstance(raw, dict) or raw.get('input') not in facts.POWER_INPUTS:
        return None
    return {
        'input': raw['input'],
        'uptime': count(raw.get('uptime')),
        'outSeconds': count(raw.get('outSeconds')) if raw['input'] == 'mains' else None,
        'battery': facts.battery(raw.get('battery')) if raw['input'] == 'battery' else None,
    }
