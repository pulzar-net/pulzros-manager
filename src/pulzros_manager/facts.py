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

Every answer comes from the Rust core (pulzros_manager._core), the same
code a manager written in Rust calls.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from . import _core

# ── the report as a whole ───────────────────────────────────────────────────

# Facts kept as they come, after a type check: a word, a flag, a port.
WORDS = ('board', 'serial', 'osVersion', 'modemModel', 'tunnelState', 'tunnelVia', 'wifiUplink',
         'concentrator', 'region')
# The longest `sshHostKey` kept; a longer one is None, since a clipped key is a wrong key.
MAX_HOST_KEY = 4096
FLAGS = ('modemPresent', 'wiredUsable', 'sshCa')
PORTS = ('consolePort', 'sshPort', 'tunnelConsolePort')

MODEM_KINDS = frozenset({'qmi', 'mbim', 'at', 'hilink', 'tether'})
# A USB Ethernet modem: no SIM the gateway can read, so none is waited for.
SIMLESS_MODEM_KINDS = frozenset({'hilink', 'tether'})
MAX_CSR = 4096


def _none(_: object) -> None:
    # Not JSON, so not anything a gateway sent: every check refuses it.
    return None


def _finite(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {k: _finite(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(v) for v in value]
    return value


def _call(name: str, **args: Any) -> Any:
    try:
        text = json.dumps(args, default=_none, skipkeys=True, allow_nan=False)
    except ValueError:
        # NaN or infinity, which JSON has no word for and no check passes.
        text = json.dumps(_finite(args), default=_none, skipkeys=True)
    return json.loads(_core.facts_call(name, text))


def clean(facts: Any) -> dict:
    """Every fact this module knows, each checked; unknown keys dropped.

    A key is in the answer only if it was in the report, so a manager can
    tell "not said" (older firmware) from "said, and empty". A value that is
    present but unusable comes back as None.
    """
    return _call('clean', value=facts)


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
    return _call('derive_backhaul', facts=facts, current=current)


# ── single facts ────────────────────────────────────────────────────────────

def port(value: Any) -> int | None:
    return _call('port', value=value)


def iccid(value: Any) -> str | None:
    return _call('iccid', value=value)


def modem_kind(value: Any) -> str | None:
    return _call('modem_kind', value=value)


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
    return _call('system', value=value)


def features(system_facts: dict) -> list | None:
    """The feature words a gateway's image was built with, or None when it did
    not say or said it in a form that cannot be read. Comma separated; the
    first builds sent them with their spaces stripped ("cellularwifilan"),
    which would read as one unknown word, so any unknown word makes the whole
    list unreadable rather than quietly smaller."""
    return _call('features', value=system_facts)


def sim_slots(value: Any) -> list | None:
    """A modem's SIM holders, or None for a modem with one or none: a choice
    of slot is offered only where there is one."""
    return _call('sim_slots', value=value)


def wired_routers(value: Any) -> list:
    return _call('wired_routers', value=value)


def setup_ap(value: Any) -> dict | bool | None:
    """The setup access point's network and passphrase; False when the gateway
    cannot raise one; None when it could not be read this time, which must
    not drop a passphrase already held."""
    return _call('setup_ap', value=value)


def console_certificate(value: Any) -> dict | None:
    """The fingerprint of the certificate the console serves, or None for its
    own self-signed one."""
    return _call('console_certificate', value=value)


# ── speed tests ─────────────────────────────────────────────────────────────

SPEEDTEST_KEEP = 120


def speedtest_result(r: Any) -> dict | None:
    """One test, or None for something that is not one."""
    return _call('speedtest_result', value=r)


def speedtest_latest(value: Any) -> list | None:
    """The report's `speedtest`: the last test of each kind on each uplink."""
    return _call('speedtest_latest', value=value)


def speedtest_status(value: Any) -> dict | None:
    """The `speedtest` operation's answer: the schedule, whether one is
    running, and the history."""
    return _call('speedtest_status', value=value)


# ── RAK power board ─────────────────────────────────────────────────────────

POWER_PORT_STATES = ('open', 'closed', 'absent', 'error')
WATCHDOG_STATES = ('starting', 'fed', 'failing', 'absent')
BATTERY_STATES = ('starting', 'ok', 'absent', 'unanswered', 'error')


def rak_power(value: Any) -> dict | None:
    """A RAK power board's port, watchdog and battery, or None when the
    gateway sent none."""
    return _call('rak_power', value=value)


# ── stats ───────────────────────────────────────────────────────────────────

STAT_GAUGES = (('cpuPercent', 0, 100), ('memoryUsedPercent', 0, 100), ('temperatureC', -60, 200),
               ('storageUsedPercent', 0, 100), ('bufferDepth', 0, 1e9))
TRAFFIC_UPLINKS = ('wired', 'wifi', 'cellular')


def stats(value: Any) -> dict:
    """The gauges and counters for a manager's metrics, each in range."""
    return _call('stats', value=value)


# ── add-ons ─────────────────────────────────────────────────────────────────

ADDON_STATES = ('installed', 'downloading', 'installing', 'removing', 'reverted', 'failed',
                'pending-restore', 'unavailable')
ADDON_NAME = re.compile(r'^[a-z0-9][a-z0-9-]{0,40}$')


def addons(value: Any) -> dict | None:
    """The add-ons wanted, refused and installed, or None when the gateway
    said it cannot tell."""
    return _call('addons', value=value)


# ── Thread ──────────────────────────────────────────────────────────────────

THREAD_ROLES = ('disabled', 'detached', 'child', 'router', 'leader')


def thread(value: Any) -> dict | None:
    """pulzr-thread's brief status, its snake_case keys in camelCase."""
    return _call('thread', value=value)


# ── radios, modems and USB devices ──────────────────────────────────────────

RADIO_ID = re.compile(r'^(usb|uart|lan)-[a-z0-9._-]{1,96}$')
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
MAX_MODEMS = 8
MAX_USB = 16


def radios(value: Any) -> dict | None:
    """The report's `radios`: detected radios, modems and other USB devices,
    or None when it says nothing usable."""
    return _call('radios', value=value)


def radio_list(value: Any) -> list | None:
    """`radios.detected`, every field a person is shown checked or clipped: a
    gateway does not get to put arbitrary text in front of an admin."""
    return _call('radio_list', value=value)


def modems(value: Any) -> list | None:
    """`radios.modems`, or None from firmware that predates it."""
    return _call('modems', value=value)


def usb_devices(value: Any) -> list | None:
    """`radios.usb`, or None from firmware that predates it."""
    return _call('usb_devices', value=value)


# ── the lock ────────────────────────────────────────────────────────────────

SIM_STATES = ('unpinned', 'absent', 'ok', 'mismatch')


def lock(value: Any) -> dict | None:
    """pulzr-lock facts: counts of what is locked, the SIM pin, and the last
    twenty things it kept off. None from a gateway without the lock."""
    return _call('lock', value=value)


# ── reboots and power ───────────────────────────────────────────────────────

# Why it went down (pulzr-reboot): recorded before it did (asked, install,
# health, recovery; power when the power-fail input fired), or worked out at
# the next boot (watchdog; unknown when nothing was recorded and the
# watchdog did not fire). PulzrOS before 0.7.36 filed that last as power.
REBOOT_CAUSES = ('asked', 'install', 'health', 'recovery', 'power', 'watchdog', 'unknown')
MAX_REBOOTS = 10


def reboots(value: Any) -> list | None:
    """The gateway's reboots, newest first, each boot once and at most ten;
    None for anything that is not a list."""
    return _call('reboots', value=value)


# What the gateway runs on (pulzr-power): mains; lost, the input gone and
# only its stored charge holding it up; battery.
POWER_INPUTS = ('mains', 'lost', 'battery')
POWER_OUTCOMES = ('restored', 'rebooted')


def battery(value: Any) -> dict | None:
    """The battery holding a gateway up, as its board reads it."""
    return _call('battery', value=value)


def power(value: Any) -> dict | None:
    """The input power now and the losses before it, newest first; None on a
    gateway without a power-fail input. A loss it lived through is restored,
    with how long the input was out; one its charge did not outlast is
    rebooted, and its boot is the reboot's in `reboots`."""
    return _call('power', value=value)
