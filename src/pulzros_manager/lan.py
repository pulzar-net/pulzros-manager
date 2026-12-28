"""What a gateway reports about the network behind it.

`documents.lan` reads the `lan` document. This module reads the rest: the
announces devices on the LAN make (a package and firmware for a MAC), and
the vendor of each client's MAC from pulzar-net/oui, fetched by the caller
from whatever serves it. Both are the Rust core's.

    need = lan.files_needed(macs, fetched)      # paths under oui.OUI_BASE
    fetched.update({p: get(p) for p in need})   # None for a 404
    vendors = lan.join(macs, fetched)           # {mac: {name, prefix} | {private: True} | None}
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from . import _core

OUI_BASE = 'https://oss.pulzr.net/oui/'


def announces(report: object) -> list[dict]:
    """[{mac, package, firmware}], well formed or left out."""
    return json.loads(_core.lan_announces(json.dumps(report, default=str)))


def oui_hex(mac: str) -> str | None:
    """A MAC's twelve hex digits, lower case, or None."""
    return _core.oui_hex(mac) if isinstance(mac, str) else None


def files_needed(macs: Iterable[str], fetched: dict[str, object | None]) -> list[str]:
    """The OUI files still to fetch to name every MAC in `macs`, given
    those already fetched (a path to its JSON, or None for one not there)."""
    return _core.oui_files_needed([m for m in macs if isinstance(m, str)], json.dumps(fetched))


def join(macs: Iterable[str], fetched: dict[str, object | None]) -> dict[str, dict | None]:
    """Each MAC's vendor, from the files fetched."""
    return json.loads(_core.oui_join([m for m in macs if isinstance(m, str)], json.dumps(fetched)))
