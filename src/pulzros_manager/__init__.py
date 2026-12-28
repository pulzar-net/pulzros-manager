"""Manage PulzrOS gateways: the protocol a gateway speaks to its manager,
and the pieces of a manager that must not differ between managers.

    claims      claim ids, secrets, QR codes and hellos
    facts       a gateway's report, read the way a manager can trust it
    documents   what a gateway answers with, pushes and serves
    lan         device announces, and MAC vendors from pulzar-net/oui
    manager     the gateway routes, with Store and Hooks for the rest
    tokens      sign-in tokens, offline bundles, recovery challenges
    sshca       five-minute SSH certificates for one gateway
    console_ca  X.509 certificates for consoles and devices
    ssh_keys    which SSH keys are accepted, and proof of holding one
    wireguard   enrolment, peer sets and hub status
    seal        secrets kept for gateways, sealed at rest
    mqtt        asking a gateway over MQTT, and hearing its pushes
    console     calling a gateway's console API as a person
    routes      the gateway routes as a Flask blueprint
    reference   a small manager on SQLite, to run a fleet without one

The logic is one Rust crate (pulzros-manager on crates.io); this package is
its binding, in `_core`. The protocol itself is in spec/: manager.yaml
(OpenAPI), mgmt.yaml (AsyncAPI) and gateway.yaml (OpenAPI), with JSON
Schemas under schemas/.
"""

from . import _core

PROTOCOL = _core.PROTOCOL
__version__ = _core.VERSION
