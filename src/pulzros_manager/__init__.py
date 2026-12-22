"""Manage PulzrOS gateways: the protocol a gateway speaks to its manager,
and the pieces of a manager that must not differ between managers.

    claims     claim ids, secrets, QR codes and hellos
    facts      a gateway's report, read the way a manager can trust it
    documents  what a gateway answers with, pushes and serves
    manager    the gateway routes, with Store and Hooks for the rest
    tokens     sign-in tokens, offline bundles, recovery challenges
    mqtt       asking a gateway over MQTT, and hearing its pushes
    console    calling a gateway's console API as a person
    routes     the gateway routes as a Flask blueprint
    reference  a small manager on SQLite, to run a fleet without one

The protocol itself is in spec/: manager.yaml (OpenAPI), mgmt.yaml
(AsyncAPI) and gateway.yaml (OpenAPI), with JSON Schemas under schemas/.
"""

PROTOCOL = '1.0.0'
__version__ = '0.1.2'
