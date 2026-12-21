"""A small manager on SQLite, for a fleet that wants no other.

It adopts gateways by their claim, hands them a Mosquitto login, runs their
management tunnel on a local WireGuard interface when given one, keeps what
they report and push, and signs a person in to a gateway's console. See
README "Run your own manager".
"""
