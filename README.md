<h1 align="center">pulzros-manager</h1>

<p align="center">
  The management protocol for PulzrOS gateways, one library for managers in Rust with Python and TypeScript over it, and a reference server.
</p>

<p align="center">
  <a href="https://github.com/pulzar-net/pulzros-manager/actions/workflows/ci.yml"><img src="https://github.com/pulzar-net/pulzros-manager/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://pypi.org/project/pulzros-manager/"><img src="https://img.shields.io/pypi/v/pulzros-manager" alt="PyPI"></a>
  <a href="https://pypi.org/project/pulzros-manager/"><img src="https://img.shields.io/pypi/pyversions/pulzros-manager" alt="Python"></a>
  <a href="https://crates.io/crates/pulzros-manager"><img src="https://img.shields.io/crates/v/pulzros-manager" alt="crates.io"></a>
  <a href="https://www.npmjs.com/package/@pulzr/pulzros-manager"><img src="https://img.shields.io/npm/v/@pulzr/pulzros-manager" alt="npm"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/pulzar-net/pulzros-manager" alt="License: MIT"></a>
  <a href="https://oss.pulzr.net/pulzros-manager/"><img src="https://img.shields.io/badge/docs-oss.pulzr.net-047857" alt="Docs"></a>
</p>

<p align="center">
  <a href="https://oss.pulzr.net/pulzros-manager/"><b>Documentation</b></a> ·
  <a href="https://oss.pulzr.net/pulzros-manager/protocol.html">Protocol</a> ·
  <a href="https://oss.pulzr.net/pulzros-manager/reference-server.html">Reference server</a> ·
  <a href="https://github.com/pulzar-net/PulzrOS">PulzrOS</a> ·
  <a href="https://github.com/pulzar-net/pulzros-manager/releases">Releases</a>
</p>

---

Manage [PulzrOS](https://github.com/pulzar-net/PulzrOS) gateways: the
protocol a gateway speaks to whatever manages it, written down as OpenAPI and
AsyncAPI, and a library with every piece of a manager that must not differ
between managers. Pulzr's own backend is built on it; so can yours be.

The library is written once, in Rust (`pulzros-manager` on crates.io). The
Python package (`pulzros-manager` on PyPI) is a binding over that crate, not
a second implementation, and the TypeScript types (`@pulzr/pulzros-manager`
on npm) are generated from the same spec. All three are released from one
tag, and the Rust and Python tests run the same conformance vectors
(`conformance/`).

Docs: <https://oss.pulzr.net/pulzros-manager/>

## What is in it

- **`spec/`**: `manager.yaml` (OpenAPI 3.1), the routes a gateway calls on its
  manager; `mgmt.yaml` (AsyncAPI 3.0), the MQTT management channel;
  `gateway.yaml` (OpenAPI 3.1), the gateway's console API as a manager calls
  it; `link.yaml` (OpenAPI 3.1), what a manager calls on
  [wg-gateway-link](https://github.com/pulzar-net/wg-gateway-link) to reach a
  gateway and the devices behind it, with the write-only credential block and
  the audit event for each use of one; `gate.yaml` (OpenAPI 3.1), what
  [ssh-gate](https://github.com/pulzar-net/ssh-gate) asks a manager about
  every SSH key, login, approval and channel; and `schemas/`, the JSON Schemas
  they share.
- **`crates/pulzros-manager`**, the Rust crate: every decision below, and the
  protocol's documents as serde types generated from `spec/schemas/`.
  Features `mqtt` (rumqttc) and `console` (reqwest) add the network wrappers.
- **`pulzros_manager`**, the Python package over it:
  - `claims` reads claim ids, QR codes and signed hellos;
  - `facts` reads a report and `documents` reads pushes, checking every value;
  - `manager` holds the gateway routes, framework-free, with `Store` and
    `Hooks` for your storage and decisions;
  - `tokens` signs console sign-ins, offline bundles and recovery challenges;
  - `sshca` issues five-minute SSH certificates for one gateway, and
    `console_ca` X.509 certificates for consoles and devices;
  - `ssh_keys` says which SSH keys are accepted and checks a login's proof;
  - `wireguard` allocates tunnel addresses and reads a hub's peer and status
    files; `lan` reads device announces
    and names MAC vendors;
  - `mqtt` asks gateways questions and hears their pushes;
  - `console` calls a gateway's console API as a person;
  - `routes` mounts the gateway routes as a Flask blueprint;
  - `models` has the protocol's documents as TypedDicts.
- **`ts/`**, the TypeScript types.
- **A reference server**, `pulzros-manager serve`: a small manager on SQLite.

## Run a gateway alone

A PulzrOS gateway needs no manager. Its web console and terminal UI hold
every setting. Until it is adopted it only registers its claim with the
manager its image names (`PULZR_NET_URL` in `/etc/pulzr/board.conf`) and
sends no facts. See [A gateway alone](https://oss.pulzr.net/pulzros-manager/alone.html).

## Run your own manager

```sh
pip install 'pulzros-manager[reference]'
export PULZROS_MANAGER_DB=manager.db PULZROS_MANAGER_KEY=recovery.pem
export GATEWAY_MQTT_HOST=mqtt.example.net MOSQUITTO_PASSWORD_FILE=/etc/mosquitto/passwd
pulzros-manager keygen
gunicorn 'pulzros_manager.reference.app:create_app()'

pulzros-manager claims
pulzros-manager adopt 7K3M-Q9TD-2XPV --name "Dock 4"
pulzros-manager ask 9483c4fffe18a2b0 uplinks
```

You need a public HTTPS address for the server, Mosquitto 2 on 8883 with a
publicly trusted certificate, WireGuard on the host if you want the
management tunnel, and images whose `PULZR_NET_URL` is your server. See
[Run your own manager](https://oss.pulzr.net/pulzros-manager/reference-server.html).

## Build on the library

```python
from pulzros_manager.manager import Manager
from pulzros_manager.routes import blueprint

app.register_blueprint(blueprint(Manager(store=MyStore(), hooks=MyHooks())))
```

See [Build a manager](https://oss.pulzr.net/pulzros-manager/build-a-manager.html).

## Platforms

`pip install pulzros-manager` needs no compiler on Linux (glibc or musl,
x86_64 and aarch64; glibc 2.28 or later on aarch64), macOS (Apple silicon
and Intel) and Windows (x86_64): each has a wheel, one per platform for every
Python from 3.11. Anywhere else
pip builds the sdist, which needs a Rust toolchain (1.88 or later, from
<https://rustup.rs>). There is no pure-Python fallback: one implementation
means the binding or nothing.

## Develop

```sh
cargo test -p pulzros-manager --all-features   # the crate, and the conformance vectors
pip install maturin && maturin develop --extras test
pytest                                         # the Python package over the crate
python scripts/codegen.py                      # the types, after a change to spec/schemas/
python scripts/bundle.py dist/spec             # the spec as three self-contained JSON files
```

Protocol changes are additions only within a major version; see
[Versioning](https://oss.pulzr.net/pulzros-manager/versioning.html).

## Contributing

Fixes, protocol proposals and documentation are welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md); commits are signed off under the DCO.

## Security

Report vulnerabilities to **security@pulzr.net**, not in an issue. See
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Maintained by Pulzar.
