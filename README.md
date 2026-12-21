# pulzros-manager

Manage [PulzrOS](https://github.com/pulzar-net/PulzrOS) gateways: the
protocol a gateway speaks to whatever manages it, written down as OpenAPI and
AsyncAPI, and a Python library with every piece of a manager that must not
differ between managers. Pulzr's own backend is built on it; so can yours be.

Docs: <https://oss.pulzr.net/pulzros-manager/>

## What is in it

- **`spec/`**: `manager.yaml` (OpenAPI 3.1), the routes a gateway calls on its
  manager; `mgmt.yaml` (AsyncAPI 3.0), the MQTT management channel;
  `gateway.yaml` (OpenAPI 3.1), the gateway's console API as a manager calls
  it; and `schemas/`, the JSON Schemas they share.
- **`pulzros_manager`**, the Python package:
  - `claims` reads claim ids, QR codes and signed hellos;
  - `facts` reads a report and `documents` reads pushes, checking every value;
  - `manager` holds the gateway routes, framework-free, with `Store` and
    `Hooks` for your storage and decisions;
  - `tokens` signs console sign-ins, offline bundles and recovery challenges;
  - `mqtt` asks gateways questions and hears their pushes;
  - `console` calls a gateway's console API as a person;
  - `routes` mounts the gateway routes as a Flask blueprint.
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

## Develop

```sh
pip install -e '.[test]'
pytest
python scripts/bundle.py dist/spec   # the spec as three self-contained JSON files
```

Protocol changes are additions only within a major version; see
[Versioning](https://oss.pulzr.net/pulzros-manager/versioning.html).

## License

MIT. Maintained by Pulzar.
