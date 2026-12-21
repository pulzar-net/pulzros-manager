---
title: Run your own manager
description: The reference server, a small manager on SQLite.
---

`pulzros-manager serve` is a whole manager in one process. It adopts
gateways by their claim, hands each a login on your MQTT broker, runs their
management tunnel on a WireGuard interface of the host when you give it one,
keeps what they report and push, and signs people in to their consoles. It
has no web UI: you act on gateways from the command line.

## What you need

- A host with a public HTTPS address for the gateways to call. Run the
  server behind a reverse proxy that terminates TLS.
- **Mosquitto 2**, reachable by the gateways on 8883 with a certificate
  their CA bundle trusts, such as one from Let's Encrypt. The server writes
  each gateway's login into Mosquitto's password file.
- **WireGuard**, optional, for the management tunnel. Without it gateways
  are reached over MQTT only, and their console cannot be called.
- **An image whose `PULZR_NET_URL` is your server's address.** A gateway
  registers with the manager its image names.

## Set up

```sh
pip install 'pulzros-manager[reference]'
export PULZROS_MANAGER_DB=/var/lib/pulzros-manager/manager.db
export PULZROS_MANAGER_KEY=/var/lib/pulzros-manager/recovery.pem
pulzros-manager keygen
```

`keygen` writes the manager's recovery key and prints its public half. Each
gateway receives that public half when it is adopted, and trusts it from then
on to sign people in and to answer recovery challenges. Keep the private key
safe and backed up: a new key cannot reach gateways already adopted.

### Settings

| Variable | |
| --- | --- |
| `PULZROS_MANAGER_DB` | The SQLite file. |
| `PULZROS_MANAGER_KEY` | The recovery key, from `keygen`. |
| `PULZROS_MANAGER_ORG` | The name gateways show for their owner. |
| `GATEWAY_MQTT_HOST` | The broker as gateways reach it, on 8883 over TLS. |
| `GATEWAY_MQTT_TOPIC_PREFIX` | The LoRaWAN packet forwarder's topic prefix, such as `us915_0`. |
| `MOSQUITTO_PASSWORD_FILE` | Mosquitto's `password_file`. |
| `MOSQUITTO_RELOAD` | Run after the file changes, such as `systemctl reload mosquitto`. |
| `MANAGER_MQTT_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_TLS` | The server's own broker login, to hear pushes and to `ask`. |
| `WIREGUARD_INTERFACE`, `WIREGUARD_ENDPOINT`, `WIREGUARD_NETWORK` | The tunnel's interface on this host, its address as gateways dial it (`host:port`), and the network gateways are given addresses in. |

Mosquitto should let each gateway use only its own topics. A gateway's
username is its EUI:

```text
# /etc/mosquitto/acl
pattern readwrite parkeze/gateway/%u/#
pattern readwrite us915_0/gateway/%u/#

user manager
topic readwrite parkeze/gateway/#
```

### Serve

```sh
gunicorn -w 2 -b 127.0.0.1:8000 'pulzros_manager.reference.app:create_app()'
```

`pulzros-manager serve` runs the same app on Flask's own server, for trying
it out.

## Adopt a gateway

A gateway that reaches your server registers its claim:

```sh
$ pulzros-manager claims
7K3M-Q9TD-2XPV  9483c4fffe18a2b0  pending    glinet_gl-sft1200     seen 2026-12-21 10:02
$ pulzros-manager adopt 7K3M-Q9TD-2XPV --name "Dock 4"
```

Its QR code points at `<your server>/adopt#<claim>`; the page there shows the
command to run. A gateway that has never reached your server has an offline
QR: give `adopt` the QR's whole text, and the claim is made from it.

On its next poll the gateway collects its bundle: your recovery key and its
broker login. It then reports, enrols its tunnel key and connects to MQTT.

## Work with it

```sh
pulzros-manager gateways
pulzros-manager show 9483c4fffe18a2b0          # facts, pushed documents
pulzros-manager ask 9483c4fffe18a2b0 uplinks   # over MQTT
pulzros-manager call 9483c4fffe18a2b0 GET lorawan/status --as pat@example.net
pulzros-manager call 9483c4fffe18a2b0 POST bluetooth '{"enabled": true}' --as pat@example.net
pulzros-manager sign-in 9483c4fffe18a2b0 --as pat@example.net
pulzros-manager recover '<challenge shown by the gateway>'
pulzros-manager log 9483c4fffe18a2b0
```

`call` and `sign-in` name the person: the gateway's own log records them.
`sign-in` prints a token for `POST /api/auth/sso` on the gateway's console,
valid once for five minutes.

## Let a gateway go

```sh
pulzros-manager release 9483c4fffe18a2b0
```

Its claims are revoked. Its next calls are answered `No such gateway.`, and
after two of those a minute apart the gateway forgets this manager and waits
to be claimed again.
