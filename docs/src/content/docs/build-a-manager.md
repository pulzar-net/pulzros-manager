---
title: Build a manager
description: The library, in Python or Rust, with your storage and your decisions plugged in.
---

A manager built on the library keeps its own database, its own sign-in and
its own pages. The library holds the parts that must be the same in every
manager: the proof a gateway gives, the order checks are made in, the exact
refusals a gateway acts on, and what a gateway may say about itself.

## The gateway routes

`Manager` answers the routes a gateway calls (see the API reference), with
no web framework:

```python
from pulzros_manager.manager import Manager

manager = Manager(store=MyStore(), hooks=MyHooks())
status, answer = manager.handle('report', request_json, client_ip)
```

On Flask, mount them as a blueprint under `/api/v1/gateway-ops`:

```python
from pulzros_manager.routes import blueprint

app.register_blueprint(blueprint(manager, client_ip=lambda: request.headers['X-Real-IP']))
```

`routes=` narrows the set, for a manager that moves its routes over one at a
time.

In Rust, `pulzros_manager::manager` is the same code (the Python `Manager`
runs it), with `Store` and `Hooks` as async traits for a store in a
database:

```rust
use pulzros_manager::manager::Manager;

let manager = Manager::new(MyStore::new(pool), MyHooks::new()).with_log(|event, detail| {
    tracing::info!(%event, %detail);
});
let (status, answer) = manager.handle("report", &body, Some(client_ip)).await?;
```

Their futures are `Send`, so `handle` runs in any framework's handler. A
store or hook fails with a `Fault`: `?` turns a `Refusal` into the answer
the gateway gets, and any other error into the `Err` that `handle`
returns, for a 500. The conformance vectors in `conformance/manager.json`
script a store and hooks and every answer; a manager's own store can be
held to them too.

### Store

Where claims and gateways are kept. A `Claim` carries its id, EUI,
commitment and state, and `current`: whether it is the newest adopted,
unrevoked claim of its gateway, the only one that still proves the gateway.
`reference/store.py` is a complete implementation on SQLite.

### Hooks

What your manager decides:

| Hook | |
| --- | --- |
| `bundle(claim)` | What an adopted gateway collects: its owner's name, your recovery public key, and its broker login. Called on each collection, so a password is minted when it is handed over. |
| `report(claim, gateway, cleaned, raw, backhaul, ip)` | Keep a report. `cleaned` is `facts.clean(raw)`: each value checked, unknown keys dropped, a key present only if it was reported. Return what the answer adds. |
| `enroll(claim, public_key)` | Add the gateway's WireGuard key to your hub. |
| `adopt_by_code(code, claim, name, labels, ip)` | Spend a code a person made on the gateway's proved claim and adopt it, as a scan would. Returns the labels it holds, the code's over the gateway's; Refusal 403 for a bad code, 409 for a claim that can't be taken. `claims.may_spend` is the rule, for a code of one gateway or a setup key of several. |
| `gateway_call(route, claim, body, ip)` | Every other proved route: `radios`, `lock`, `syslog`, `broker-password`, `wifi-networks`, `tunnel-test`, `console-signin`. |

A hook's answer is written as JSON the way Flask's `jsonify` writes it: a
date or datetime as an HTTP date, a UUID or Decimal as its text. `report`
gets the store's own gateway object, of which only `backhaul` is read.

A hook refuses by raising `Refusal(message, status)` (in Rust, returning
`Err(Refusal::new(message, status).into())`). A route you do not
offer answers 404 with any error other than `No such gateway.` or
`No such claim.`: those two are the gateway's signal that it was released.

### What a gateway may not say

A report never sets who owns a gateway, what it is called, or the address a
person is sent to reach it. `facts.clean` drops every key it does not know,
and `facts.derive_backhaul` concludes how the gateway reaches the internet
from its readings, sticky for Ethernet and Wi-Fi, rather than taking the
gateway's word.

## Claims

`claims` reads claim ids and QR codes, checks a secret against a commitment
in constant time, and verifies the signed hello an app gets from a gateway
it found nearby. `Manager.scanned(qr)` makes a claim from an offline QR, for
your own sign-in-gated scan route.

## Tokens

```python
from pulzros_manager.tokens import Signer

signer = Signer.from_pem(open('recovery.pem', 'rb').read())
token = signer.sign_in(eui, 'pat@example.net')                 # console sign-in, once, 5 minutes
signature = signer.challenge(challenge_from_gateway)            # offline recovery
offline = signer.bundle({'eui': eui, 'org': ..., 'mqtt': ...})  # see Trust: needs your key in the image
```

## MQTT

```python
from pulzros_manager import mqtt

broker = mqtt.Broker('mqtt.example.net', 8883, 'manager', password, tls=True)
uplinks = mqtt.ask(broker, eui, 'uplinks')
mqtt.ask(broker, eui, 'lan-policy', mac='a8:61:0a:33:00:01', policy='internet')
```

`ask` raises `mqtt.Unreachable` when the gateway does not answer in time,
the normal outcome for one that is off, and `mqtt.Refused` with the
gateway's sentence when it says no. `mqtt.Listener` hears every gateway's
pushes; `documents.clean(kind, result)` reads each one.

## The console

```python
from pulzros_manager.console import Console, HttpTransport

console = Console(HttpTransport(lambda eui: f'http://{tunnel_address(eui)}:8080'),
                  token=lambda eui, subject: signer.sign_in(eui, subject))
status, answer = console.call(eui, 'pat@example.net', 'POST', 'lan/policy',
                              {'mac': 'a8:61:0a:33:00:01', 'policy': 'internet'})
```

Sessions are kept per gateway and person for most of their hour. A manager
that reaches gateways through a relay of its own passes its own `Transport`,
whose one method, `open`, returns the gateway's answer with its body still to
read. `allowed=` limits the routes a client may call.

Where the route to a gateway is decided per request (which relay, whose
network), `console.via(transport)` is the same console through that transport,
sharing its sessions; `via(allowed=...)` gives a caller routes of its own.
`console.open(...)` leaves the answer open to stream, as a packet capture
needs, and `console.upload(...)` sends a file, such as a firmware image,
without reading it into memory.
