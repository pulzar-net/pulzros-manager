---
title: Introduction
description: What pulzros-manager is, and how the pieces fit.
---

A PulzrOS gateway runs by itself: its web console and terminal UI hold every
setting. A **manager** is what a fleet adds on top: it adopts gateways, keeps
what they report, reaches them when a person asks, and signs people in to
them. Pulzr is one manager. This project is the contract between a gateway
and any manager, and the code a manager needs to keep it.

## What is in it

- **The spec**, under `spec/`:
  - `manager.yaml` (OpenAPI 3.1) for the routes a gateway calls on its manager;
  - `mgmt.yaml` (AsyncAPI 3.0) for the MQTT management channel;
  - `gateway.yaml` (OpenAPI 3.1) for the gateway's console API, as a manager calls it;
  - `link.yaml` (OpenAPI 3.1) for what a manager calls on wg-gateway-link to reach
    a gateway and the devices behind it: the write-only credential block, and the
    audit event written for every use of one;
  - `gate.yaml` (OpenAPI 3.1) for what ssh-gate asks a manager about every SSH key,
    login, approval and channel;
  - `schemas/`, the JSON Schemas they share.

  PulzrOS is to be checked against it; see [Versioning](/pulzros-manager/versioning.html).
- **The Python package** `pulzros-manager`:

  | Module | What it covers |
  | --- | --- |
  | `claims` | Claim ids, secrets, QR codes and signed hellos |
  | `facts` | A report, read the way a manager can trust it |
  | `documents` | What a gateway pushes and serves, cleaned the same way |
  | `manager` | The gateway routes, with `Store` and `Hooks` for your storage and decisions |
  | `tokens` | Console sign-in tokens, offline bundles and recovery challenges |
  | `mqtt` | Asking a gateway over MQTT, and hearing what it pushes |
  | `console` | Calling a gateway's console API as a person |
  | `routes` | The gateway routes as a Flask blueprint |

- **A reference server**, `pulzros-manager serve`: a small manager on
  SQLite, for a fleet that wants no other.

Pulzr's own backend is built on the same package.

## Install

```sh
pip install pulzros-manager                 # claims, facts, documents, manager: no dependencies
pip install 'pulzros-manager[reference]'    # everything, and the reference server
```

The extras are `tokens` (cryptography), `mqtt` (paho-mqtt), `console`
(requests) and `flask`. Python 3.11 or later.
