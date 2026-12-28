---
title: Versioning
description: How the protocol changes without breaking gateways in the field.
---

The protocol carries one version, `pulzros_manager.PROTOCOL`, today 1.0.0,
and the spec files' `info.version`. The Python package has its own version.

Within a major version, changes are additions only:

- a new optional field in a document or a report;
- a new route, operation, push kind or directive;
- a new value of an enum that readers already treat as open.

A gateway ignores what it does not know, and a manager drops report keys it
does not know. Removing or renaming anything, or making an optional field
required, is a new major version, and both sides keep the old one until no
gateway in the field speaks it.

## PulzrOS and the spec

Each release of this project attaches the bundled spec (`manager.json`,
`gateway.json`, `mgmt.json`, and `link.json` and `gate.json` for the services
beside a manager) to its GitHub release. PulzrOS is to pin a release by
tag and check that its routes, operations and pushes are the ones the spec
names.
