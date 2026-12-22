# Security policy

## Reporting a vulnerability

Email **security@pulzr.net**, or use [Report a vulnerability](https://github.com/pulzar-net/pulzros-manager/security/advisories/new)
on GitHub. Please do not open a public issue or pull request for a suspected
vulnerability.

Include what you found, the pulzros-manager version (`pip show pulzros-manager`),
the spec version if it is a protocol problem, and the steps to reproduce it.

We aim to acknowledge a report within three working days, to tell you what we
have decided within ten, and to credit you in the release notes unless you
prefer not to be named. Please give us a reasonable time to ship a fix before
you disclose.

## What is in scope

The protocol in `spec/`, and the library and reference server in `src/`: claim
and hello checks, report and push readers, the gateway routes, token signing
and checking, the MQTT and console clients, and the reference server's storage
and Mosquitto and WireGuard handling. A flaw in PulzrOS itself goes to
[PulzrOS](https://github.com/pulzar-net/PulzrOS/security/policy); a flaw in a
dependency is best reported upstream, and tell us as well if this library's use
of it makes it worse.

## Supported versions

The latest release. Within a major version the protocol only gains additions
([Versioning](https://oss.pulzr.net/pulzros-manager/versioning.html)), so
upgrading is the fix.

## Keys and secrets

No secret belongs in this repository: the reference server reads its signing
key and broker credentials from its environment. If you find a private key, a
password or a token committed here, report it the same way.
