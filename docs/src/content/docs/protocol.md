---
title: The protocol
description: How a PulzrOS gateway and its manager talk, plane by plane.
---

A gateway and its manager talk over four paths. The gateway starts every
connection; a manager never needs an open port on a gateway.

## 1. Gateway to manager, HTTPS

The gateway calls `/api/v1/gateway-ops/*` on its manager, proving itself
with its claim secret in the body
([reference](/pulzros-manager/api-reference.html)).

**Claiming.** At first boot the gateway mints a claim id, which it shows as
a QR code, and a 32-byte secret, which never leaves it. It registers the id
with `sha256(secret)`, the commitment. A person who scans the code adopts
the gateway at the manager. The gateway polls with the secret and, once
adopted, collects its bundle: its owner's name, the manager's recovery
public key, and its broker login. The secret buys the bundle once, plus a
ten-minute retry window.

A gateway that never reached its manager shows an offline QR,
`<manager>/adopt#o1.<claim>.<eui>.<commitment[:24]>.<board>`, from which the
manager makes the claim. When the gateway is first online it registers that
claim with its whole commitment, which the manager compares by the 24 digits.
Its first proof, a poll or, after an offline bundle, a report, completes it.

**A redirect.** An image names one manager. When a gateway's owner has their
own, the image's manager answers its poll, or its code, with
`{"state": "redirect", "manager": {...}, "code": "..."}`
([Redirect](/pulzros-manager/api-reference.html)). The gateway trusts that
manager's keys and no longer its image's, claims there and spends the code.
With `tlsCa` in it, that manager's HTTPS certificate may come from a private
CA. A factory reset brings the gateway back to its image's manager, which can
redirect it again by its serial, without a code.

**An adopted gateway** calls with the same proof. It reports facts about
itself every six hours and after any change worth saying, enrols its
WireGuard key, and sends its radios, port lock, and system log. Each answer
can carry directives: rotate the broker password, fetch the Wi-Fi networks
at a new revision, install a console certificate.

**Release.** A manager that lets a gateway go answers `404` with exactly
`{"error": "No such gateway."}` (or `No such claim.` to a poll). Two such
answers a minute apart and the gateway forgets its manager. Any other
failure it retries.

## 2. The management channel, MQTT

The gateway holds one TLS connection to its manager's broker:

| Topic | |
| --- | --- |
| `parkeze/gateway/<eui>/mgmt/request` | The manager asks: `{id, op, ...}` |
| `parkeze/gateway/<eui>/mgmt/response` | The gateway answers `{id, ok, result}`, and pushes `{id: "push", push, at, result}` |
| `parkeze/gateway/<eui>/mgmt/state` | The gateway's `all` document, retained |

The operations are a closed list in the gateway's firmware. None runs what
it is handed. Pushes (`lan`, `uplinks`, `dns`, `wireless`, `ports`) are the
same documents the read operations answer with, sent when they change and
again on each connect, so a missed push heals at the next.

One push is different: `power`, sent by the power-fail handler the moment a
gateway's input power fails (`lost`), a battery takes over (`battery`) or the
power comes back before the stored charge runs out (`mains`, with
`outSeconds`). It goes out on seconds of charge, so it carries the gateway's
uptime and `at: null`, and the manager's receipt time is when it happened.
It is not sent again on connect: the report's `power` is the state that
heals, and its `reboots` names a loss the gateway did not live through as
the cause `power`. `documents.power_push` and `facts.power` read them.

## 3. Manager to gateway, the console API

Every setting is behind the gateway's console API, which a person's browser
also uses. A manager calls it as the person who asked: `POST /api/auth/sso`
with a sign-in token signed by the manager's recovery key, then the session
cookie and CSRF header. The gateway's log names the person.

The manager reaches the console over the management tunnel: WireGuard, the
gateway dialing the manager's hub, plain HTTP on the gateway's
`tunnelConsolePort` inside it.

## 4. Offline

When a gateway cannot reach its manager, a person at the gateway reads its
recovery challenge, `<eui>.<nonce>.<issued>`, has the manager sign it, and
types the signature back in. An offline bundle adopts a gateway that has
never reached its manager; see [Trust](/pulzros-manager/trust.html) for whose key it needs.
