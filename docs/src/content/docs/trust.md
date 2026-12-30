---
title: Trust
description: What each side may believe of the other, and the keys it rests on.
---

## What a manager believes of a gateway

- **That it is the gateway.** Only the gateway holds its claim secret. The
  QR code reveals the claim id, which lets a person claim the gateway at the
  manager, behind the manager's sign-in, but not become it.
- **Only its newest claim.** Adopting a gateway again revokes every older
  claim of it, so whoever had it before cannot report for it, enrol a tunnel
  key, or collect a broker password.
- **Facts, never decisions.** A gateway states facts about itself. It never
  states who owns it, what it is called, or the address a person is sent to
  reach it, and its backhaul is concluded from its readings rather than
  taken from it. Every value it sends is checked and clipped before a person
  sees it.
- **Not its serial.** After a factory reset a gateway has a new EUI and a new
  claim, and only its hardware serial says which one it was. It is the
  gateway's word, and any key it could sign it with it made itself. So a
  manager may refuse by it, and never grants: hardware one owner holds is not
  adopted by another until they let it go (409, `reason: held`), and a serial
  alone never earns a bundle, a code or a login. `claims.hardware_key` says
  when two serials are the same, and which name no single unit. A manager holds
  its hardware at the one the image names with `holds`
  ([the API](/pulzros-manager/api-reference.html)).

## What a gateway believes of a manager

The gateway reaches its manager over HTTPS and its broker over TLS, both
checked against its CA bundle. From its bundle it keeps the manager's
**recovery public key** (Ed25519), and from then on trusts that key alone to:

- sign a person in to its console (a token naming the gateway, the person and
  an expiry, good once);
- answer its recovery challenges.

Sign-in tokens and bundles carry `typ`, so one cannot pass for the other.

## Keys baked into the image

Some trust has to exist before a gateway has heard of any manager:

| Key | What it is for |
| --- | --- |
| Fleet key | Verifies an **offline** adoption bundle. A gateway that never reached its manager has no recovery key yet, so the bundle is checked against the key in its image. |
| Firmware key | Verifies firmware images. |
| Add-ons key | Verifies add-on packages. |

A manager whose fleet key is not in a gateway's image cannot adopt it
offline. Online adoption needs no key in the image: the recovery key arrives
over HTTPS in the bundle. To adopt offline under your own manager, build
images with your public key as `recovery_ed25519.pub`.
