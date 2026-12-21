---
title: A gateway alone
description: Running a PulzrOS gateway with no manager.
---

A PulzrOS gateway needs no manager. Every setting is in its own console:
the web console on its LAN address, and the terminal UI over SSH or a serial
console. Its uplinks, failover, LAN, DNS, Wi-Fi, ports, LoRaWAN, add-ons and
firmware updates are all set there.

## Signing in

An unadopted gateway takes its local password, the factory one on its label
until you change it; the console asks you to at the first sign-in. Adoption turns local sign-in off, so that a password read off a stolen
gateway's flash opens nothing. From then on its manager signs people in.

## What it says to a manager it has none of

Until it is adopted, a gateway shows its claim as a QR code on its console,
and tries to register that claim with the manager its image names. It also
opens a TCP connection to that host now and then to learn whether each uplink
reaches the internet. It sends no facts and opens no tunnel until it is
adopted. Registering grants nothing: adoption needs a person signed in at
that manager, and the claim secret never leaves the gateway.

The manager is named by `PULZR_NET_URL` in `/etc/pulzr/board.conf`, set when
the image is built; Pulzr's images name `https://app.pulzr.net`. An image
built with another value registers there instead.

## Moving to a manager later

Adopting a gateway changes nothing it already has. Its settings stay. The
manager reads them, and changes them only through the same console API a
person uses. See [Run your own manager](/pulzros-manager/reference-server.html).
