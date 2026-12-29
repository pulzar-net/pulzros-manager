# pulzros-manager

Manage PulzrOS gateways from Rust: the management protocol's documents, and
every decision a manager must make the same way as every other manager.

- `manager`: the routes a gateway calls on its manager, framework-free, over
  async `Store` and `Hooks` traits for your storage and decisions
- `facts`: a gateway's report, each value checked, and the backhaul it implies
- `claims`: claim ids, secrets, QR codes and signed hellos
- `tokens`: console sign-in tokens, offline adoption bundles, recovery challenges
- `sshca`: five-minute OpenSSH user certificates for one gateway
- `console_ca`: X.509 certificates for a gateway's console and for devices
- `ssh_keys`: which SSH public keys are accepted, and RFC 4252 login proofs
- `wireguard`: tunnel addresses, enrolment, a hub's peer and status files
- `lan`, `mgmt`, `console_api`: the documents a gateway pushes and serves
- `types`: the protocol's documents, generated from its JSON Schemas

The `mqtt` (rumqttc) and `console` (reqwest) features add thin network
wrappers; every decision they make is one of the functions above.

This crate is the one implementation. The Python package of the same name
(PyPI) is a binding over it, and the TypeScript types
(`@pulzr/pulzros-manager` on npm) are generated from the same spec, all
released from one tag. The protocol is documented at
<https://oss.pulzr.net/pulzros-manager/>.

MIT licensed.
