# Conformance vectors

Inputs and the answers every implementation must give, one file per area.
`crates/pulzros-manager/tests/conformance.rs` runs them through the Rust
crate and `tests/test_conformance.py` through the Python package, so the
two cannot drift apart.

The answers were made by pulzros-manager 0.2.4, the last release written in
Python, so the crate is held to what managers already did: the same tokens
byte for byte, the same refusals in the same words, the same documents read
from the same reports. Fernet tokens are as `cryptography.fernet` makes
them; peer-set versions as every hub computes them.

The Ed25519 key in `tokens.json` is a test key, its seed the bytes 1 to 32.

A file here changes only with the protocol: a new case is added when a
behaviour is pinned, and an answer changes only in a release that says why.
