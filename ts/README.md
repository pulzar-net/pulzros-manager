# @pulzr/pulzros-manager

The PulzrOS management protocol's documents as TypeScript types: what a
gateway reports, pushes and answers, and what a manager sends it.

```ts
import type { Facts, Lan, Push } from '@pulzr/pulzros-manager';
```

The types are generated from the protocol's JSON Schemas in
[spec/schemas](https://github.com/pulzar-net/pulzros-manager/tree/main/spec/schemas),
the same way as the Rust crate's (`pulzros-manager` on crates.io) and the
Python package's (`pulzros-manager` on PyPI), and published from the same
tag. They describe documents as well formed; a document as it arrives from
a gateway is read by the crate or the Python package, which drop a bad value
rather than the whole document.
