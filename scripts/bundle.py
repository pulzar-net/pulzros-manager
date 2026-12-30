"""One self-contained JSON document per spec, its schema files folded in.

    python scripts/bundle.py OUT_DIR

writes manager.json, gateway.json, link.json, gate.json,
holds.json (OpenAPI) and
mgmt.json (AsyncAPI) to OUT_DIR. Every $ref into spec/schemas/ becomes #/components/schemas/<Name>,
and every schema reached is copied there, so a reader (the docs site's API
pages, PulzrOS's spec check) never follows a file reference.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

SPEC = Path(__file__).resolve().parent.parent / 'spec'
DOCUMENTS = ('manager', 'gateway', 'mgmt', 'link', 'gate', 'holds')


def load(path: Path) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def bundle(name: str) -> dict:
    root = SPEC / f'{name}.yaml'
    doc = load(root)
    files: dict[Path, dict] = {}
    found: dict[str, tuple[Path, dict]] = {}
    pending: list[tuple[Path, str]] = []

    def target(base: Path, ref: str) -> str:
        file, _, pointer = ref.partition('#')
        path = (base.parent / file).resolve() if file else base
        if path == root.resolve():
            return ref if not file else '#' + pointer
        parts = pointer.split('/')
        if len(parts) != 3 or parts[:2] != ['', '$defs']:
            raise SystemExit(f'{base.name}: cannot bundle {ref}')
        key = parts[2]
        if key in found and found[key][0] != path:
            raise SystemExit(f'{key} is defined in both {found[key][0].name} and {path.name}')
        if key not in found:
            schema = files.setdefault(path, load(path))['$defs'][key]
            found[key] = (path, schema)
            pending.append((path, key))
        return f'#/components/schemas/{key}'

    def walk(node, base: Path):
        if isinstance(node, dict):
            return {k: (target(base, v) if k == '$ref' and isinstance(v, str) else walk(v, base))
                    for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, base) for v in node]
        return node

    out = walk(doc, root.resolve())
    schemas = out.setdefault('components', {}).setdefault('schemas', {})
    while pending:
        path, key = pending.pop()
        schemas[key] = walk(found[key][1], path)
    out['components']['schemas'] = dict(sorted(schemas.items()))
    return out


def main(argv: list[str]) -> int:
    out = Path(argv[1] if len(argv) > 1 else 'dist')
    out.mkdir(parents=True, exist_ok=True)
    for name in DOCUMENTS:
        (out / f'{name}.json').write_text(json.dumps(bundle(name), indent=1) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
