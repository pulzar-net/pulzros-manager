"""The spec is valid, bundles into self-contained documents, and the
examples are what it describes."""

import importlib.util
import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / 'spec'
SCHEMAS = sorted((SPEC / 'schemas').glob('*.yaml'))
EXAMPLES = {
    'register.json': 'claims.yaml#/$defs/Register',
    'bundle.json': 'claims.yaml#/$defs/Bundle',
    'redirect.json': 'claims.yaml#/$defs/Redirect',
    'bundle-manager.json': 'claims.yaml#/$defs/Bundle',
    'adopt.json': 'claims.yaml#/$defs/AdoptByCode',
    'report.json': 'facts.yaml#/$defs/Report',
    'report-answer.json': 'facts.yaml#/$defs/Answer',
    'request.json': 'channel.yaml#/$defs/Request',
    'push-uplinks.json': 'channel.yaml#/$defs/Push',
    'push-dns.json': 'channel.yaml#/$defs/Push',
    'push-power.json': 'channel.yaml#/$defs/Push',
    'link-exec.json': 'link.yaml#/$defs/ExecRequest',
    'link-peer-set.json': 'link.yaml#/$defs/HubPeerSet',
    'link-ui-session.json': 'link.yaml#/$defs/UiSessionOpen',
    'link-socks-open.json': 'link.yaml#/$defs/SocksOpen',
    'credential-use.json': 'link.yaml#/$defs/CredentialUse',
    'credential-rotate.json': 'link.yaml#/$defs/CredentialRotate',
    'link-rotate.json': 'link.yaml#/$defs/Rotate',
    'credential-grant.json': 'link.yaml#/$defs/CredentialGrant',
    'hold.json': 'holds.yaml#/$defs/HoldRequest',
    'hold-refused.json': 'holds.yaml#/$defs/HoldRefused',
    'gate-login.json': 'gate.yaml#/$defs/Login',
    'gate-connection.json': 'gate.yaml#/$defs/Connection',
    'gate-channel-open.json': 'gate.yaml#/$defs/ChannelOpen',
    'gate-gateways.json': 'gate.yaml#/$defs/GatewayList',
}


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


def registry():
    resources = []
    for path in SCHEMAS:
        doc = load(path)
        resource = Resource.from_contents(doc)
        resources += [(doc['$id'], resource), (path.name, resource)]
    return Registry().with_resources(resources)


@pytest.mark.parametrize('path', SCHEMAS, ids=lambda p: p.name)
def test_schema_files_are_json_schema(path):
    doc = load(path)
    Draft202012Validator.check_schema(doc)
    assert doc['$id'] == f'https://oss.pulzr.net/pulzros-manager/schemas/{path.name}'


@pytest.mark.parametrize('name', ['manager', 'gateway', 'mgmt', 'link', 'gate', 'holds'])
def test_documents_load(name):
    doc = load(SPEC / f'{name}.yaml')
    assert doc.get('openapi', doc.get('asyncapi'))


def test_every_example_is_checked():
    assert {p.name for p in (SPEC / 'examples').glob('*.json')} == set(EXAMPLES)


@pytest.mark.parametrize('example,ref', EXAMPLES.items())
def test_examples_match_the_spec(example, ref):
    validator = Draft202012Validator({'$ref': ref}, registry=registry())
    errors = list(validator.iter_errors(json.loads((SPEC / 'examples' / example).read_text())))
    assert not errors, [e.message for e in errors]


def bundler():
    spec = importlib.util.spec_from_file_location('bundle', ROOT / 'scripts' / 'bundle.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize('name', ['manager', 'gateway', 'mgmt', 'link', 'gate', 'holds'])
def test_bundles_are_self_contained(name):
    doc = bundler().bundle(name)
    text = json.dumps(doc)
    assert '.yaml' not in text
    refs = []

    def walk(node):
        if isinstance(node, dict):
            if isinstance(node.get('$ref'), str):
                refs.append(node['$ref'])
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(doc)
    for ref in refs:
        assert ref.startswith('#/'), ref
        node = doc
        for part in ref[2:].split('/'):
            node = node[part.replace('~1', '/').replace('~0', '~')]


def test_manager_spec_is_openapi():
    from openapi_spec_validator import validate
    for name in ('manager', 'gateway', 'link', 'gate', 'holds'):
        validate(bundler().bundle(name))


def test_a_credential_is_write_only():
    """A request carries a grant, never the secret; the secret is only in
    OpenBao, and never in an answer or an audit event."""
    link = load(SPEC / 'schemas' / 'link.yaml')['$defs']
    assert 'secret' not in link['Credential']['properties']
    assert link['Credential']['properties']['grant']['writeOnly'] is True
    assert link['StoredCredential']['properties']['secret']['writeOnly'] is True
    for name in ('CredentialUse', 'CredentialRotateStart', 'CredentialRotate', 'UiSessionEvent'):
        assert not {'secret', 'password', 'cookie', 'sessionId'} & set(link[name]['properties'])


@pytest.mark.parametrize('path', sorted(SPEC.glob('*.yaml')) + SCHEMAS, ids=lambda p: p.name)
def test_no_key_is_left_empty(path):
    """A comma in an unquoted flow-mapping value splits a sentence into empty
    keys; a key with a space and no value is one of those pieces."""
    empty = []

    def walk(node, where):
        if isinstance(node, dict):
            for key, value in node.items():
                if value is None and ' ' in str(key):
                    empty.append(f'{where}/{key}')
                walk(value, f'{where}/{key}')
        elif isinstance(node, list):
            for value in node:
                walk(value, where)
    walk(load(path), '')
    assert not empty, empty
