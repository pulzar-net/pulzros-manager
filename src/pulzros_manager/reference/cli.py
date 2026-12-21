"""pulzros-manager: run the reference manager and act on its gateways."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .. import claims, mqtt
from ..tokens import Signer, TokenError


def _settings():
    from .app import Settings
    return Settings.from_env()


def _parts():
    from .app import parts
    return parts(_settings())


def _print(value) -> None:
    print(json.dumps(value, indent=2, default=str))


def _when(t) -> str:
    return time.strftime('%Y-%m-%d %H:%M', time.localtime(t)) if t else '-'


def keygen(args) -> int:
    if os.path.exists(args.out):
        print(f'{args.out} exists; not overwriting it.', file=sys.stderr)
        return 1
    signer = Signer.generate()
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(signer.private_pem())
    print(signer.public_pem(), end='')
    return 0


def serve(args) -> int:
    from .app import create_app
    create_app().run(host=args.host, port=args.port, threaded=True)
    return 0


def list_claims(args) -> int:
    for c in _parts().store.claims():
        state = claims.state(c['adopted_at'] is not None, c['collected_at'] is not None)
        print(f"{c['claim_id']}  {c['eui']}  {state:9}  {c['board'] or '-':20}  seen {_when(c['last_seen_at'])}")
    return 0


def adopt(args) -> int:
    p = _parts()
    scanned = claims.parse_qr(args.claim)
    if scanned and scanned.offline:
        status, answer = p.manager.scanned(scanned)
        if status != 200:
            print(answer['error'], file=sys.stderr)
            return 1
    cid = scanned.claim_id if scanned else claims.claim_id(args.claim)
    claim = p.store.adopt(cid, args.name) if cid else None
    if claim is None:
        print('No such claim waiting.', file=sys.stderr)
        return 1
    p.store.write_log('gateway.adopted', {'claim': cid[:4], 'name': args.name}, claim.eui)
    print(f'Adopted {claim.eui}. It collects its bundle on its next poll.')
    return 0


def release(args) -> int:
    p = _parts()
    if not p.store.release(args.eui.lower()):
        print('No such gateway.', file=sys.stderr)
        return 1
    p.store.write_log('gateway.released', {}, args.eui.lower())
    print(f'Released {args.eui}. It forgets this manager after its next two calls.')
    return 0


def gateways(args) -> int:
    for g in _parts().store.gateways():
        print(f"{g['eui']}  {g['name'] or '-':20}  {g['backhaul'] or '-':9}  "
              f"tunnel {g['tunnel_address'] or '-':15}  reported {_when(g['reported_at'])}")
    return 0


def show(args) -> int:
    gateway = _parts().store.gateway(args.eui.lower())
    if gateway is None:
        print('No such gateway.', file=sys.stderr)
        return 1
    _print(gateway)
    return 0


def read_log(args) -> int:
    for entry in reversed(_parts().store.read_log(args.eui, args.lines)):
        print(f"{_when(entry['at'])}  {entry['eui'] or '-':16}  {entry['event']:18}  {json.dumps(entry['detail'])}")
    return 0


def ask(args) -> int:
    settings = _settings()
    if settings.broker is None:
        print('Set MANAGER_MQTT_HOST to ask gateways over MQTT.', file=sys.stderr)
        return 1
    extra = dict(pair.split('=', 1) for pair in args.args)
    try:
        _print(mqtt.ask(settings.broker, args.eui, args.op, **extra))
    except (mqtt.Unreachable, mqtt.Refused) as e:
        print(e, file=sys.stderr)
        return 1
    return 0


def call(args) -> int:
    body = json.loads(args.body) if args.body else None
    status, answer = _parts().console.call(args.eui.lower(), args.subject, args.method, args.path, body)
    _print(answer)
    return 0 if status < 400 else 1


def sign_in(args) -> int:
    print(_parts().signer.sign_in(args.eui, args.subject, args.ttl))
    return 0


def recover(args) -> int:
    try:
        print(_parts().signer.challenge(args.challenge))
    except TokenError as e:
        print(e, file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='pulzros-manager', description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)

    p = sub.add_parser('keygen', help="make this manager's recovery key; prints its public half")
    p.add_argument('--out', default=os.environ.get('PULZROS_MANAGER_KEY', 'recovery.pem'))
    p.set_defaults(run=keygen)

    p = sub.add_parser('serve', help='answer gateways (use a WSGI server in production)')
    p.add_argument('--host', default='127.0.0.1')
    p.add_argument('--port', type=int, default=8000)
    p.set_defaults(run=serve)

    sub.add_parser('claims', help='claims waiting and adopted').set_defaults(run=list_claims)

    p = sub.add_parser('adopt', help="adopt a gateway by its claim id or its QR's text")
    p.add_argument('claim')
    p.add_argument('--name')
    p.set_defaults(run=adopt)

    p = sub.add_parser('release', help='let a gateway go')
    p.add_argument('eui')
    p.set_defaults(run=release)

    sub.add_parser('gateways', help='adopted gateways').set_defaults(run=gateways)

    p = sub.add_parser('show', help="a gateway's facts and documents")
    p.add_argument('eui')
    p.set_defaults(run=show)

    p = sub.add_parser('log', help='what happened, newest last')
    p.add_argument('eui', nargs='?')
    p.add_argument('-n', '--lines', type=int, default=50)
    p.set_defaults(run=read_log)

    p = sub.add_parser('ask', help='ask a gateway over MQTT: ask <eui> <op> [key=value ...]')
    p.add_argument('eui')
    p.add_argument('op', choices=sorted(mqtt.OPS))
    p.add_argument('args', nargs='*')
    p.set_defaults(run=ask)

    p = sub.add_parser('call', help="call a gateway's console API as a person")
    p.add_argument('eui')
    p.add_argument('method', choices=['GET', 'POST'])
    p.add_argument('path', help='after /api/, as lorawan/status')
    p.add_argument('body', nargs='?', help='JSON')
    p.add_argument('--as', dest='subject', required=True, help='who is asking, as the gateway logs it')
    p.set_defaults(run=call)

    p = sub.add_parser('sign-in', help="a token that opens a gateway's console as a person")
    p.add_argument('eui')
    p.add_argument('--as', dest='subject', required=True)
    p.add_argument('--ttl', type=int, default=300)
    p.set_defaults(run=sign_in)

    p = sub.add_parser('recover', help="sign a gateway's recovery challenge")
    p.add_argument('challenge')
    p.set_defaults(run=recover)

    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == '__main__':
    sys.exit(main())
