"""The gateway routes as a Flask blueprint.

    app.register_blueprint(blueprint(Manager(store, hooks)))

mounts every route of spec/manager.yaml under /api/v1/gateway-ops. A manager
already on Flask adds its own routes beside these on the same prefix.
"""

from __future__ import annotations

from collections.abc import Callable

from flask import Blueprint, jsonify, request

from .manager import GATEWAY_CALLS, Manager

PREFIX = '/api/v1/gateway-ops'
ROUTES = ('claim/register', 'claim/poll', 'claim/hello', 'adopt', 'report', 'wireguard/enroll',
          *GATEWAY_CALLS)


def blueprint(manager: Manager, *, name: str = 'pulzros_manager', url_prefix: str = PREFIX,
              client_ip: Callable[[], str | None] = lambda: request.remote_addr,
              routes: tuple[str, ...] = ROUTES) -> Blueprint:
    """`client_ip` is how the caller's address is read behind the manager's
    proxy. `routes` narrows the set, for a manager moving its routes over
    one at a time."""
    bp = Blueprint(name, __name__, url_prefix=url_prefix)

    def view(path: str) -> Callable:
        def answer():
            status, body = manager.handle(path, request.get_json(silent=True), client_ip())
            return jsonify(body), status
        answer.__name__ = 'gateway_' + path.replace('/', '_').replace('-', '_')
        return answer

    for path in routes:
        bp.add_url_rule('/' + path, view_func=view(path), methods=['POST'])
    return bp
