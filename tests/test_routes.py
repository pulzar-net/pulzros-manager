from flask import Flask
from test_manager import Hooks

from pulzros_manager import claims, routes
from pulzros_manager.manager import Manager
from pulzros_manager.reference.store import SqliteStore


def test_blueprint(tmp_path):
    app = Flask(__name__)
    app.register_blueprint(routes.blueprint(Manager(SqliteStore(str(tmp_path / 'm.db')), Hooks())))
    client = app.test_client()
    cid, secret, commitment = claims.new_claim()
    r = client.post('/api/v1/gateway-ops/claim/register',
                    json={'claimId': cid, 'commitment': commitment, 'eui': '9483c4fffe18a2b0'})
    assert r.status_code == 200 and r.get_json() == {'claimId': cid, 'state': 'pending'}
    r = client.post('/api/v1/gateway-ops/claim/poll', data='not json', content_type='application/json')
    assert r.status_code == 400
    r = client.post('/api/v1/gateway-ops/report', json={'claimId': cid, 'secret': secret})
    assert r.status_code == 404 and r.get_json() == {'error': 'No such gateway.'}
    assert client.get('/api/v1/gateway-ops/report').status_code == 405
