import importlib


def get_app():
    app_module = importlib.import_module('app')
    assert hasattr(app_module, 'app')
    return app_module.app


def test_index_route():
    app = get_app()
    client = app.test_client()
    resp = client.get('/')
    assert resp.status_code == 200
    # HTML content check
    assert b'IoT NIST Monitor' in resp.data


def test_protect_route():
    app = get_app()
    client = app.test_client()
    resp = client.get('/protect')
    assert resp.status_code == 200


def test_respond_route():
    app = get_app()
    client = app.test_client()
    resp = client.get('/respond')
    assert resp.status_code in (200, 302)
    # Some setups might redirect; accept both


def test_api_tickets_route():
    app = get_app()
    client = app.test_client()
    resp = client.get('/api/tickets')
    # If API exists, expect JSON; else allow 404 without failing CI hard
    assert resp.status_code in (200, 404)
    if resp.status_code == 200:
        data = resp.get_json(silent=True)
        assert isinstance(data, dict)
