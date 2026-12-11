"""Access-control tests for the web UI (maigret/web/app.py)"""

import pytest

from maigret.web import app as web_app

TOKEN = 'test-web-token'
# A cheap route that sits behind the access checks: 404 when they let the request through
PROBE = '/reports/missing.html'


@pytest.fixture
def client(monkeypatch):
    for name in (
        'MAIGRET_WEB_TOKEN',
        'MAIGRET_WEB_INSECURE',
        'MAIGRET_WEB_ALLOWED_HOSTS',
        'FLASK_DEBUG',
    ):
        monkeypatch.delenv(name, raising=False)
    return web_app.app.test_client()


@pytest.mark.parametrize(
    'host', ['localhost', 'localhost:5000', '127.0.0.1:5000', '[::1]:5000', '10.0.0.5']
)
def test_tokenless_accepts_local_and_ip_hosts(client, host):
    assert client.get(PROBE, headers={'Host': host}).status_code == 404


@pytest.mark.parametrize(
    'host', ['rebind.attacker.example:5000', 'localhost.attacker.example']
)
def test_tokenless_rejects_foreign_host(client, host):
    resp = client.get(PROBE, headers={'Host': host})
    assert resp.status_code == 403
    assert b'MAIGRET_WEB_ALLOWED_HOSTS' in resp.data
    assert client.post('/search', headers={'Host': host}).status_code == 403


@pytest.mark.parametrize('host', ['', '[bad', '2130706433', 'localhost.'])
def test_host_allowed_rejects_malformed(client, host):
    assert web_app._host_allowed(host) is False


def test_tokenless_allowlisted_host(client, monkeypatch):
    monkeypatch.setenv('MAIGRET_WEB_ALLOWED_HOSTS', 'osint.lan, Other.lan')
    assert client.get(PROBE, headers={'Host': 'osint.lan:5000'}).status_code == 404
    assert client.get(PROBE, headers={'Host': 'other.lan'}).status_code == 404
    assert client.get(PROBE, headers={'Host': 'evil.lan'}).status_code == 403


def test_cross_origin_post_rejected(client):
    resp = client.post('/search', headers={'Origin': 'http://attacker.example'})
    assert resp.status_code == 403


def test_login_behind_tls_proxy(client, monkeypatch):
    # TLS terminated upstream: the browser's Origin says https, Flask sees http
    monkeypatch.setenv('MAIGRET_WEB_TOKEN', TOKEN)
    form = {'token': TOKEN}
    lookalike = {'Origin': 'https://localhost.attacker.example'}
    assert client.post('/login', data=form, headers=lookalike).status_code == 403
    resp = client.post('/login', data=form, headers={'Origin': 'https://localhost'})
    assert resp.status_code == 302
    assert client.get(PROBE).status_code == 404


def test_token_not_accepted_in_url(client, monkeypatch):
    monkeypatch.setenv('MAIGRET_WEB_TOKEN', TOKEN)
    resp = client.get(f'{PROBE}?token={TOKEN}')
    assert resp.status_code == 302
    assert resp.headers['Location'].endswith('/login')
    # the URL token did not open a session
    assert client.get(PROBE).status_code == 302
    assert client.post('/search', data={'usernames': 'a'}).status_code == 401


def test_token_header(client, monkeypatch):
    monkeypatch.setenv('MAIGRET_WEB_TOKEN', TOKEN)
    assert client.get(PROBE, headers={'X-Maigret-Token': 'wrong'}).status_code == 302
    assert client.get(PROBE, headers={'X-Maigret-Token': TOKEN}).status_code == 404


def test_login_form(client, monkeypatch):
    monkeypatch.setenv('MAIGRET_WEB_TOKEN', TOKEN)
    page = client.get('/login')
    assert page.status_code == 200
    assert b'name="token"' in page.data

    assert client.post('/login', data={'token': 'wrong'}).status_code == 401
    assert client.get(PROBE).status_code == 302

    resp = client.post('/login', data={'token': TOKEN})
    assert resp.status_code == 302
    assert resp.headers['Location'].endswith('/')
    assert client.get(PROBE).status_code == 404


def test_login_redirects_without_token(client):
    resp = client.get('/login')
    assert resp.status_code == 302
    assert resp.headers['Location'].endswith('/')


@pytest.fixture
def served(client, monkeypatch):
    calls = []
    monkeypatch.setattr(web_app.app, 'run', lambda **kwargs: calls.append(kwargs))
    return calls


@pytest.mark.parametrize('host', ['127.0.0.1', 'localhost', '::1'])
def test_run_web_ui_loopback(served, monkeypatch, host):
    monkeypatch.setenv('FLASK_DEBUG', '1')
    web_app.run_web_ui(host, 5000)
    assert served == [{'host': host, 'port': 5000, 'debug': False}]


def test_run_web_ui_refuses_public_bind(served):
    with pytest.raises(SystemExit) as exc:
        web_app.run_web_ui('0.0.0.0', 5000)
    assert 'MAIGRET_WEB_TOKEN' in str(exc.value)
    assert served == []


@pytest.mark.parametrize(
    'name,value', [('MAIGRET_WEB_TOKEN', TOKEN), ('MAIGRET_WEB_INSECURE', '1')]
)
def test_run_web_ui_public_bind_opt_in(served, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    monkeypatch.setenv('FLASK_DEBUG', '1')
    web_app.run_web_ui('0.0.0.0', 5000)
    assert served == [{'host': '0.0.0.0', 'port': 5000, 'debug': False}]
