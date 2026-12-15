"""Access-control tests for the web UI (maigret/web/app.py)"""

import io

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
        'MAIGRET_WEB_TRUSTED_ORIGINS',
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


def _post_status(client, base, origin):
    return client.post(PROBE, base_url=base, headers={'Origin': origin}).status_code


@pytest.mark.parametrize('scheme,other', [('https', 'http'), ('http', 'https')])
def test_post_origin_must_match_scheme(client, scheme, other):
    # 405 = past the access checks; the same host under the other scheme is another origin
    base = f'{scheme}://localhost'
    assert _post_status(client, base, base) == 405
    assert _post_status(client, base, f'{other}://localhost') == 403


def test_post_origin_idn_host(client, monkeypatch):
    # browsers send the punycode form of the host in Origin
    monkeypatch.setenv('MAIGRET_WEB_ALLOWED_HOSTS', 'xn--bcher-kva.example')
    origin = 'http://xn--bcher-kva.example'
    assert _post_status(client, origin, origin) == 405


def test_login_behind_tls_proxy(client, monkeypatch):
    # TLS terminated upstream: Flask sees http while the browser's Origin says https
    monkeypatch.setenv('MAIGRET_WEB_TOKEN', TOKEN)
    form = {'token': TOKEN}
    public = {'Origin': 'https://localhost'}
    assert client.post('/login', data=form, headers=public).status_code == 403

    trusted = ' HTTPS://localhost/ ,https://other.example'
    monkeypatch.setenv('MAIGRET_WEB_TRUSTED_ORIGINS', trusted)
    # the plain-http origin is no longer accepted once the public origin is named
    plain = {'Origin': 'http://localhost'}
    assert client.post('/login', data=form, headers=plain).status_code == 403
    resp = client.post('/login', data=form, headers=public)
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
    for wrong in ('wrong', ''):
        # a script that sent a token must see 401, not follow a redirect to the 200 form
        headers = {'X-Maigret-Token': wrong}
        resp = client.get(PROBE, headers=headers, follow_redirects=True)
        assert resp.status_code == 401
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


def test_login_body_capped(client, monkeypatch):
    # /login is reachable without a session: a large upload is refused before parsing
    monkeypatch.setenv('MAIGRET_WEB_TOKEN', TOKEN)
    upload = io.BytesIO(b'A' * web_app.MAX_LOGIN_BODY)
    resp = client.post('/login', data={'token': TOKEN, 'f': (upload, 'f.bin')})
    assert resp.status_code == 413
    assert client.get(PROBE).status_code == 302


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
