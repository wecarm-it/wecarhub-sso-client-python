import json
from urllib.parse import parse_qsl, urlsplit

import pytest
from flask import Flask, flash, get_flashed_messages, render_template_string, session

from conftest import CLIENT_ID, CLIENT_SECRET, ISSUER, NOW, REDIRECT_URI, id_claims
from wecar_hub_sso import HubVerifyResult, sign
from wecar_hub_sso.flask import HubLoginResult, init_hub_sso

LINK_SECRET = "link-verify-secret-0123456789abcdef0123456789"
SETTINGS = {
    "HUB_SSO_ISSUER": ISSUER,
    "HUB_SSO_CLIENT_ID": CLIENT_ID,
    "HUB_SSO_CLIENT_SECRET": CLIENT_SECRET,
    "HUB_SSO_REDIRECT_URI": REDIRECT_URI,
    "HUB_SSO_LINK_VERIFY_SECRET": LINK_SECRET,
}
USERS = {"1024": {"login_id": "hong", "password": "pw-1", "name": "홍길동", "active": True},
         "2": {"login_id": "kim", "password": "pw-2", "name": "김정지", "active": False}}


@pytest.fixture(autouse=True)
def no_hub_environment(monkeypatch):
    for name in list(SETTINGS) + ["HUB_SSO_NONCE_DIR", "HUB_SSO_ALLOW_INSECURE_HTTP", "HUB_SSO_TOKEN_AUTH_METHOD"]:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def make_app(hub, clock, tmp_path):
    def make(settings=SETTINGS, with_handlers=True, **options):
        app = Flask(__name__)
        app.config.update(SECRET_KEY="test", TESTING=True, **settings)

        def login_handler(hub_user):
            user = USERS.get(hub_user.account_id)
            if user is None or not user["active"]:
                return HubLoginResult.failure("로그인할 수 없는 계정입니다.")
            session["user"] = hub_user.account_id
            return HubLoginResult.success("/vip" if hub_user.claims.get("vip") else None)

        def account_verifier(login_id, password, hub_info):
            for account_id, user in USERS.items():
                if user["login_id"] == login_id and user["password"] == password:
                    if not user["active"]:
                        return HubVerifyResult.inactive()
                    return HubVerifyResult.success(account_id, user["name"], user["login_id"])
            return HubVerifyResult.invalid_credentials()

        options.setdefault("nonce_dir", str(tmp_path / "nonce"))
        app.hub_state = init_hub_sso(
            app,
            login_handler=login_handler if with_handlers else None,
            account_verifier=account_verifier if with_handlers else None,
            http=hub,
            clock=clock,
            **options,
        )

        @app.route("/login")
        def login_page():
            return render_template_string(
                "{% if hub_sso_enabled %}<a href='{{ hub_sso_login_url }}'>hub</a>{% endif %}"
                "{% set message = hub_sso_error() %}{% if message %}<p>{{ message }}</p>{% endif %}"
            )

        @app.route("/whoami")
        def whoami():
            return session.get("user", "-")

        return app

    return make


def start(client, return_to=None):
    response = client.get("/sso/hub" + ("?return_to=" + return_to if return_to else ""))
    assert response.status_code == 302
    return dict(parse_qsl(urlsplit(response.headers["Location"]).query)), response


def finish(client, hub, key, query, **claims):
    claims.setdefault("nonce", query["nonce"])
    hub.id_token = key.sign(id_claims(**claims))
    return client.get("/sso/hub/callback?code=c&state=" + query["state"])


def test_login_round_trip(make_app, hub, key):
    client = make_app().test_client()
    response = client.get("/login")
    assert response.get_data(as_text=True) == "<a href='/sso/hub'>hub</a>"
    assert "Set-Cookie" not in response.headers

    query, response = start(client, "/reports%3Fweek%3D3")
    assert response.headers["Location"].startswith(ISSUER + "/authorize?")
    assert query["redirect_uri"] == REDIRECT_URI

    response = finish(client, hub, key, query)
    assert response.status_code == 302 and response.headers["Location"] == "/reports?week=3"
    assert client.get("/whoami").get_data(as_text=True) == "1024"
    with client.session_transaction() as stored:
        assert "_hub_sso" not in stored and "hub_sso_id_token" not in stored

    # 같은 state 는 다시 쓸 수 없다
    assert finish(client, hub, key, query).headers["Location"] == "/login"


def test_redirect_targets(make_app, hub, key):
    client = make_app().test_client()
    assert finish(client, hub, key, start(client)[0]).headers["Location"] == "/"
    assert finish(client, hub, key, start(client, "https://evil.test/")[0]).headers["Location"] == "/"
    assert finish(client, hub, key, start(client, "//evil.test")[0]).headers["Location"] == "/"
    assert finish(client, hub, key, start(client, "/" + "a" * 600)[0]).headers["Location"] == "/"
    assert finish(client, hub, key, start(client, "/x")[0], vip=True).headers["Location"] == "/vip"

    client = make_app(default_return_to="/dashboard", store_id_token=True).test_client()
    assert finish(client, hub, key, start(client)[0]).headers["Location"] == "/dashboard"
    with client.session_transaction() as stored:
        assert stored["hub_sso_id_token"] == hub.id_token


@pytest.mark.parametrize("claims,message", [
    ({"nonce": "wrong"}, "허브 로그인에 실패했습니다. 잠시 후 다시 시도해 주세요."),
    ({"exp": NOW - 100}, "허브 로그인에 실패했습니다. 잠시 후 다시 시도해 주세요."),
    ({"account_id": "999"}, "로그인할 수 없는 계정입니다."),
    ({"account_id": "2"}, "로그인할 수 없는 계정입니다."),
    ({"account_id": ...}, "이 서비스에 연결된 계정이 없습니다. 위카 허브의 서비스 바로가기에서 계정을 연결하거나 허브 관리자에게 문의해 주세요."),
], ids=str)
def test_failures_go_back_to_login_with_message(make_app, hub, key, claims, message):
    client = make_app().test_client()
    response = finish(client, hub, key, start(client)[0], **claims)
    assert response.status_code == 302 and response.headers["Location"] == "/login"
    assert client.get("/whoami").get_data(as_text=True) == "-"
    assert "<p>" + message + "</p>" in client.get("/login").get_data(as_text=True)
    assert "<p>" not in client.get("/login").get_data(as_text=True)  # 한 번만 보인다


def test_error_message_does_not_touch_flask_flash_queue(make_app, hub, key):
    app = make_app()

    @app.route("/flash")
    def add_flash():
        flash("앱의 다른 안내")
        return "ok"

    @app.route("/flashes")
    def flashes():
        return json.dumps(get_flashed_messages(), ensure_ascii=False)

    client = app.test_client()
    client.get("/flash")
    finish(client, hub, key, start(client)[0], nonce="wrong")
    assert "허브 로그인에 실패했습니다" in client.get("/login").get_data(as_text=True)
    assert client.get("/flashes").get_data(as_text=True) == '["앱의 다른 안내"]'


def test_state_mismatch_hub_error_and_unreachable_hub(make_app, hub, key):
    client = make_app().test_client()
    start(client)
    response = client.get("/sso/hub/callback?code=c&state=forged")
    assert response.headers["Location"] == "/login"
    assert "로그인 요청이 만료되었거나 올바르지 않습니다" in client.get("/login").get_data(as_text=True)
    assert hub.calls("/token") == []

    other = make_app().test_client()  # 세션(쿠키)이 다른 브라우저
    query, _ = start(client)
    assert finish(other, hub, key, query).headers["Location"] == "/login"

    query, _ = start(client)
    response = client.get("/sso/hub/callback?error=access_denied&state=" + query["state"])
    assert response.headers["Location"] == "/login"
    assert "허브에서 로그인이 거부되었습니다." in client.get("/login").get_data(as_text=True)

    app = make_app()
    hub.discovery = {"issuer": "https://other.test"}
    response = app.test_client().get("/sso/hub")
    assert response.headers["Location"] == "/login"


def signed(body, timestamp=NOW, secret=LINK_SECRET, client_id=CLIENT_ID):
    return {
        "Content-Type": "application/json",
        "X-Hub-Client-Id": client_id,
        "X-Hub-Timestamp": str(timestamp),
        "X-Hub-Signature": sign(secret, str(timestamp), body),
    }


def verify_body(login_id="hong", password="pw-1", nonce="nonce-0123456789abcdef", timestamp=NOW):
    return json.dumps({"login_id": login_id, "password": password, "hub_sub": "5", "hub_email": None,
                       "timestamp": timestamp, "nonce": nonce}).encode()


def test_verify_account(make_app):
    client = make_app().test_client()

    body = verify_body()
    response = client.post("/sso/hub/verify-account", data=body, headers=signed(body))
    assert response.status_code == 200
    assert response.get_data(as_text=True) == '{"ok":true,"account_id":"1024","display":"홍길동","login_id":"hong"}'
    assert response.headers["Content-Type"] == "application/json; charset=utf-8"
    assert response.headers["Cache-Control"] == "no-store"
    assert "Set-Cookie" not in response.headers
    assert client.get("/whoami").get_data(as_text=True) == "-"

    response = client.post("/sso/hub/verify-account", data=body, headers=signed(body))
    assert (response.status_code, response.get_json()) == (401, {"ok": False, "error": "replayed_request"})

    body = verify_body(password="wrong", nonce="nonce-aaaaaaaaaaaaaaaa")
    response = client.post("/sso/hub/verify-account", data=body, headers=signed(body))
    assert (response.status_code, response.get_json()) == (200, {"ok": False, "reason": "invalid_credentials"})

    body = verify_body("kim", "pw-2", nonce="nonce-bbbbbbbbbbbbbbbb")
    response = client.post("/sso/hub/verify-account", data=body, headers=signed(body))
    assert (response.status_code, response.get_json()) == (200, {"ok": False, "reason": "inactive"})

    body = verify_body(nonce="nonce-cccccccccccccccc")
    for headers in ({}, signed(body, secret="x" * 40), signed(body, client_id="other")):
        response = client.post("/sso/hub/verify-account", data=body, headers=headers)
        assert (response.status_code, response.get_json()) == (401, {"ok": False, "error": "invalid_signature"})

    body = verify_body(nonce="nonce-dddddddddddddddd", timestamp=NOW - 301)
    response = client.post("/sso/hub/verify-account", data=body, headers=signed(body, NOW - 301))
    assert (response.status_code, response.get_json()) == (401, {"ok": False, "error": "stale_request"})

    assert client.get("/sso/hub/verify-account").status_code == 405


@pytest.mark.parametrize("missing", ["HUB_SSO_ISSUER", "HUB_SSO_CLIENT_ID", "HUB_SSO_CLIENT_SECRET", "HUB_SSO_REDIRECT_URI", "all"])
def test_disabled_without_required_settings(make_app, missing):
    settings = {} if missing == "all" else {name: value for name, value in SETTINGS.items() if name != missing}
    app = make_app(settings)
    client = app.test_client()

    assert app.hub_state.enabled is False and app.hub_state.verify_enabled is False
    assert client.get("/sso/hub").status_code == 404
    assert client.get("/sso/hub/callback?code=c&state=s").status_code == 404
    body = verify_body()
    assert client.post("/sso/hub/verify-account", data=body, headers=signed(body)).status_code == 404
    assert client.get("/login").get_data(as_text=True) == ""


def test_verify_account_alone_is_off_without_link_secret(make_app):
    for value in (None, "too-short"):
        settings = {name: item for name, item in SETTINGS.items() if name != "HUB_SSO_LINK_VERIFY_SECRET"}
        if value:
            settings["HUB_SSO_LINK_VERIFY_SECRET"] = value
        app = make_app(settings)
        client = app.test_client()
        assert app.hub_state.enabled is True and app.hub_state.verify_enabled is False
        assert client.get("/sso/hub").status_code == 302
        body = verify_body()
        assert client.post("/sso/hub/verify-account", data=body, headers=signed(body)).status_code == 404


def test_settings_fall_back_to_environment_and_bad_settings_disable(make_app, monkeypatch):
    for name, value in SETTINGS.items():
        monkeypatch.setenv(name, value)
    app = make_app({})
    assert app.hub_state.enabled is True and app.hub_state.verify_enabled is True

    app = make_app(dict(SETTINGS, HUB_SSO_ISSUER="http://hub.test/sso"))  # https 아님
    assert app.hub_state.enabled is False
    assert app.test_client().get("/sso/hub").status_code == 404

    app = make_app(with_handlers=False)
    assert app.hub_state.enabled is False
