import base64
import hashlib
import hmac
import json
from urllib.parse import parse_qs, parse_qsl, urlsplit

import pytest

from conftest import CLIENT_ID, CLIENT_SECRET, ISSUER, NOW, REDIRECT_URI, SigningKey, b64url, id_claims
from wecar_hub_sso import (
    ConfigurationError,
    HttpRequestError,
    HubError,
    HubSsoClient,
    InvalidCallbackError,
    InvalidIdTokenError,
    InvalidStateError,
    MissingAccountIdError,
    TokenRequestError,
    safe_return_to,
)


def begin(client, return_to=None):
    url = client.authorization_url(return_to)
    return dict(parse_qsl(urlsplit(url).query)), url


def login(client, hub, key, return_to=None, header=None, **claims):
    query, _ = begin(client, return_to)
    claims.setdefault("nonce", query["nonce"])
    hub.id_token = key.sign(id_claims(**claims), header)
    return client.handle_callback({"code": "c", "state": query["state"]})


def test_authorization_url_contains_pkce_state_nonce_and_scope(make_client, session_data):
    client = make_client()
    query, url = begin(client, "/admin/x?y=1")

    assert url.startswith(ISSUER + "/authorize?")
    assert query["response_type"] == "code"
    assert query["client_id"] == CLIENT_ID
    assert query["redirect_uri"] == REDIRECT_URI
    assert query["scope"] == "openid profile email"
    assert query["code_challenge_method"] == "S256"
    assert "scope=openid%20profile%20email" in url
    assert "redirect_uri=https%3A%2F%2Fapp.test%2Fsso%2Fhub%2Fcallback" in url

    stored = session_data["_hub_sso"]["pending"][query["state"]]
    assert stored["nonce"] == query["nonce"]
    assert stored["return_to"] == "/admin/x?y=1"
    assert len(query["state"]) == 43 and len(query["nonce"]) == 43 and len(stored["code_verifier"]) == 64
    assert query["code_challenge"] == b64url(hashlib.sha256(stored["code_verifier"].encode()).digest())
    assert CLIENT_SECRET not in url


def test_successful_callback_returns_hub_user_with_account_id(make_client, hub, key, session_data):
    client = make_client()
    query, _ = begin(client, "/admin")
    verifier = session_data["_hub_sso"]["pending"][query["state"]]["code_verifier"]
    hub.id_token = key.sign(id_claims(nonce=query["nonce"]))

    user = client.handle_callback({"code": "the-code", "state": query["state"]})

    assert user.account_id == "1024"
    assert user.subject == "7"
    assert user.name == "홍길동"
    assert user.email == "hong@wecar.test"
    assert user.email_verified is True
    assert user.return_to == "/admin"
    assert user.id_token == hub.id_token
    assert "_hub_sso" not in session_data

    method, url, headers, body = hub.calls("/token")[0]
    form = dict(parse_qsl(body))
    assert method == "POST"
    assert form == {
        "grant_type": "authorization_code",
        "code": "the-code",
        "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier,
    }
    assert headers["Authorization"] == "Basic " + base64.b64encode((CLIENT_ID + ":" + CLIENT_SECRET).encode()).decode()
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"


def test_numeric_account_id_is_returned_as_string_and_array_audience_is_accepted(make_client, hub, key):
    user = login(make_client(), hub, key, account_id=55, aud=["other", CLIENT_ID], azp=CLIENT_ID)
    assert user.account_id == "55"


def test_client_secret_post_and_public_client_send_credentials_in_body(make_client, hub, key):
    login(make_client(token_auth_method="client_secret_post"), hub, key)
    _, _, headers, body = hub.calls("/token")[-1]
    form = dict(parse_qsl(body))
    assert "Authorization" not in headers
    assert form["client_id"] == CLIENT_ID and form["client_secret"] == CLIENT_SECRET

    login(make_client(client_secret=None), hub, key)
    _, _, headers, body = hub.calls("/token")[-1]
    form = dict(parse_qsl(body))
    assert "Authorization" not in headers
    assert form["client_id"] == CLIENT_ID and "client_secret" not in form


def test_state_mismatch_is_rejected_without_calling_token_endpoint(make_client, hub):
    client = make_client()
    begin(client)
    with pytest.raises(InvalidStateError):
        client.handle_callback({"code": "c", "state": "not-the-state"})
    assert hub.calls("/token") == []


def test_missing_state_is_rejected(make_client):
    client = make_client()
    begin(client)
    with pytest.raises(InvalidStateError):
        client.handle_callback({"code": "c"})


def test_state_can_be_used_only_once(make_client, hub, key):
    client = make_client()
    query, _ = begin(client)
    hub.id_token = key.sign(id_claims(nonce=query["nonce"]))
    client.handle_callback({"code": "c", "state": query["state"]})
    with pytest.raises(InvalidStateError):
        client.handle_callback({"code": "c", "state": query["state"]})


def test_expired_login_request_is_rejected(make_client, hub, key, clock):
    client = make_client()
    query, _ = begin(client)
    hub.id_token = key.sign(id_claims(nonce=query["nonce"]))
    clock.now = NOW + 601
    with pytest.raises(InvalidStateError):
        client.handle_callback({"code": "c", "state": query["state"]})
    assert hub.calls("/token") == []


def test_two_tabs_can_log_in_independently_and_pending_is_capped(make_client, hub, key, session_data):
    client = make_client()
    first, _ = begin(client, "/a")
    second, _ = begin(client, "/b")

    hub.id_token = key.sign(id_claims(nonce=second["nonce"]))
    assert client.handle_callback({"code": "c", "state": second["state"]}).return_to == "/b"
    hub.id_token = key.sign(id_claims(nonce=first["nonce"]))
    assert client.handle_callback({"code": "c", "state": first["state"]}).return_to == "/a"

    oldest, _ = begin(client)
    for _ in range(5):
        begin(client)
    pending = session_data["_hub_sso"]["pending"]
    assert len(pending) == 5 and oldest["state"] not in pending


def test_missing_code_is_rejected(make_client):
    client = make_client()
    query, _ = begin(client)
    with pytest.raises(InvalidCallbackError):
        client.handle_callback({"state": query["state"]})


def test_error_callback_raises_hub_error_and_consumes_state(make_client, session_data):
    client = make_client()
    query, _ = begin(client)
    with pytest.raises(HubError) as caught:
        client.handle_callback({"error": "access_denied", "error_description": "no", "state": query["state"]})
    assert caught.value.error == "access_denied"
    assert caught.value.user_message() == "허브에서 로그인이 거부되었습니다."
    assert "_hub_sso" not in session_data


def test_token_endpoint_error_is_reported(make_client, hub):
    client = make_client()
    query, _ = begin(client)
    hub.token_status = 400
    hub.token_body = json.dumps({"error": "invalid_grant", "error_description": "bad code"})
    with pytest.raises(TokenRequestError) as caught:
        client.handle_callback({"code": "c", "state": query["state"]})
    assert caught.value.status_code == 400 and caught.value.error == "invalid_grant"
    assert CLIENT_SECRET not in str(caught.value)

    query, _ = begin(client)
    hub.token_status = 200
    hub.token_body = json.dumps({"access_token": "at"})
    with pytest.raises(TokenRequestError):
        client.handle_callback({"code": "c", "state": query["state"]})


@pytest.mark.parametrize(
    "claims",
    [
        {"nonce": "another-nonce"},
        {"nonce": ...},
        {"exp": NOW - 61},
        {"iat": NOW + 61},
        {"nbf": NOW + 61},
        {"aud": "other-client"},
        {"aud": ["a", "b"]},
        {"azp": "other-client"},
        {"iss": "https://evil.test/sso"},
        {"iss": ISSUER + "/"},
        {"sub": ...},
        {"sub": 7},
        {"exp": ...},
        {"exp": "soon"},
        {"exp": True},
        {"iat": ...},
    ],
    ids=str,
)
def test_bad_claims_are_rejected(make_client, hub, key, claims):
    with pytest.raises(InvalidIdTokenError):
        login(make_client(), hub, key, **claims)


def test_clock_skew_within_leeway_is_accepted(make_client, hub, key):
    assert login(make_client(), hub, key, exp=NOW - 60, iat=NOW + 60, nbf=NOW + 60.5).account_id == "1024"


def test_alg_none_is_rejected(make_client, hub, key):
    client = make_client()
    query, _ = begin(client)
    head = b64url(json.dumps({"alg": "none", "kid": "key-1"}).encode())
    body = b64url(json.dumps(id_claims(nonce=query["nonce"])).encode())
    for token in (head + "." + body + ".", head + "." + body + ".AAAA"):
        hub.id_token = token
        with pytest.raises(InvalidIdTokenError):
            client.handle_callback({"code": "c", "state": query["state"]})
        query, _ = begin(client)
        body = b64url(json.dumps(id_claims(nonce=query["nonce"])).encode())


def test_hs256_signed_with_public_key_is_rejected(make_client, hub, key):
    from cryptography.hazmat.primitives import serialization

    client = make_client()
    query, _ = begin(client)
    pem = key.private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    signing_input = (
        b64url(json.dumps({"alg": "HS256", "kid": "key-1"}).encode())
        + "."
        + b64url(json.dumps(id_claims(nonce=query["nonce"])).encode())
    )
    hub.id_token = signing_input + "." + b64url(hmac.new(pem, signing_input.encode(), hashlib.sha256).digest())
    with pytest.raises(InvalidIdTokenError):
        client.handle_callback({"code": "c", "state": query["state"]})


def test_tampered_payload_fails_signature_check(make_client, hub, key):
    client = make_client()
    query, _ = begin(client)
    head, _, signature = key.sign(id_claims(nonce=query["nonce"])).split(".")
    forged = b64url(json.dumps(id_claims(nonce=query["nonce"], account_id="1")).encode())
    hub.id_token = head + "." + forged + "." + signature
    with pytest.raises(InvalidIdTokenError, match="서명"):
        client.handle_callback({"code": "c", "state": query["state"]})


def test_token_signed_with_another_key_is_rejected(make_client, hub, other_key):
    # 다른 키로 서명하고 kid 만 허브의 키 이름을 붙인 토큰
    with pytest.raises(InvalidIdTokenError, match="서명"):
        login(make_client(), hub, other_key, header={"kid": "key-1"})


def test_unknown_kid_refetches_jwks_once(make_client, hub, key, other_key):
    client = make_client()
    login(client, hub, key)
    assert len(hub.calls("/jwks")) == 1

    hub.keys = [key.jwk, other_key.jwk]  # 허브가 키를 교체
    assert login(client, hub, other_key).account_id == "1024"
    assert len(hub.calls("/jwks")) == 2

    login(client, hub, other_key)
    assert len(hub.calls("/jwks")) == 2  # 캐시 사용
    assert len(hub.calls("/openid-configuration")) == 1


def test_kid_still_unknown_after_refetch_is_rejected(make_client, hub, other_key):
    with pytest.raises(InvalidIdTokenError, match="kid"):
        login(make_client(), hub, other_key)
    assert len(hub.calls("/jwks")) == 2


def test_token_without_kid_needs_exactly_one_key(make_client, hub, key, other_key):
    assert login(make_client(), hub, key, header={"kid": None}).account_id == "1024"
    hub.keys = [key.jwk, other_key.jwk]
    with pytest.raises(InvalidIdTokenError):
        login(make_client(), hub, key, header={"kid": None})


def test_short_rsa_key_is_rejected(make_client, hub):
    short = SigningKey("short", bits=1024)
    hub.keys = [short.jwk]
    with pytest.raises(InvalidIdTokenError, match="짧"):
        login(make_client(), hub, short)


def test_malformed_tokens_are_rejected(make_client, hub):
    client = make_client()
    for token in ("abc", "a.b", "a.b.c.d", "!!.!!.!!", b64url(b"[1]") + "." + b64url(b"{}") + ".AAAA"):
        query, _ = begin(client)
        hub.id_token = token
        with pytest.raises(InvalidIdTokenError):
            client.handle_callback({"code": "c", "state": query["state"]})


@pytest.mark.parametrize("account_id", [..., "", "  ", None, True, 1.5, ["1"]], ids=str)
def test_missing_account_id_is_rejected(make_client, hub, key, account_id):
    with pytest.raises(MissingAccountIdError) as caught:
        login(make_client(), hub, key, account_id=account_id)
    assert caught.value.subject == "7"


REJECTED_RETURN_TO = [
    "//evil.test/x", "/\\evil.test", "/\\/evil.test", "https://evil.test/", "http:/evil.test", "javascript:alert(1)",
    "evil.test", "", " /x", "/x\r\nLocation: https://evil.test", "/x\\y", "/\tevil", "/x y", "/" + "a" * 2000,
]
ACCEPTED_RETURN_TO = ["/", "/admin", "/admin/deals?page=2&q=%2F%2Fx", "/a#b", "/보고서?주=1", "/" + "a" * 1999]


def test_return_to_only_accepts_same_site_relative_paths(make_client, hub, key):
    for value in REJECTED_RETURN_TO + [None, 5]:
        assert safe_return_to(value) is None, value
    for value in ACCEPTED_RETURN_TO:
        assert safe_return_to(value) == value

    user = login(make_client(default_return_to="/home"), hub, key, return_to="//evil.test/steal")
    assert user.return_to == "/home"
    assert login(make_client(), hub, key, return_to="https://evil.test/").return_to is None


def test_logout_url_includes_hint_client_redirect_and_state(make_client):
    client = make_client(post_logout_redirect_uri="https://app.test/bye")
    url = client.logout_url("the.id.token", "s1")
    assert url.startswith(ISSUER + "/logout?")
    assert parse_qs(urlsplit(url).query) == {
        "client_id": [CLIENT_ID],
        "id_token_hint": ["the.id.token"],
        "post_logout_redirect_uri": ["https://app.test/bye"],
        "state": ["s1"],
    }


def test_http_issuer_requires_explicit_option(make_client, hub):
    with pytest.raises(ConfigurationError):
        make_client(issuer="http://localhost:8230/sso")

    hub.discovery = {name: value.replace(ISSUER, "http://localhost:8230/sso") for name, value in hub.discovery.items()}
    client = make_client(issuer="http://localhost:8230/sso/", allow_insecure_http=True)
    assert client.issuer == "http://localhost:8230/sso"


def test_http_endpoint_in_https_discovery_is_rejected(make_client, hub):
    hub.discovery["token_endpoint"] = "http://hub.test/sso/token"
    with pytest.raises(ConfigurationError):
        make_client().authorization_url()


def test_discovery_with_different_issuer_or_missing_endpoint_is_rejected(make_client, hub):
    hub.discovery["issuer"] = "https://evil.test/sso"
    with pytest.raises(ConfigurationError):
        make_client().authorization_url()

    hub.discovery["issuer"] = ISSUER
    del hub.discovery["jwks_uri"]
    with pytest.raises(HttpRequestError):
        make_client().authorization_url()


def test_required_options_are_checked(make_client):
    for name in ("issuer", "client_id", "redirect_uri"):
        with pytest.raises(ConfigurationError):
            make_client(**{name: ""})
    with pytest.raises(ConfigurationError):
        make_client(redirect_uri="not a url")
    with pytest.raises(ConfigurationError):
        make_client(token_auth_method="private_key_jwt")
    with pytest.raises(ConfigurationError):
        make_client(clock_skew=601)
    assert make_client(scopes="profile  custom").scopes == ["openid", "profile", "custom"]


def test_default_http_client_reports_connection_failure_without_secrets():
    client = HubSsoClient(
        issuer="https://127.0.0.1:9/sso", client_id=CLIENT_ID, client_secret=CLIENT_SECRET,
        redirect_uri=REDIRECT_URI, http_timeout=1,
    )
    with pytest.raises(HttpRequestError) as caught:
        client.authorization_url()
    assert CLIENT_SECRET not in str(caught.value)
