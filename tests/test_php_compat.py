"""PHP 라이브러리(wecar/hub-sso-client)와 같은 결과를 내는지 교차 확인.

php 와 PHP 라이브러리 소스가 있을 때만 돈다:  HUB_SSO_PHP_LIB=/경로/wecarhub-sso-client pytest tests/test_php_compat.py
"""

import base64
import json
import os
import shutil
import subprocess

import pytest

from conftest import CLIENT_ID, ISSUER, NOW, id_claims
from test_account_verify import SECRET, headers_for, make_request
from test_client import ACCEPTED_RETURN_TO, REJECTED_RETURN_TO
from wecar_hub_sso import AccountVerifyEndpoint, HubVerifyResult, InvalidIdTokenError, MemoryNonceStore, safe_return_to, sign
from wecar_hub_sso.idtoken import IdTokenVerifier

PHP_LIB = os.environ.get("HUB_SSO_PHP_LIB", "")

pytestmark = pytest.mark.skipif(
    shutil.which("php") is None or not os.path.isfile(os.path.join(PHP_LIB, "autoload.php")),
    reason="php 또는 HUB_SSO_PHP_LIB(PHP 라이브러리 경로)가 없음",
)


def php(request):
    script = os.path.join(os.path.dirname(__file__), "php", "compat.php")
    done = subprocess.run(["php", script, PHP_LIB], input=json.dumps(request).encode(), capture_output=True, check=True)
    return json.loads(done.stdout)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_signature_is_identical():
    cases = [
        (SECRET, str(NOW), make_request()[0]),
        (SECRET, "1", b""),
        ("  " + SECRET + " ", str(NOW), '{"login_id":"홍길동","password":"p\\u00e4ss \\" w"}'.encode()),
        ("키-한글-0123456789abcdef0123456789abcdef", "999999999999", bytes(range(256))),
    ]
    result = php({"sign": [{"secret": s, "timestamp": t, "body": b64(body)} for s, t, body in cases]})
    assert result["sign"] == [sign(s, t, body) for s, t, body in cases]


def test_safe_return_to_agrees():
    values = REJECTED_RETURN_TO + ACCEPTED_RETURN_TO + [
        "/a:80", "/a?next=https://x.test/", "/:80", "/a?b#c?d", "/?", "/#", "/a%00b", "/a/../b", "/@x", "/a@b:c",
        "/x?y=//z", "/;a=1", "/a:b", "/a?b=c:d", "/[", "/a]b", "/%", "/+", "/~user", "/a|b", "/a^b", "/a{b}", "/a`b", "/<x>",
        "/a\x7fb", "/\u00e9", "/a\u00a0b", "/a\u2028b", "/a?b=\x00", "/a:", "/a:/b", "/a:80/b", "/a?b=c:80", "/a:1234567",
        "/a:123456", "/a:99999", "/a:0", "/x/y:8/z?q", "/a#b:80", "/a:80?x", "/a:80#x", "/a?x:/", "/a:8:9", "/a:b:80",
        "/?a:80", "/a::80", "/:", "/a:80:", "/1:2/3", "/a:012345/", "/a:65536",
    ]
    result = php({"return_to": [b64(value.encode()) for value in values]})["return_to"]
    ours = [safe_return_to(value) is not None for value in values]
    assert [(value, theirs, mine) for value, theirs, mine in zip(values, result, ours) if theirs != mine] == []
    assert result.count(True) > 20 and result.count(False) > 15


def verifier(login_id, password, hub):
    if (login_id, password) == ("hong", "pw-1"):
        return HubVerifyResult.success("1024", "홍길동", "hong")
    if (login_id, password) == ("kim", "pw-2"):
        return HubVerifyResult.inactive()
    return HubVerifyResult.invalid_credentials()


def test_endpoint_gives_the_same_status_and_body_as_php():
    """같은 요청(파이썬이 서명)을 PHP 엔드포인트와 파이썬 엔드포인트에 넣어 상태 코드·본문이 글자 그대로 같은지."""
    requests = []

    def add(body, headers):
        requests.append({"secret": SECRET, "client_id": CLIENT_ID, "now": NOW, "body": b64(body), "headers": headers})

    add(*make_request({"password": "pw-1"}))
    add(*make_request({"password": "wrong"}))
    add(*make_request({"login_id": "kim", "password": "pw-2"}))
    add(*make_request({"login_id": "없는사람", "password": "pw-1"}))
    add(*make_request({"password": "pw-1"}, secret="another-secret-0123456789abcdef0123456789"))
    add(*make_request({"password": "pw-1"}, timestamp=NOW - 301))
    add(*make_request({"password": "pw-1"}, timestamp=NOW + 300))
    add(*make_request({"nonce": "short"}))
    add(*make_request({"timestamp": NOW + 1}))
    add(*make_request({"timestamp": str(NOW)}))
    add(*make_request({"timestamp": float(NOW)}))
    add(*make_request({"hub_email": 5}))
    add(*make_request({"login_id": "가" * 86}))
    add(*make_request({"login_id": "가" * 85, "password": "pw-1"}))
    body = b"[1,2]"
    add(body, headers_for(body))
    body = b"a" * 16385
    add(body, headers_for(body))
    body, headers = make_request()
    add(body, {name: value for name, value in headers.items() if name != "X-Hub-Signature"})
    add(body, dict(headers, **{"X-Hub-Client-Id": "client-2"}))
    add(body, dict(headers, **{"X-Hub-Timestamp": "abc"}))
    add(body + b" ", headers)

    theirs = php({"handle": requests})["handle"]

    for index, request in enumerate(requests):
        endpoint = AccountVerifyEndpoint(
            SECRET, client_id=CLIENT_ID, nonce_store=MemoryNonceStore(), clock=lambda: NOW, logger=lambda *a: None
        )
        response = endpoint.handle(base64.b64decode(request["body"]), request["headers"], verifier)
        assert {"status": response.status, "body": response.body} == theirs[index], index

    assert [item["status"] for item in theirs].count(200) >= 5


def test_id_token_verdicts_agree(key, other_key):
    nonce = "n-1"
    jwks = {"keys": [key.jwk]}
    good = key.sign(id_claims(nonce=nonce))
    head, payload, signature = good.split(".")
    tokens = [
        good,
        key.sign(id_claims(nonce="other")),
        key.sign(id_claims(nonce=nonce, exp=NOW - 61)),
        key.sign(id_claims(nonce=nonce, exp=NOW - 60)),
        key.sign(id_claims(nonce=nonce, aud="other")),
        key.sign(id_claims(nonce=nonce, aud=["x", CLIENT_ID])),
        key.sign(id_claims(nonce=nonce, iss=ISSUER + "/")),
        key.sign(id_claims(nonce=nonce, azp="other")),
        key.sign(id_claims(nonce=nonce, iat=NOW + 61)),
        key.sign(id_claims(nonce=nonce, exp=NOW + 0.5)),
        key.sign(id_claims(nonce=nonce, sub=7)),
        other_key.sign(id_claims(nonce=nonce), {"kid": "key-1"}),
        other_key.sign(id_claims(nonce=nonce)),
        key.sign(id_claims(nonce=nonce), {"kid": None}),
        head + "." + payload + "." + signature[:-4] + "AAAA",
        head + "." + payload + ".",
    ]
    cases = [{"issuer": ISSUER, "client_id": CLIENT_ID, "token": token, "jwks": jwks, "nonce": nonce, "now": NOW} for token in tokens]
    theirs = php({"id_token": cases})["id_token"]

    ours = []
    for token in tokens:
        try:
            IdTokenVerifier(ISSUER, CLIENT_ID, 60).verify(token, lambda force: jwks, nonce, NOW)
            ours.append(True)
        except InvalidIdTokenError:
            ours.append(False)

    assert ours == theirs
    assert theirs[0] is True and theirs.count(True) == 5
