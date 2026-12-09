import json
import threading

import pytest

from wecar_hub_sso import (
    AccountVerifyEndpoint,
    ConfigurationError,
    FileNonceStore,
    HubVerifyResult,
    MemoryNonceStore,
    sign,
)

SECRET = "link-verify-secret-0123456789abcdef0123456789"
CLIENT_ID = "client-1"
NOW = 1700000000


def make_request(override=None, secret=SECRET, timestamp=NOW, nonce="nonce-0123456789abcdef"):
    payload = {
        "login_id": "hong",
        "password": "pw-secret-1",
        "hub_sub": "5",
        "hub_email": "hong@wecar.test",
        "timestamp": timestamp,
        "nonce": nonce,
    }
    payload.update(override or {})
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return body, headers_for(body, secret, timestamp)


def headers_for(body, secret=SECRET, timestamp=NOW):
    return {
        "X-Hub-Client-Id": CLIENT_ID,
        "X-Hub-Timestamp": str(timestamp),
        "X-Hub-Signature": sign(secret, str(timestamp), body),
    }


def never_called(*args):
    raise AssertionError("확인 함수가 불리면 안 됩니다.")


@pytest.fixture
def logs():
    return []


@pytest.fixture
def endpoint(logs):
    def make(now=NOW, nonce_store=..., **options):
        return AccountVerifyEndpoint(
            SECRET,
            client_id=options.pop("client_id", CLIENT_ID),
            nonce_store=MemoryNonceStore() if nonce_store is ... else nonce_store,
            logger=lambda event, context, exception=None: logs.append((event, context)),
            clock=lambda: now,
            **options,
        )

    return make


def assert_rejected(response, status, error):
    assert response.status == status
    assert response.data == {"ok": False, "error": error}


def test_sign_matches_documented_formula():
    import hashlib
    import hmac

    body = b'{"a":1}'
    expected = "sha256=" + hmac.new(SECRET.encode(), b"1700000000." + body, hashlib.sha256).hexdigest()
    assert sign(SECRET, "1700000000", body) == expected
    assert sign("  " + SECRET + "\n", "1700000000", body) == expected


def test_valid_request_calls_verifier_and_returns_account_id(endpoint):
    seen = []
    body, headers = make_request()

    def verifier(login_id, password, hub):
        seen.append((login_id, password, hub))
        return HubVerifyResult.success(" 1024 ", "홍길동")

    response = endpoint().handle(body, headers, verifier)

    assert response.status == 200
    assert response.data == {"ok": True, "account_id": "1024", "display": "홍길동"}
    assert response.body == '{"ok":true,"account_id":"1024","display":"홍길동"}'
    assert seen == [("hong", "pw-secret-1", {"sub": "5", "email": "hong@wecar.test", "client_id": CLIENT_ID})]
    assert response.headers == {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"}
    assert "pw-secret-1" not in response.body


def test_string_and_none_results_are_accepted(endpoint):
    body, headers = make_request()
    assert endpoint().handle(body, headers, lambda *a: "77").data == {"ok": True, "account_id": "77"}
    assert endpoint().handle(body, headers, lambda *a: None).data == {"ok": False, "reason": "invalid_credentials"}
    assert endpoint().handle(body, headers, lambda *a: None).body == '{"ok":false,"reason":"invalid_credentials"}'


@pytest.mark.parametrize("method,reason", [
    ("invalid_credentials", "invalid_credentials"), ("not_allowed", "not_allowed"), ("inactive", "inactive"), ("locked", "locked"),
])
def test_failure_reasons_are_returned_with_http_200(endpoint, method, reason):
    body, headers = make_request()
    response = endpoint().handle(body, headers, lambda *a: getattr(HubVerifyResult, method)())
    assert response.status == 200
    assert response.data == {"ok": False, "reason": reason}
    assert HubVerifyResult.failure(reason).to_dict() == response.data


def test_tampered_body_timestamp_and_other_key_are_rejected(endpoint):
    body, headers = make_request()
    assert_rejected(endpoint().handle(body.replace(b'"hong"', b'"kim"'), headers, never_called), 401, "invalid_signature")

    shifted = dict(headers, **{"X-Hub-Timestamp": str(NOW + 1)})
    assert_rejected(endpoint().handle(body, shifted, never_called), 401, "invalid_signature")

    body, headers = make_request(secret="another-secret-0123456789abcdef0123456789")
    assert_rejected(endpoint().handle(body, headers, never_called), 401, "invalid_signature")


def test_missing_or_malformed_signature_headers_are_rejected(endpoint, logs):
    body, headers = make_request()

    for name in ("X-Hub-Signature", "X-Hub-Timestamp"):
        missing = dict(headers)
        del missing[name]
        assert_rejected(endpoint().handle(body, missing, never_called), 401, "invalid_signature")

    assert_rejected(endpoint().handle(body, {}, never_called), 401, "invalid_signature")

    for timestamp in ("abc", "-1", "1.5", "1" * 13, "１７"):
        bad = dict(headers, **{"X-Hub-Timestamp": timestamp})
        assert_rejected(endpoint().handle(body, bad, never_called), 401, "invalid_signature")

    for signature in ("sha256=", "deadbeef", headers["X-Hub-Signature"].upper(), headers["X-Hub-Signature"][7:], "sha256=é"):
        bad = dict(headers, **{"X-Hub-Signature": signature})
        assert_rejected(endpoint().handle(body, bad, never_called), 401, "invalid_signature")

    assert all("pw-secret-1" not in json.dumps(item, ensure_ascii=False) for item in logs)


def test_other_client_id_is_rejected_unless_not_configured(endpoint):
    body, headers = make_request()
    other = dict(headers, **{"X-Hub-Client-Id": "client-2"})
    assert_rejected(endpoint().handle(body, other, never_called), 401, "invalid_signature")
    del other["X-Hub-Client-Id"]
    assert_rejected(endpoint().handle(body, other, never_called), 401, "invalid_signature")
    assert endpoint(client_id=None).handle(body, other, lambda *a: "1").status == 200


def test_timestamp_outside_tolerance_is_rejected(endpoint):
    for offset, ok in ((-300, True), (300, True), (-301, False), (301, False)):
        body, headers = make_request(timestamp=NOW + offset)
        response = endpoint().handle(body, headers, lambda *a: "1")
        if ok:
            assert response.status == 200
        else:
            assert_rejected(response, 401, "stale_request")

    body, headers = make_request(timestamp=NOW - 40)
    assert_rejected(endpoint(tolerance=30).handle(body, headers, never_called), 401, "stale_request")


def test_nonce_cannot_be_reused(endpoint):
    target = endpoint()
    body, headers = make_request()
    assert target.handle(body, headers, lambda *a: "1").status == 200
    assert_rejected(target.handle(body, headers, never_called), 401, "replayed_request")

    # 틀린 비밀번호 요청의 nonce 도 다시 쓸 수 없다
    body, headers = make_request(nonce="nonce-fedcba9876543210")
    assert target.handle(body, headers, lambda *a: None).data == {"ok": False, "reason": "invalid_credentials"}
    assert_rejected(target.handle(body, headers, never_called), 401, "replayed_request")


def test_without_nonce_store_only_timestamp_is_checked(endpoint):
    target = endpoint(nonce_store=None)
    body, headers = make_request()
    assert target.handle(body, headers, lambda *a: "1").status == 200
    assert target.handle(body, headers, lambda *a: "1").status == 200


@pytest.mark.parametrize("override", [
    "login_id=hong",
    "[1,2]",
    '"text"',
    b"\xff\xfe".decode("latin-1"),
    {"password": None},
    {"login_id": ""},
    {"login_id": 123},
    {"login_id": "a" * 256},
    {"password": "a" * 1025},
    {"hub_sub": "1" * 65},
    {"hub_sub": None},
    {"nonce": "abc"},
    {"nonce": "nonce with spaces 0123456789"},
    {"nonce": "n" * 129},
    {"timestamp": NOW - 1},
    {"timestamp": str(NOW)},
    {"timestamp": float(NOW) + 0.5},
    {"timestamp": True},
    {"timestamp": None},
    {"hub_email": 5},
    {"hub_email": "a" * 256},
], ids=lambda value: str(value)[:30])
def test_malformed_payloads_are_rejected_with_400(endpoint, override):
    if isinstance(override, str):
        body = override.encode("latin-1")
        headers = headers_for(body)
    else:
        body, headers = make_request(override)
    assert_rejected(endpoint().handle(body, headers, never_called), 400, "invalid_request")


def test_other_malformed_bodies(endpoint):
    huge = b"a" * 16385
    assert_rejected(endpoint().handle(huge, headers_for(huge), never_called), 400, "invalid_request")

    deep = b"[" * 16000
    assert_rejected(endpoint().handle(deep, headers_for(deep), never_called), 400, "invalid_request")

    lone = make_request()[0].replace(b"pw-secret-1", b"\\ud800")
    assert_rejected(endpoint().handle(lone, headers_for(lone), never_called), 400, "invalid_request")

    body, headers = make_request({"hub_email": None})
    assert endpoint().handle(body, headers, lambda login_id, password, hub: "1" if hub["email"] is None else None).status == 200


def test_verifier_exception_is_500_and_logged_without_password(endpoint, logs):
    body, headers = make_request()

    def broken(login_id, password, hub):
        raise RuntimeError("DB down while checking " + password)

    response = endpoint().handle(body, headers, broken)
    assert response.status == 500
    assert response.data == {"ok": False, "error": "server_error"}
    assert logs[-1][0] == "exception" and logs[-1][1]["exception"] == "RuntimeError"
    assert "pw-secret-1" not in json.dumps(logs, ensure_ascii=False) + response.body


def test_default_logger_does_not_log_password(caplog):
    body, headers = make_request()
    target = AccountVerifyEndpoint(SECRET, clock=lambda: NOW)

    def broken(login_id, password, hub):
        raise RuntimeError("bad " + password)

    with caplog.at_level("DEBUG"):
        target.handle(body, headers, broken)
        target.handle(body, dict(headers, **{"X-Hub-Signature": "sha256=00"}), never_called)
    assert len(caplog.records) == 2
    assert "pw-secret-1" not in caplog.text


@pytest.mark.parametrize("result", [123, ["1"], "", "a" * 192, "bad\nid", True, {"ok": True}], ids=str)
def test_invalid_verifier_results_are_500(endpoint, result):
    body, headers = make_request()
    response = endpoint().handle(body, headers, lambda *a: result)
    assert response.status == 500
    assert response.data == {"ok": False, "error": "server_error"}


def test_headers_are_case_insensitive_and_wsgi_style_names_are_supported(endpoint):
    body, headers = make_request()
    lowered = {name.lower(): [" " + value + " "] for name, value in headers.items()}
    assert endpoint().handle(body, lowered, lambda *a: "1").status == 200
    underscored = {name.upper().replace("-", "_"): value for name, value in headers.items()}
    assert endpoint().handle(body, underscored, lambda *a: "1").status == 200
    assert endpoint().handle(body.decode(), headers, lambda *a: "1").status == 200


def test_short_secret_and_bad_tolerance_are_configuration_errors():
    for secret in ("", "short", "a" * 31, None):
        with pytest.raises(ConfigurationError):
            AccountVerifyEndpoint(secret)
    for tolerance in (29, 3601):
        with pytest.raises(ConfigurationError):
            AccountVerifyEndpoint(SECRET, tolerance=tolerance)


def test_login_id_is_optional_sanitized_and_emitted_only_when_given():
    assert HubVerifyResult.success("1", "홍길동", "hong").to_dict() == {
        "ok": True, "account_id": "1", "display": "홍길동", "login_id": "hong",
    }
    assert HubVerifyResult.success("1", None, " ho\x00ng\n ").to_dict() == {"ok": True, "account_id": "1", "login_id": "hong"}
    assert HubVerifyResult.success("1", " \t ", "").to_dict() == {"ok": True, "account_id": "1"}
    assert HubVerifyResult.success("1", "가" * 150, "a" * 300).to_dict() == {
        "ok": True, "account_id": "1", "display": "가" * 100, "login_id": "a" * 255,
    }


def test_result_validation():
    for account_id in ("", "   ", "a" * 192, "x\x00y"):
        with pytest.raises(ValueError):
            HubVerifyResult.success(account_id)
    with pytest.raises(ValueError):
        HubVerifyResult.success(1024)
    with pytest.raises(ValueError):
        HubVerifyResult.failure("whatever")
    assert HubVerifyResult.success("가" * 191).is_success


def test_file_nonce_store_is_shared_expires_and_sweeps(tmp_path):
    directory = str(tmp_path / "nonces")
    first, second = FileNonceStore(directory), FileNonceStore(directory)  # 워커 둘

    assert first.claim("hub-verify-nonce:a", 660, NOW) is True
    assert second.claim("hub-verify-nonce:a", 660, NOW + 1) is False
    assert second.claim("hub-verify-nonce:a", 660, NOW + 660) is False
    assert second.claim("hub-verify-nonce:b", 660, NOW) is True
    assert first.claim("hub-verify-nonce:a", 660, NOW + 661) is True  # 만료 뒤에는 다시 받는다

    # 만료된 파일은 청소된다
    third = FileNonceStore(directory)
    assert third.claim("hub-verify-nonce:c", 10, NOW + 5000) is True
    assert len(list((tmp_path / "nonces").iterdir())) == 1

    with pytest.raises(ConfigurationError):
        FileNonceStore("")


def test_file_nonce_store_lets_only_one_concurrent_claim_through(tmp_path):
    stores = [FileNonceStore(str(tmp_path)) for _ in range(8)]
    results = []
    barrier = threading.Barrier(len(stores))

    def claim(store):
        barrier.wait()
        results.append(store.claim("hub-verify-nonce:same", 660, NOW))

    threads = [threading.Thread(target=claim, args=(store,)) for store in stores]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sorted(results) == [False] * 7 + [True]


def test_endpoint_with_file_nonce_store(tmp_path):
    body, headers = make_request()
    for index in range(2):
        target = AccountVerifyEndpoint(SECRET, client_id=CLIENT_ID, nonce_store=FileNonceStore(str(tmp_path)), clock=lambda: NOW)
        response = target.handle(body, headers, lambda *a: "1")
        assert (response.status, response.data.get("error")) == ((200, None) if index == 0 else (401, "replayed_request"))
