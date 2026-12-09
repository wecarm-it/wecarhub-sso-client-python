import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from wecar_hub_sso import HttpClient, HttpResponse, HubSsoClient, MappingStateStore

ISSUER = "https://hub.test/sso"
CLIENT_ID = "client-1"
CLIENT_SECRET = "secret-abc"
REDIRECT_URI = "https://app.test/sso/hub/callback"
NOW = 1700000000


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64(value: int) -> str:
    return b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class SigningKey:
    def __init__(self, kid: str, bits: int = 2048) -> None:
        self.kid = kid
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=bits)

    @property
    def jwk(self) -> dict:
        numbers = self.private.public_key().public_numbers()
        return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid, "n": _int_b64(numbers.n), "e": _int_b64(numbers.e)}

    def sign(self, claims: dict, header: dict = None) -> str:
        head = {"typ": "JWT", "alg": "RS256", "kid": self.kid}
        head.update(header or {})
        head = {name: value for name, value in head.items() if value is not None}
        signing_input = b64url(json.dumps(head).encode()) + "." + b64url(json.dumps(claims).encode())
        signature = self.private.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return signing_input + "." + b64url(signature)


@pytest.fixture(scope="session")
def key():
    return SigningKey("key-1")


@pytest.fixture(scope="session")
def other_key():
    return SigningKey("key-2")


class FakeHub(HttpClient):
    """가짜 허브: discovery·JWKS·토큰 응답을 돌려주고 받은 요청을 기록한다."""

    def __init__(self, key) -> None:
        self.keys = [key.jwk]
        self.requests = []
        self.id_token = None
        self.token_status = 200
        self.token_body = None
        self.discovery = {
            "issuer": ISSUER,
            "authorization_endpoint": ISSUER + "/authorize",
            "token_endpoint": ISSUER + "/token",
            "jwks_uri": ISSUER + "/jwks",
            "end_session_endpoint": ISSUER + "/logout",
        }

    def request(self, method, url, headers=None, body=None):
        self.requests.append((method, url, dict(headers or {}), body))
        if url == ISSUER + "/.well-known/openid-configuration":
            return HttpResponse(200, json.dumps(self.discovery))
        if url == self.discovery.get("jwks_uri"):
            return HttpResponse(200, json.dumps({"keys": self.keys}))
        if url == self.discovery.get("token_endpoint"):
            if self.token_body is not None:
                return HttpResponse(self.token_status, self.token_body)
            return HttpResponse(self.token_status, json.dumps({"token_type": "Bearer", "access_token": "at", "id_token": self.id_token}))
        return HttpResponse(404, "{}")

    def calls(self, url_suffix):
        return [item for item in self.requests if item[1].endswith(url_suffix)]


@pytest.fixture
def hub(key):
    return FakeHub(key)


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def session_data():
    return {}


@pytest.fixture
def make_client(hub, clock, session_data):
    def make(**overrides):
        options = dict(
            issuer=ISSUER,
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            redirect_uri=REDIRECT_URI,
            state_store=MappingStateStore(session_data),
            http=hub,
            clock=clock,
        )
        options.update(overrides)
        return HubSsoClient(**options)

    return make


def id_claims(**overrides):
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "7",
        "iat": NOW - 5,
        "exp": NOW + 300,
        "account_id": "1024",
        "name": "홍길동",
        "email": "hong@wecar.test",
        "email_verified": True,
    }
    claims.update(overrides)
    return {name: value for name, value in claims.items() if value is not ...}
