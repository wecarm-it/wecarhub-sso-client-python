"""id_token(JWS, RS256) 검증.

- alg 는 RS256 만 허용한다 (none, HS256 등은 무조건 거부 — 공개키를 HMAC 비밀로 쓰는 혼동 공격 차단).
- 서명 키는 JWKS 에서 header 의 kid 로 고른다. 모르는 kid 면 JWKS 를 한 번만 다시 받아 본다(키 교체 대응).
- 클레임: iss(정확히 일치), aud(문자열 또는 배열에 client_id 포함, azp 가 있으면 client_id), exp, iat, nbf, nonce, sub.
"""

import base64
import binascii
import hmac
import json
import math
import re
from typing import Any, Callable, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .exceptions import InvalidIdTokenError

MIN_RSA_BITS = 2048

_B64URL = re.compile(r"[A-Za-z0-9_-]*")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> Optional[bytes]:
    """base64url(패딩 없음) → bytes. 형식이 아니면 None."""
    if not isinstance(data, str) or _B64URL.fullmatch(data) is None:
        return None
    try:
        return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    except (binascii.Error, ValueError):
        return None


def constant_time_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _dump(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        return "?"


def rsa_public_key_from_jwk(jwk: Dict[str, Any]) -> rsa.RSAPublicKey:
    """RSA JWK(n, e) → 공개키. 2048비트 미만은 거부."""
    if jwk.get("kty") != "RSA" or not isinstance(jwk.get("n"), str) or not isinstance(jwk.get("e"), str):
        raise InvalidIdTokenError("JWKS 의 키가 RSA 공개키 형식(kty=RSA, n, e)이 아닙니다.")

    modulus = b64url_decode(jwk["n"])
    exponent = b64url_decode(jwk["e"])

    if not modulus or not exponent:
        raise InvalidIdTokenError("JWKS 의 RSA 키 n/e 값이 올바른 base64url 이 아닙니다.")

    modulus = modulus.lstrip(b"\x00")
    if len(modulus) * 8 < MIN_RSA_BITS:
        raise InvalidIdTokenError("JWKS 의 RSA 키가 너무 짧습니다 (%d비트)." % (len(modulus) * 8))

    try:
        return rsa.RSAPublicNumbers(
            int.from_bytes(exponent, "big"), int.from_bytes(modulus, "big")
        ).public_key()
    except (ValueError, TypeError):
        raise InvalidIdTokenError("JWKS 의 RSA 키를 읽을 수 없습니다.") from None


class IdTokenVerifier:
    def __init__(self, issuer: str, client_id: str, leeway_seconds: int) -> None:
        self._issuer = issuer
        self._client_id = client_id
        self._leeway = max(0, int(leeway_seconds))

    def verify(
        self,
        token: str,
        jwks_loader: Callable[[bool], Dict[str, Any]],
        expected_nonce: Optional[str],
        now: int,
    ) -> Dict[str, Any]:
        """검증된 클레임을 돌려준다. jwks_loader(force_refresh) 는 JWKS 문서({"keys": [...]})를 돌려준다."""
        parts = token.split(".") if isinstance(token, str) else []

        if len(parts) != 3:
            raise InvalidIdTokenError("id_token 형식이 JWS(header.payload.signature)가 아닙니다.")

        encoded_header, encoded_payload, encoded_signature = parts

        header = self._decode_json(encoded_header, "header")
        claims = self._decode_json(encoded_payload, "payload")
        signature = b64url_decode(encoded_signature)

        if header.get("alg") != "RS256":
            raise InvalidIdTokenError("id_token 의 alg 가 RS256 이 아닙니다: " + _dump(header.get("alg")))

        if not signature:
            raise InvalidIdTokenError("id_token 서명이 비어 있거나 형식이 잘못되었습니다.")

        kid = header.get("kid") if isinstance(header.get("kid"), str) else None
        jwk = self._find_key(jwks_loader(False), kid)

        if jwk is None:
            jwk = self._find_key(jwks_loader(True), kid)

        if jwk is None:
            raise InvalidIdTokenError(
                "id_token 의 서명 키(kid=" + _dump(kid) + ")를 허브 JWKS 에서 찾을 수 없습니다."
            )

        public_key = rsa_public_key_from_jwk(jwk)

        try:
            public_key.verify(
                signature,
                (encoded_header + "." + encoded_payload).encode("ascii"),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
        except InvalidSignature:
            raise InvalidIdTokenError("id_token 서명이 올바르지 않습니다.") from None

        self._verify_claims(claims, expected_nonce, now)

        return claims

    def _verify_claims(self, claims: Dict[str, Any], expected_nonce: Optional[str], now: int) -> None:
        issuer = claims.get("iss")
        if not isinstance(issuer, str) or issuer != self._issuer:
            raise InvalidIdTokenError("id_token 의 iss 가 설정한 issuer 와 다릅니다: " + _dump(issuer))

        audience = claims.get("aud")
        audiences: List[Any] = audience if isinstance(audience, list) else [audience]

        if not any(isinstance(item, str) and item == self._client_id for item in audiences):
            raise InvalidIdTokenError("id_token 의 aud 에 이 서비스의 client_id 가 없습니다.")

        azp = claims.get("azp")
        if azp is not None and not (isinstance(azp, str) and azp == self._client_id):
            raise InvalidIdTokenError("id_token 의 azp 가 이 서비스의 client_id 가 아닙니다.")

        expires_at = self._time_claim(claims, "exp", True)
        assert expires_at is not None
        if now > expires_at + self._leeway:
            raise InvalidIdTokenError(
                "id_token 이 만료되었습니다 (exp=%d, now=%d). 서버 시계를 확인하세요." % (expires_at, now)
            )

        issued_at = self._time_claim(claims, "iat", True)
        assert issued_at is not None
        if issued_at > now + self._leeway:
            raise InvalidIdTokenError(
                "id_token 의 iat 가 미래입니다 (iat=%d, now=%d). 서버 시계를 확인하세요." % (issued_at, now)
            )

        not_before = self._time_claim(claims, "nbf", False)
        if not_before is not None and not_before > now + self._leeway:
            raise InvalidIdTokenError(
                "id_token 이 아직 유효하지 않습니다 (nbf=%d, now=%d). 서버 시계를 확인하세요." % (not_before, now)
            )

        subject = claims.get("sub")
        if not isinstance(subject, str) or subject == "":
            raise InvalidIdTokenError("id_token 에 sub 가 없습니다.")

        if expected_nonce is not None:
            nonce = claims.get("nonce")
            if not isinstance(nonce, str) or not constant_time_equals(expected_nonce, nonce):
                raise InvalidIdTokenError("id_token 의 nonce 가 로그인 요청과 다릅니다.")

    @staticmethod
    def _time_claim(claims: Dict[str, Any], name: str, required: bool) -> Optional[int]:
        """시각 클레임(초). 정수 또는 소수를 받아 정수 초로 돌려준다."""
        if name not in claims:
            if required:
                raise InvalidIdTokenError("id_token 에 " + name + " 가 없습니다.")
            return None

        value = claims[name]

        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise InvalidIdTokenError("id_token 의 " + name + " 가 숫자가 아닙니다.")

        if isinstance(value, float) and not math.isfinite(value):
            raise InvalidIdTokenError("id_token 의 " + name + " 가 숫자가 아닙니다.")

        return int(math.floor(value))

    @staticmethod
    def _find_key(jwks: Any, kid: Optional[str]) -> Optional[Dict[str, Any]]:
        keys = jwks.get("keys") if isinstance(jwks, dict) else None
        candidates = []

        for key in keys if isinstance(keys, list) else []:
            if not isinstance(key, dict) or key.get("kty") != "RSA":
                continue
            if key.get("use") is not None and key.get("use") != "sig":
                continue
            if key.get("alg") is not None and key.get("alg") != "RS256":
                continue
            candidates.append(key)

        if kid is None:
            # kid 가 없는 토큰은 서명 키가 하나뿐일 때만 받아 준다.
            return candidates[0] if len(candidates) == 1 else None

        for key in candidates:
            if isinstance(key.get("kid"), str) and constant_time_equals(key["kid"], kid):
                return key

        return None

    @staticmethod
    def _decode_json(segment: str, name: str) -> Dict[str, Any]:
        raw = b64url_decode(segment)
        data = None

        if raw is not None:
            try:
                data = json.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError):
                data = None

        if not isinstance(data, dict):
            raise InvalidIdTokenError("id_token " + name + " 를 해석할 수 없습니다.")

        return data
