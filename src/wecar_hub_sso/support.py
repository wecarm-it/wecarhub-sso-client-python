"""코어가 쓰는 작은 부품: 캐시(discovery·JWKS), 상태 저장소(state·nonce·PKCE), HTTP 클라이언트.

각각 인터페이스(메서드 몇 개)와 기본 구현을 둔다. 서비스가 다른 저장소를 쓰려면 같은 메서드를 가진 객체를 넘기면 된다.
"""

import json
import threading
import time
from typing import Any, Dict, MutableMapping, Optional

from .exceptions import HttpRequestError


class Cache:
    """discovery·JWKS 캐시 인터페이스."""

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    def set(self, key: str, value: Dict[str, Any], ttl_seconds: int) -> None:
        raise NotImplementedError

    def delete(self, key: str) -> None:
        raise NotImplementedError


class MemoryCache(Cache):
    """프로세스 메모리 캐시 (기본값). 워커마다 따로 갖지만 discovery·JWKS 는 공개 문서라 문제없다."""

    def __init__(self) -> None:
        self._items: Dict[str, Any] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            item = self._items.get(key)
            if item is None:
                return None
            if item[0] < time.time():
                del self._items[key]
                return None
            return item[1]

    def set(self, key: str, value: Dict[str, Any], ttl_seconds: int) -> None:
        with self._lock:
            self._items[key] = (time.time() + ttl_seconds, value)

    def delete(self, key: str) -> None:
        with self._lock:
            self._items.pop(key, None)


class StateStore:
    """로그인 시작~콜백 사이의 state·nonce·code_verifier 를 사용자 세션에 보관하는 인터페이스."""

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    def put(self, key: str, value: Dict[str, Any]) -> None:
        raise NotImplementedError

    def forget(self, key: str) -> None:
        raise NotImplementedError


class MappingStateStore(StateStore):
    """dict 처럼 쓰는 세션 객체(Flask session, Django request.session 등)를 감싼다. 테스트에는 빈 dict."""

    def __init__(self, mapping: Optional[MutableMapping[str, Any]] = None) -> None:
        self._mapping: MutableMapping[str, Any] = {} if mapping is None else mapping

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        value = self._mapping.get(key)
        return value if isinstance(value, dict) else None

    def put(self, key: str, value: Dict[str, Any]) -> None:
        self._mapping[key] = value

    def forget(self, key: str) -> None:
        self._mapping.pop(key, None)


class HttpResponse:
    def __init__(self, status: int, body: str) -> None:
        self.status = status
        self.body = body

    def json(self) -> Dict[str, Any]:
        try:
            data = json.loads(self.body)
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            raise HttpRequestError("허브 응답이 JSON 객체가 아닙니다 (HTTP %d)." % self.status)
        return data


class HttpClient:
    """허브로 나가는 HTTP 인터페이스."""

    def request(
        self, method: str, url: str, headers: Optional[Dict[str, str]] = None, body: Optional[str] = None
    ) -> HttpResponse:
        raise NotImplementedError


class RequestsHttpClient(HttpClient):
    """requests 기반 기본 클라이언트. TLS 검증은 항상 켜고, 리다이렉트를 따라가지 않는다."""

    def __init__(self, timeout_seconds: int = 10, ca_bundle: Optional[str] = None) -> None:
        self._timeout = max(1, int(timeout_seconds))
        self._verify: Any = ca_bundle if ca_bundle else True

    def request(
        self, method: str, url: str, headers: Optional[Dict[str, str]] = None, body: Optional[str] = None
    ) -> HttpResponse:
        import requests

        send_headers = {"User-Agent": "wecar-hub-sso-client-python"}
        send_headers.update(headers or {})

        try:
            response = requests.request(
                method,
                url,
                headers=send_headers,
                data=body.encode("utf-8") if body is not None else None,
                timeout=self._timeout,
                allow_redirects=False,
                verify=self._verify,
            )
        except requests.RequestException as exception:
            # 예외 문구에 주소 외의 값(본문의 code·secret)은 들어가지 않는다
            raise HttpRequestError(
                "허브 요청 실패 (%s %s): %s" % (method, url, type(exception).__name__)
            ) from None

        return HttpResponse(response.status_code, response.text)
