"""위카 허브 SSO(OIDC) 클라이언트 — 서비스 쪽 연동 코드 한 벌 (PHP wecar/hub-sso-client 의 HubSsoClient 와 같은 동작).

흐름:
  1) 로그인 진입:  redirect(client.authorization_url('/원래/가려던/곳'))
  2) 콜백:        hub_user = client.handle_callback(query)  → hub_user.account_id 로 기존 방식 로그인
  3) 로그아웃:     client.logout_url(저장해둔_id_token)  (허브 세션까지 끝낼 때)

계정 연결(첫 연결)은 허브 화면에서 한다: 직원이 허브에 이 서비스의 아이디·비밀번호를 입력하면 허브가 서비스의
확인 엔드포인트(account_verify.AccountVerifyEndpoint)에 물어보고 연결을 만든다. 이 클래스는 관여하지 않는다.
"""

import base64
import hashlib
import json
import os
import re
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union
from urllib.parse import quote, urlencode, urlsplit

from .exceptions import (
    ConfigurationError,
    HttpRequestError,
    HubError,
    InvalidCallbackError,
    InvalidStateError,
    MissingAccountIdError,
    TokenRequestError,
)
from .idtoken import IdTokenVerifier, b64url_encode, constant_time_equals
from .support import Cache, HttpClient, MappingStateStore, MemoryCache, RequestsHttpClient, StateStore

DEFAULT_SCOPES = ("openid", "profile", "email")

#: 한 세션에 동시에 진행 중일 수 있는 로그인 시도 수 (탭 여러 개)
MAX_PENDING = 5

_CONTROL_OR_SPACE = re.compile(r"[\x00-\x20\x7f]")

# PHP parse_url 이 "호스트:포트"로 읽어 해석에 실패하는 꼴('/a:80', '/a:80/b'). PHP 라이브러리와 같게 받지 않는다.
_PORT_LIKE = re.compile(r"[^?#:]*:[0-9]{1,5}(?:/|\Z)")


class HubUser:
    """허브 로그인 결과 (검증된 id_token 의 내용). account_id 가 있는 경우만 만들어진다."""

    def __init__(self, claims: Dict[str, Any], id_token: str, return_to: Optional[str]) -> None:
        self.claims = claims
        #: id_token 원문. 로그아웃 때 허브에 id_token_hint 로 보내려면 세션에 보관한다.
        self.id_token = id_token
        #: 로그인 후 돌아갈 서비스 내부 경로 (검증된 상대 경로). 없으면 None.
        self.return_to = return_to

    @property
    def account_id(self) -> str:
        """이 서비스의 계정 ID (연결된 값, 문자열). 예: users.id 를 문자열로."""
        account_id = self.claims.get("account_id")
        if not isinstance(account_id, str) or account_id.strip() == "":
            raise MissingAccountIdError(self.claims.get("sub") if isinstance(self.claims.get("sub"), str) else None)
        return account_id

    @property
    def subject(self) -> str:
        """허브 사용자 ID (sub). 로그·감사용. 서비스 회원을 찾는 데는 account_id 를 쓴다."""
        return str(self.claims["sub"])

    @property
    def name(self) -> Optional[str]:
        """이름 (profile scope). 표시·로그용으로만."""
        value = self.claims.get("name")
        return value if isinstance(value, str) else None

    @property
    def email(self) -> Optional[str]:
        """허브 이메일 (email scope). 서비스 계정을 이메일로 찾지 말 것 — 계정 연결은 account_id 로만."""
        value = self.claims.get("email")
        return value if isinstance(value, str) else None

    @property
    def email_verified(self) -> bool:
        return self.claims.get("email_verified") is True


def safe_return_to(return_to: Optional[str]) -> Optional[str]:
    """return_to 로 허용되는 값인지: 같은 사이트의 상대 경로('/'로 시작, '//'·'/\\'·제어문자·공백·백슬래시 금지)만.

    허용되면 그 값을, 아니면 None 을 돌려준다.
    """
    if not isinstance(return_to, str) or return_to == "" or len(return_to.encode("utf-8", "surrogatepass")) > 2000:
        return None

    if return_to[0] != "/" or return_to[1:2] in ("/", "\\"):
        return None

    if "\\" in return_to or _CONTROL_OR_SPACE.search(return_to) is not None:
        return None

    if _PORT_LIKE.match(return_to) is not None:
        return None

    try:
        parts = urlsplit(return_to)
    except ValueError:
        return None

    if parts.scheme or parts.netloc:
        return None

    return return_to


def _random_token(size: int = 32) -> str:
    return b64url_encode(os.urandom(size))


def _url_scheme_host(url: str) -> "tuple[str, str]":
    try:
        parts = urlsplit(url)
        return (parts.scheme or "").lower(), parts.hostname or ""
    except ValueError:
        return "", ""


class HubSsoClient:
    """옵션 (키워드 인자):

    issuer                    (필수) 예 https://hub.wecarmobility.co.kr/sso — 끝의 / 없이
    client_id                 (필수) 허브 관리자에게 받은 client_id
    client_secret             (기밀 클라이언트면 필수) 허브 관리자에게 받은 client_secret
    redirect_uri              (필수) 허브에 등록한 콜백 주소와 정확히 같은 값
    post_logout_redirect_uri  (선택) 허브에 등록한 로그아웃 후 이동 주소
    scopes                    (선택) 기본 ('openid', 'profile', 'email'). openid 는 항상 포함된다
    token_auth_method         (선택) 'client_secret_basic'(기본) | 'client_secret_post'
    clock_skew                (선택) 허용 시계 오차(초), 기본 60
    http_timeout              (선택) 허브 요청 시간 제한(초), 기본 10
    cache_ttl                 (선택) discovery·JWKS 캐시 시간(초), 기본 3600
    state_ttl                 (선택) 로그인 시작~콜백 허용 시간(초), 기본 600
    default_return_to         (선택) return_to 가 없거나 허용되지 않을 때 쓸 경로, 기본 None(서비스가 정함)
    session_key               (선택) 상태 저장 키, 기본 '_hub_sso'
    allow_insecure_http       (선택) True 면 http issuer 허용 — 개발(http://localhost:8230/sso) 전용. 운영 금지
    ca_bundle                 (선택) 사설 CA 파일 경로 (기본 HTTP 클라이언트용)

    state_store: 사용자 세션 저장소(StateStore). 웹 앱에서는 요청의 세션을 감싼 것을 넘긴다.
    cache: discovery·JWKS 캐시(Cache). 기본은 이 객체가 사는 동안의 메모리 캐시.
    http: HttpClient. 기본은 requests.
    clock: 현재 시각(초)을 돌려주는 함수 (테스트용).
    """

    def __init__(
        self,
        *,
        issuer: Optional[str],
        client_id: Optional[str],
        redirect_uri: Optional[str],
        client_secret: Optional[str] = None,
        post_logout_redirect_uri: Optional[str] = None,
        scopes: Union[str, Sequence[str], None] = None,
        token_auth_method: Optional[str] = None,
        clock_skew: int = 60,
        http_timeout: int = 10,
        cache_ttl: int = 3600,
        state_ttl: int = 600,
        default_return_to: Optional[str] = None,
        session_key: Optional[str] = None,
        allow_insecure_http: bool = False,
        ca_bundle: Optional[str] = None,
        state_store: Optional[StateStore] = None,
        cache: Optional[Cache] = None,
        http: Optional[HttpClient] = None,
        clock: Optional[Callable[[], int]] = None,
    ) -> None:
        def text(name: str, value: Any, required: bool) -> Optional[str]:
            if value is None or value == "":
                if required:
                    raise ConfigurationError("허브 SSO 설정 " + name + " 가 비어 있습니다.")
                return None
            if not isinstance(value, str):
                raise ConfigurationError("허브 SSO 설정 " + name + " 는 문자열이어야 합니다.")
            return value.strip()

        self.issuer = (text("issuer", issuer, True) or "").rstrip("/")
        self.client_id = text("client_id", client_id, True) or ""
        self.client_secret = text("client_secret", client_secret, False)
        self.redirect_uri = text("redirect_uri", redirect_uri, True) or ""
        self.post_logout_redirect_uri = text("post_logout_redirect_uri", post_logout_redirect_uri, False)
        self.token_auth_method = text("token_auth_method", token_auth_method, False) or "client_secret_basic"
        self.default_return_to = safe_return_to(text("default_return_to", default_return_to, False))
        self.session_key = text("session_key", session_key, False) or "_hub_sso"
        self.allow_insecure_http = allow_insecure_http is True
        self.clock_skew = int(clock_skew)
        self.http_timeout = int(http_timeout)
        self.cache_ttl = max(0, int(cache_ttl))
        self.state_ttl = max(60, int(state_ttl))

        if self.token_auth_method not in ("client_secret_basic", "client_secret_post"):
            raise ConfigurationError("token_auth_method 는 client_secret_basic 또는 client_secret_post 여야 합니다.")

        if self.clock_skew < 0 or self.clock_skew > 600:
            raise ConfigurationError("clock_skew 는 0~600 초 사이여야 합니다.")

        if scopes is None:
            scopes = DEFAULT_SCOPES
        if isinstance(scopes, str):
            scopes = scopes.split()
        if not isinstance(scopes, (list, tuple)):
            raise ConfigurationError("scopes 는 목록 또는 공백으로 구분한 문자열이어야 합니다.")
        merged: List[str] = []
        for scope in ["openid"] + [str(item) for item in scopes]:
            if scope != "" and scope not in merged:
                merged.append(scope)
        self.scopes = merged

        for name, value in (
            ("issuer", self.issuer),
            ("redirect_uri", self.redirect_uri),
            ("post_logout_redirect_uri", self.post_logout_redirect_uri),
        ):
            if value is None:
                continue
            scheme, host = _url_scheme_host(value)
            if host == "" or scheme not in ("http", "https"):
                raise ConfigurationError("허브 SSO 설정 " + name + " 가 올바른 URL 이 아닙니다: " + value)
            if name == "issuer" and scheme != "https" and not self.allow_insecure_http:
                raise ConfigurationError(
                    "issuer 는 https 여야 합니다. 개발 환경의 http 허브(http://localhost:8230/sso 등)는 "
                    "allow_insecure_http=True 로만 허용됩니다."
                )

        self._state_store = state_store if state_store is not None else MappingStateStore()
        self._cache = cache if cache is not None else MemoryCache()
        self._http = http if http is not None else RequestsHttpClient(self.http_timeout, ca_bundle)
        self._clock = clock if clock is not None else (lambda: int(time.time()))

    # ------------------------------------------------------------------ 로그인 시작

    def authorization_url(self, return_to: Optional[str] = None) -> str:
        """허브 로그인 주소를 만든다. state·nonce·PKCE code_verifier 와 return_to 를 세션에 저장한다.

        return_to: 로그인 후 돌아갈 서비스 내부 경로 ('/admin/x?y=1' 형태만 허용, 아니면 무시)
        """
        discovery = self.discovery()

        state = _random_token()
        nonce = _random_token()
        code_verifier = _random_token(48)

        pending = self._pending_requests()
        pending[state] = {
            "nonce": nonce,
            "code_verifier": code_verifier,
            "return_to": safe_return_to(return_to),
            "created_at": self._now(),
        }

        # 오래된 것부터 버려 개수를 제한한다
        while len(pending) > MAX_PENDING:
            del pending[next(iter(pending))]

        self._save_pending_requests(pending)

        challenge = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
        query = urlencode(
            [
                ("response_type", "code"),
                ("client_id", self.client_id),
                ("redirect_uri", self.redirect_uri),
                ("scope", " ".join(self.scopes)),
                ("state", state),
                ("nonce", nonce),
                ("code_challenge", challenge),
                ("code_challenge_method", "S256"),
            ],
            quote_via=quote,
            safe="",
        )

        endpoint = discovery["authorization_endpoint"]

        return endpoint + ("&" if "?" in endpoint else "?") + query

    # ------------------------------------------------------------------ 콜백

    def handle_callback(self, query: Mapping[str, Any]) -> HubUser:
        """콜백 처리: state 확인(일회용) → code 교환 → id_token 검증 → account_id 확인.

        query: 콜백 쿼리 (이름 → 문자열 값. Flask 면 request.args)

        HubError(허브가 error 를 돌려줌), InvalidStateError(state 없음·불일치·재사용·만료),
        InvalidCallbackError(code 없음), TokenRequestError(토큰 교환 실패), InvalidIdTokenError(id_token 검증 실패),
        MissingAccountIdError(account_id 없음), HttpRequestError(허브 통신 실패) 를 던진다. 모두 HubSsoError.
        """
        state = query.get("state")
        state = state if isinstance(state, str) else None
        pending_request = self._pull_pending_request(state) if state is not None else None

        error = query.get("error")
        if error is not None:
            description = query.get("error_description")
            raise HubError(
                error if isinstance(error, str) else "unknown_error",
                description if isinstance(description, str) else None,
            )

        if state is None:
            raise InvalidStateError("콜백에 state 가 없습니다.")

        if pending_request is None:
            raise InvalidStateError(
                "콜백의 state 가 이 세션에서 시작한 로그인 요청과 맞지 않습니다(불일치·재사용·세션 없음)."
            )

        if pending_request["created_at"] + self.state_ttl < self._now():
            raise InvalidStateError("로그인 요청이 만료되었습니다 (%d초 초과)." % self.state_ttl)

        code = query.get("code")
        if not isinstance(code, str) or code == "":
            raise InvalidCallbackError("콜백에 code 가 없습니다.")

        tokens = self._exchange_code(code, pending_request["code_verifier"])

        verifier = IdTokenVerifier(self.issuer, self.client_id, self.clock_skew)
        claims = verifier.verify(tokens["id_token"], self.jwks, pending_request["nonce"], self._now())

        account_id = claims.get("account_id")
        if isinstance(account_id, int) and not isinstance(account_id, bool):
            claims["account_id"] = account_id = str(account_id)

        if not isinstance(account_id, str) or account_id.strip() == "":
            raise MissingAccountIdError(str(claims["sub"]) if claims.get("sub") is not None else None)

        return_to = safe_return_to(pending_request.get("return_to"))

        return HubUser(claims, tokens["id_token"], return_to if return_to is not None else self.default_return_to)

    # ------------------------------------------------------------------ 로그아웃

    def logout_url(self, id_token_hint: Optional[str] = None, state: Optional[str] = None) -> str:
        """허브 로그아웃(end_session_endpoint) 주소. 서비스 세션을 끝낸 뒤 이 주소로 보내면 허브 세션도 끝난다."""
        endpoint = self.discovery().get("end_session_endpoint")

        if not isinstance(endpoint, str):
            raise HttpRequestError("허브 discovery 문서에 end_session_endpoint 가 없습니다.")

        self._assert_allowed_url(endpoint, "end_session_endpoint")

        params = [("client_id", self.client_id)]
        if id_token_hint:
            params.append(("id_token_hint", id_token_hint))
        if self.post_logout_redirect_uri is not None:
            params.append(("post_logout_redirect_uri", self.post_logout_redirect_uri))
        if state:
            params.append(("state", state))

        return endpoint + ("&" if "?" in endpoint else "?") + urlencode(params, quote_via=quote, safe="")

    # ------------------------------------------------------------------ discovery · JWKS

    def discovery(self, force_refresh: bool = False) -> Dict[str, Any]:
        """discovery 문서 (캐시). issuer 와 엔드포인트 주소를 검증한다."""
        cache_key = "discovery:" + self.issuer
        document = None if force_refresh else self._cache.get(cache_key)

        if document is None:
            document = self._get_json(self.issuer + "/.well-known/openid-configuration", "discovery")

            if document.get("issuer") != self.issuer:
                raise ConfigurationError(
                    "허브 discovery 의 issuer(%s)가 설정한 issuer(%s)와 다릅니다."
                    % (json.dumps(document.get("issuer"), ensure_ascii=False, default=str), self.issuer)
                )

            for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                if not isinstance(document.get(name), str):
                    raise HttpRequestError("허브 discovery 문서에 " + name + " 가 없습니다.")
                self._assert_allowed_url(document[name], name)

            self._cache.set(cache_key, document, self.cache_ttl)

        return document

    def jwks(self, force_refresh: bool = False) -> Dict[str, Any]:
        """허브 JWKS (캐시). force_refresh 면 캐시를 무시하고 다시 받는다."""
        cache_key = "jwks:" + self.issuer
        jwks = None if force_refresh else self._cache.get(cache_key)

        if jwks is None:
            jwks = self._get_json(self.discovery()["jwks_uri"], "jwks")

            if not isinstance(jwks.get("keys"), list):
                raise HttpRequestError("허브 JWKS 에 keys 가 없습니다.")

            self._cache.set(cache_key, jwks, self.cache_ttl)

        return jwks

    # ------------------------------------------------------------------ 내부

    def _exchange_code(self, code: str, code_verifier: str) -> Dict[str, Any]:
        discovery = self.discovery()

        body = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri),
            ("code_verifier", code_verifier),
        ]
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }

        if self.client_secret is None:
            # 공개 클라이언트: client_id + PKCE 만
            body.append(("client_id", self.client_id))
        elif self.token_auth_method == "client_secret_post":
            body.append(("client_id", self.client_id))
            body.append(("client_secret", self.client_secret))
        else:
            # client_secret_basic. 허브(league/oauth2-server)는 Basic 값을 URL 디코딩하지 않으므로 그대로 붙인다.
            # 허브가 발급하는 client_id(UUID)·secret(영숫자)에는 인코딩이 필요한 문자가 없다.
            credentials = (self.client_id + ":" + self.client_secret).encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(credentials).decode("ascii")

        response = self._http.request("POST", discovery["token_endpoint"], headers, urlencode(body))

        try:
            data = json.loads(response.body)
        except (ValueError, RecursionError):
            data = None

        if response.status != 200:
            error = data.get("error") if isinstance(data, dict) and isinstance(data.get("error"), str) else None
            description = (
                data.get("error_description")
                if isinstance(data, dict) and isinstance(data.get("error_description"), str)
                else None
            )
            raise TokenRequestError(
                "허브 토큰 교환 실패 (HTTP %d%s%s)"
                % (
                    response.status,
                    ", " + error if error is not None else "",
                    ": " + description if description is not None else "",
                ),
                response.status,
                error,
                description,
            )

        if not isinstance(data, dict) or not isinstance(data.get("id_token"), str):
            raise TokenRequestError(
                "허브 토큰 응답에 id_token 이 없습니다 (scope 에 openid 가 있는지 확인).", response.status
            )

        return data

    def _get_json(self, url: str, what: str) -> Dict[str, Any]:
        response = self._http.request("GET", url, {"Accept": "application/json"})

        if response.status != 200:
            raise HttpRequestError("허브 %s 요청 실패 (HTTP %d): %s" % (what, response.status, url))

        return response.json()

    def _pending_requests(self) -> Dict[str, Any]:
        stored = self._state_store.get(self.session_key)
        pending = stored.get("pending") if isinstance(stored, dict) else None
        return dict(pending) if isinstance(pending, dict) else {}

    def _save_pending_requests(self, pending: Dict[str, Any]) -> None:
        if not pending:
            self._state_store.forget(self.session_key)
            return
        self._state_store.put(self.session_key, {"pending": pending})

    def _pull_pending_request(self, state: str) -> Optional[Dict[str, Any]]:
        """state 에 해당하는 요청을 꺼내고 지운다(일회용). 비교는 상수 시간."""
        pending = self._pending_requests()
        found = None

        for stored_state in list(pending):
            if isinstance(stored_state, str) and constant_time_equals(stored_state, state):
                found = pending.pop(stored_state)
                break

        if found is None:
            return None

        self._save_pending_requests(pending)

        if (
            not isinstance(found, dict)
            or not isinstance(found.get("nonce"), str)
            or not isinstance(found.get("code_verifier"), str)
            or isinstance(found.get("created_at"), bool)
            or not isinstance(found.get("created_at"), int)
        ):
            return None

        return found

    def _assert_allowed_url(self, url: str, name: str) -> None:
        scheme, _ = _url_scheme_host(url)

        if scheme == "https" or (scheme == "http" and self.allow_insecure_http):
            return

        raise ConfigurationError(
            "허브 %s 주소가 https 가 아닙니다: %s (개발용 http 는 allow_insecure_http 옵션 필요)" % (name, url)
        )

    def _now(self) -> int:
        return int(self._clock())
