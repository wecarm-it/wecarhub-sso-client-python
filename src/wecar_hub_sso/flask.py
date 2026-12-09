"""Flask 어댑터 — 앱은 함수 두 개만 넘긴다.

    from wecar_hub_sso.flask import init_hub_sso, HubLoginResult
    from wecar_hub_sso import HubVerifyResult

    def hub_login(hub_user):                      # account_id 의 회원을 기존 방식대로 로그인
        user = User.query.get(int(hub_user.account_id)) if hub_user.account_id.isdigit() else None
        if user is None or not user.is_active:
            return HubLoginResult.failure('로그인할 수 없는 계정입니다.')
        login_user(user)
        return HubLoginResult.success()           # 이동할 주소를 정하려면 success('/dashboard')

    def hub_verify(login_id, password, hub):      # 아이디·비밀번호 확인만 (세션을 만들지 않는다)
        user = User.query.filter_by(username=login_id).first()
        if user is None or not user.check_password(password):
            return HubVerifyResult.invalid_credentials()
        if not user.is_active:
            return HubVerifyResult.inactive()
        return HubVerifyResult.success(str(user.id), user.name, user.username)

    init_hub_sso(app, login_handler=hub_login, account_verifier=hub_verify)

생기는 것:
    GET  /sso/hub                 허브 로그인 시작 (선택 ?return_to=/같은/사이트/경로)   endpoint 'hub_sso.login'
    GET  /sso/hub/callback        허브에서 돌아오는 주소                                endpoint 'hub_sso.callback'
    POST /sso/hub/verify-account  허브 → 서버 간 계정 확인                              endpoint 'hub_sso.verify_account'
    템플릿 변수 hub_sso_enabled (bool), hub_sso_login_url (꺼져 있으면 None), hub_sso_error() (실패 안내 문구, 한 번만)

설정은 app.config 에서 읽고, 없으면 같은 이름의 환경변수에서 읽는다 (README 의 표). 필수 네 개
(HUB_SSO_ISSUER, HUB_SSO_CLIENT_ID, HUB_SSO_CLIENT_SECRET, HUB_SSO_REDIRECT_URI)가 모두 있어야 켜진다.
꺼져 있으면 세 주소 모두 404, hub_sso_enabled 는 False. HUB_SSO_LINK_VERIFY_SECRET 이 없으면 계정 확인만 404.
"""

import logging
import os
from typing import Any, Callable, Dict, Optional

from flask import Blueprint, abort, redirect, request, session, url_for

from .account_verify import AccountVerifyEndpoint, FileNonceStore, NonceStore, default_nonce_directory
from .client import HubSsoClient, HubUser, safe_return_to
from .exceptions import ConfigurationError, HubSsoError
from .support import Cache, HttpClient, MappingStateStore, MemoryCache

logger = logging.getLogger("wecar_hub_sso")

REQUIRED_SETTINGS = ("HUB_SSO_ISSUER", "HUB_SSO_CLIENT_ID", "HUB_SSO_CLIENT_SECRET", "HUB_SSO_REDIRECT_URI")

#: 쿠키 세션(Flask 기본)에 담기므로 return_to 는 짧은 것만 받는다
MAX_RETURN_TO_LENGTH = 512

#: 실패 안내 문구를 담는 세션 키. 템플릿의 hub_sso_error() 가 꺼내면서 지운다
ERROR_SESSION_KEY = "hub_sso_error"

#: 로그인 때 받은 id_token 을 세션에 둘 때의 키 (store_id_token=True 일 때만)
ID_TOKEN_SESSION_KEY = "hub_sso_id_token"


class HubLoginResult:
    """login_handler 의 결과."""

    def __init__(self, successful: bool, redirect_to: Optional[str], message: Optional[str]) -> None:
        self.successful = successful
        self.redirect_to = redirect_to
        self.message = message

    @classmethod
    def success(cls, redirect_to: Optional[str] = None) -> "HubLoginResult":
        """로그인 성공. redirect_to 가 None 이면 return_to → default_return_to 순서로 보낸다."""
        return cls(True, redirect_to, None)

    @classmethod
    def failure(cls, message: str) -> "HubLoginResult":
        """로그인 거부. message 는 로그인 화면에 보일 문구."""
        return cls(False, None, message)


def _setting(app: Any, name: str) -> Optional[str]:
    value = app.config.get(name)
    if value is None:
        value = os.environ.get(name)
    if value is None:
        return None
    value = str(value).strip()
    return value if value != "" else None


def _truthy(value: Optional[str]) -> bool:
    return value is not None and value.lower() in ("1", "true", "yes", "on")


class HubSso:
    """init_hub_sso() 가 돌려주는 상태. app.extensions['hub_sso'] 에도 들어간다."""

    def __init__(self) -> None:
        self.enabled = False
        self.verify_enabled = False
        self.client: Optional[HubSsoClient] = None
        self.verify_endpoint: Optional[AccountVerifyEndpoint] = None
        #: 꺼져 있는 이유 (빠진 설정 이름 등). 로그·점검용
        self.disabled_reason: Optional[str] = None


def init_hub_sso(
    app: Any,
    login_handler: Optional[Callable[[HubUser], HubLoginResult]] = None,
    account_verifier: Optional[Callable[[str, str, Dict[str, Any]], Any]] = None,
    *,
    url_prefix: str = "/sso/hub",
    failure_redirect: str = "/login",
    default_return_to: str = "/",
    nonce_dir: Optional[str] = None,
    nonce_store: Optional[NonceStore] = None,
    store_id_token: bool = False,
    cache: Optional[Cache] = None,
    http: Optional[HttpClient] = None,
    clock: Optional[Callable[[], int]] = None,
) -> HubSso:
    """허브 로그인 주소 세 개와 템플릿 변수를 앱에 붙인다. 설정이 없으면 붙이되 꺼진 상태(404)가 된다.

    login_handler(hub_user) -> HubLoginResult   account_id 로 회원을 찾아 기존 방식대로 로그인시킨다
    account_verifier(login_id, password, hub)   아이디·비밀번호가 맞는지만 확인한다 (HubVerifyResult / 계정 ID 문자열 / None)
    failure_redirect   실패 시 보낼 주소. 안내 문구는 session['hub_sso_error'] 에 담기고 템플릿의 hub_sso_error() 로 꺼낸다
                       (Flask 의 flash 를 쓰지 않는다 — 앱의 다른 flash 문구와 섞이지 않게)
    default_return_to  return_to 도 없고 login_handler 도 주소를 정하지 않았을 때 갈 곳
    nonce_dir          계정 확인 재전송 방지 파일을 둘 전용 디렉터리 (워커들이 공유하는 경로). 없으면 HUB_SSO_NONCE_DIR,
                       그것도 없으면 시스템 임시 폴더 아래
    store_id_token     True 면 로그인 때 받은 id_token 을 session['hub_sso_id_token'] 에 둔다 (허브 로그아웃의
                       id_token_hint 용). 쿠키 세션에서는 쿠키가 1KB 쯤 커지므로 기본은 끔
    """
    state = HubSso()
    missing = [name for name in REQUIRED_SETTINGS if _setting(app, name) is None]

    if missing:
        state.disabled_reason = "설정 없음: " + ", ".join(missing)
        if len(missing) < len(REQUIRED_SETTINGS):
            logger.warning("[hub-sso] 허브 로그인이 꺼져 있습니다 (%s)", state.disabled_reason)
    elif login_handler is None:
        state.disabled_reason = "login_handler 없음"
        logger.warning("[hub-sso] 허브 로그인이 꺼져 있습니다 (login_handler 없음)")
    else:
        try:
            state.client = HubSsoClient(
                issuer=_setting(app, "HUB_SSO_ISSUER"),
                client_id=_setting(app, "HUB_SSO_CLIENT_ID"),
                client_secret=_setting(app, "HUB_SSO_CLIENT_SECRET"),
                redirect_uri=_setting(app, "HUB_SSO_REDIRECT_URI"),
                post_logout_redirect_uri=_setting(app, "HUB_SSO_POST_LOGOUT_REDIRECT_URI"),
                token_auth_method=_setting(app, "HUB_SSO_TOKEN_AUTH_METHOD"),
                allow_insecure_http=_truthy(_setting(app, "HUB_SSO_ALLOW_INSECURE_HTTP")),
                default_return_to=default_return_to,
                state_store=MappingStateStore(session),
                cache=cache if cache is not None else MemoryCache(),
                http=http,
                clock=clock,
            )
            state.enabled = True
        except ConfigurationError as exception:
            state.disabled_reason = str(exception)
            logger.error("[hub-sso] 허브 로그인이 꺼져 있습니다 — 설정 오류: %s", exception)

    if state.enabled and account_verifier is not None:
        secret = _setting(app, "HUB_SSO_LINK_VERIFY_SECRET")
        if secret is not None:
            try:
                store = nonce_store
                if store is None:
                    store = FileNonceStore(nonce_dir or _setting(app, "HUB_SSO_NONCE_DIR") or default_nonce_directory())
                state.verify_endpoint = AccountVerifyEndpoint(
                    secret, client_id=_setting(app, "HUB_SSO_CLIENT_ID"), nonce_store=store, clock=clock
                )
                state.verify_enabled = True
            except ConfigurationError as exception:
                logger.error("[hub-sso] 계정 확인이 꺼져 있습니다 — 설정 오류: %s", exception)

    blueprint = Blueprint("hub_sso", __name__)

    def failed(message: str) -> Any:
        session[ERROR_SESSION_KEY] = message
        return redirect(failure_redirect)

    def pop_error() -> Optional[str]:
        if ERROR_SESSION_KEY not in session:
            return None  # 없을 때는 세션을 건드리지 않는다 (쿠키를 다시 내려보내지 않게)
        message = session.pop(ERROR_SESSION_KEY, None)
        return message if isinstance(message, str) else None

    @blueprint.route(url_prefix, methods=["GET"])
    def login() -> Any:
        if not state.enabled or state.client is None:
            abort(404)

        return_to = request.args.get("return_to")
        if return_to is not None and len(return_to) > MAX_RETURN_TO_LENGTH:
            return_to = None

        try:
            url = state.client.authorization_url(return_to)
        except HubSsoError as exception:
            logger.warning("[hub-sso] %s: %s", type(exception).__name__, exception)
            return failed(exception.user_message())

        response = redirect(url)
        response.headers["Cache-Control"] = "no-store"
        return response

    @blueprint.route(url_prefix + "/callback", methods=["GET"])
    def callback() -> Any:
        if not state.enabled or state.client is None or login_handler is None:
            abort(404)

        try:
            hub_user = state.client.handle_callback(request.args.to_dict(flat=True))
        except HubSsoError as exception:
            logger.warning("[hub-sso] %s: %s", type(exception).__name__, exception)
            return failed(exception.user_message())

        result = login_handler(hub_user)

        if not isinstance(result, HubLoginResult):
            raise TypeError("login_handler 는 HubLoginResult.success() 또는 HubLoginResult.failure(문구) 를 돌려줘야 합니다.")

        if not result.successful:
            logger.info(
                "[hub-sso] 서비스가 허브 로그인을 거부했습니다. sub=%s account_id=%s reason=%s",
                hub_user.subject,
                hub_user.account_id,
                result.message,
            )
            return failed(str(result.message))

        if ERROR_SESSION_KEY in session:
            session.pop(ERROR_SESSION_KEY, None)

        if store_id_token:
            session[ID_TOKEN_SESSION_KEY] = hub_user.id_token

        target = result.redirect_to or hub_user.return_to or safe_return_to(default_return_to) or "/"

        response = redirect(target)
        response.headers["Cache-Control"] = "no-store"
        return response

    @blueprint.route(url_prefix + "/verify-account", methods=["POST"])
    def verify_account() -> Any:
        if not state.verify_enabled or state.verify_endpoint is None or account_verifier is None:
            abort(404)

        # 같은 이름의 헤더가 여러 번 오면 첫 값을 쓴다
        headers = {name: value for name, value in reversed(list(request.headers))}
        result = state.verify_endpoint.handle(request.get_data(cache=False), headers, account_verifier)

        return result.body, result.status, dict(result.headers)

    @blueprint.app_context_processor
    def template_variables() -> Dict[str, Any]:
        return {
            "hub_sso_enabled": state.enabled,
            "hub_sso_login_url": url_for("hub_sso.login") if state.enabled else None,
            "hub_sso_error": pop_error,
        }

    app.register_blueprint(blueprint)
    app.extensions["hub_sso"] = state

    return state

