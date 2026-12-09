# wecar-hub-sso-client (Python)

위카 허브 SSO(OIDC) 연동 서비스용 파이썬 클라이언트. PHP 라이브러리 `wecar/hub-sso-client`(v2.1.0)와 같은 프로토콜·같은 동작을 파이썬으로 옮긴 것이다. 프레임워크와 무관한 코어(`wecar_hub_sso`)와 Flask 어댑터(`wecar_hub_sso.flask`)를 함께 담고 있다.

- 파이썬 3.11 이상
- 의존성: `requests`, `cryptography` (Flask 어댑터를 쓰면 `Flask` 2.2 이상)

PHP 서비스는 [wecarhub-sso-client](https://github.com/wecarm-it/wecarhub-sso-client) 를 쓴다.

## 설치

공개 저장소라 인증 없이 받는다. PyPI 에는 올리지 않았으므로 git 주소와 태그로 설치한다.

`requirements.txt` 에 한 줄:

```
wecar-hub-sso-client @ git+https://github.com/wecarm-it/wecarhub-sso-client-python.git@v1.0.0
```

이미지 빌드 중에 설치한다면 빌드 단계에 `git` 이 있어야 한다(`python:*-slim` 이미지에는 없다 — `apt-get install -y git` 을 먼저 하거나 아래 방법을 쓴다).

git 없이 넣기 — 태그를 받아 앱 폴더에 두고 이미지에 굽는다:

```sh
git clone --depth 1 --branch v1.0.0 https://github.com/wecarm-it/wecarhub-sso-client-python.git vendor/wecar-hub-sso-client
rm -rf vendor/wecar-hub-sso-client/.git      # 받은 폴더는 .gitignore 에 넣는다
```

그다음 둘 중 하나:

- Dockerfile 에서 `RUN pip install --no-deps ./vendor/wecar-hub-sso-client` (의존성 `requests`·`cryptography` 는 앱의 requirements.txt 에 버전을 고정해 둔다)
- 설치 없이 `vendor/wecar-hub-sso-client/src` 를 `sys.path`(또는 `PYTHONPATH`)에 넣는다

### 패키지 없이도 앱이 뜨게 하려면

패키지를 설치하지 않은 환경(로컬 개발 등)에서도 앱이 떠야 한다면, 앱에서 `import` 를 감싸 **패키지가 없으면 허브 로그인만 꺼지게** 한다.

```python
try:
    from wecar_hub_sso.flask import init_hub_sso, HubLoginResult
except ImportError:          # 패키지 없음 → 허브 로그인 없이 동작
    init_hub_sso = None
```

템플릿은 `{% if hub_sso_enabled %}` 로 버튼과 `hub_sso_error()` 를 감싸고, 패키지가 없을 때는 앱이 `hub_sso_enabled = False` 를 넣어 준다.

## 버전

버전은 git 태그(`v1.0.0` 형식)로 관리한다. 서비스는 태그를 고정해서 받는다.

## 붙이는 순서 (Flask)

1. 허브 관리자에게 서비스 등록을 요청하고 값을 받는다: `client_id`, `client_secret`, "연결 확인 키". 알려 줄 것: 콜백 주소(`https://서비스/sso/hub/callback`), 계정 확인 주소(`https://서비스/sso/hub/verify-account`), 바로가기 주소(`https://서비스/sso/hub`).
2. 서버의 환경변수(.env)에 아래 표의 값을 넣는다. 저장소에 커밋하지 않는다.
3. 앱에 **함수 두 개**를 만들고 `init_hub_sso()` 에 넘긴다 (아래 "콜백 두 개").
4. 로그인 화면에 버튼을 넣는다.

   ```html
   {% if hub_sso_enabled %}
     <a href="{{ hub_sso_login_url }}">위카 허브로 로그인</a>
     {% set hub_error = hub_sso_error() %}
     {% if hub_error %}<div class="alert alert-danger">{{ hub_error }}</div>{% endif %}
   {% endif %}
   ```
5. 확인: 환경변수 없이 띄우면 버튼이 없고 `/sso/hub` 가 404, 넣고 띄우면 버튼이 보이고 허브 로그인 화면으로 넘어간다.

생기는 주소 (`init_hub_sso` 가 등록):

| 주소 | 용도 | endpoint |
|---|---|---|
| `GET /sso/hub` | 허브 로그인 시작. `?return_to=/같은/사이트/경로` (선택) | `hub_sso.login` |
| `GET /sso/hub/callback` | 허브에서 돌아오는 주소 | `hub_sso.callback` |
| `POST /sso/hub/verify-account` | 허브 → 서버 간 계정 확인 (HMAC 서명) | `hub_sso.verify_account` |

## 환경변수

PHP 라이브러리와 이름이 같다. `app.config` 에 같은 이름으로 넣어도 되고(우선), 없으면 환경변수에서 읽는다.

| 이름 | 필수 | 설명 |
|---|---|---|
| `HUB_SSO_ISSUER` | 필수 | 허브 issuer. 운영 `https://hub.wecarmobility.co.kr/sso` (끝의 `/` 없이) |
| `HUB_SSO_CLIENT_ID` | 필수 | 허브에서 받은 client_id |
| `HUB_SSO_CLIENT_SECRET` | 필수 | 허브에서 받은 client_secret |
| `HUB_SSO_REDIRECT_URI` | 필수 | 허브에 등록한 콜백 주소와 글자 하나까지 같은 값. 요청 호스트로 만들지 않고 이 값을 그대로 쓴다 |
| `HUB_SSO_LINK_VERIFY_SECRET` | 계정 확인에 필수 | 허브에서 받은 "연결 확인 키"(32자 이상, client_secret 과 다른 값). 없으면 계정 확인 주소만 404 |
| `HUB_SSO_NONCE_DIR` | 선택 | 계정 확인 재전송 방지 파일을 둘 전용 디렉터리. 워커들이 공유하고 재시작에도 남는 경로 권장. 없으면 시스템 임시 폴더 아래 |
| `HUB_SSO_TOKEN_AUTH_METHOD` | 선택 | `client_secret_basic`(기본) 또는 `client_secret_post` |
| `HUB_SSO_POST_LOGOUT_REDIRECT_URI` | 선택 | 허브까지 로그아웃할 때 돌아올 주소 (`client.logout_url()` 을 쓸 때만) |
| `HUB_SSO_ALLOW_INSECURE_HTTP` | 선택 | `true` 면 http 허브 허용. 개발(`http://localhost:8230/sso`) 전용, 운영 금지 |

필수 네 개가 모두 있어야 켜진다. 하나라도 없으면 세 주소 모두 404, `hub_sso_enabled` 는 False (일부만 있으면 로그에 빠진 이름을 남긴다).

## 콜백 두 개

```python
from wecar_hub_sso import HubVerifyResult
from wecar_hub_sso.flask import HubLoginResult, init_hub_sso


def hub_login(hub_user):
    """(1) 허브가 확인해 준 account_id 의 회원을 기존 방식대로 로그인시킨다."""
    account_id = hub_user.account_id                       # 계정 확인 때 돌려준 값 (문자열)
    user = db.session.get(User, int(account_id)) if account_id.isdigit() else None
    if user is None:
        return HubLoginResult.failure('허브에 연결된 계정을 찾을 수 없습니다.')
    if not user.is_active:                                 # 기존 로그인과 같은 조건
        return HubLoginResult.failure('비활성화된 계정입니다.')
    login_user(user)                                       # 기존 로그인과 같은 방식 + 같은 후처리
    return HubLoginResult.success()                        # 갈 곳을 정하려면 success('/dashboard')


def hub_verify(login_id, password, hub):
    """(2) 아이디·비밀번호가 맞는지만 확인한다. 로그인 세션을 만들지 않는다. 비밀번호를 로그에 남기지 않는다."""
    user = User.query.filter_by(username=login_id).first()
    if user is None or not user.check_password(password):
        return HubVerifyResult.invalid_credentials()       # 아이디가 없든 비밀번호가 틀리든 같은 답
    if not user.is_active:                                 # 아래는 비밀번호가 맞았을 때만
        return HubVerifyResult.inactive()
    return HubVerifyResult.success(str(user.id), user.name, user.username)


init_hub_sso(app, login_handler=hub_login, account_verifier=hub_verify,
             failure_redirect='/login', default_return_to='/dashboard',
             nonce_dir='/app/data/hub-sso-nonce')
```

- 로그인 후 이동: `HubLoginResult.success(주소)` → `return_to` → `default_return_to` 순서.
- 실패하면 `failure_redirect` 로 보내고 안내 문구를 `session['hub_sso_error']` 에 담는다. 템플릿의 `hub_sso_error()` 가 한 번 꺼내 보여 주고 지운다(Flask 의 `flash` 는 쓰지 않아 앱의 다른 안내 문구와 섞이지 않는다).
- `hub_user` 에서 쓸 수 있는 값: `account_id`, `subject`(허브 사용자 ID, 로그용), `name`, `email`, `claims`, `id_token`, `return_to`. 회원은 반드시 `account_id` 로 찾는다(이메일·이름으로 찾지 않는다).
- 계정 연결이 없는 사용자는 허브가 연결 화면에서 처리하므로 콜백까지 오지 않는다.
- 세션 쿠키는 `SameSite=Lax`(Flask 기본 동작)여야 허브에서 돌아오는 요청에 실린다. `Strict` 로 두면 안 된다.
- CSRF 보호(Flask-WTF 등)를 쓰는 앱은 `hub_sso.verify_account` 를 예외로 둔다: `csrf.exempt(app.blueprints['hub_sso'])`.

## 계정 확인 응답

`HubVerifyResult.success(account_id, display=None, login_id=None)` — `account_id` 는 토큰의 `account_id` 가 되는 내부 키(보통 기본키를 문자열로), `display`(≤100자)·`login_id`(≤255자)는 허브 연결 목록에 "로그인 아이디 (표시 이름)" 으로 보일 값이다(선택).

| 상황 | 돌려줄 값 | 허브가 받는 응답 |
|---|---|---|
| 아이디·비밀번호가 맞음 | `HubVerifyResult.success(...)` | `200 {"ok":true,"account_id":"…","display":"…","login_id":"…"}` |
| 아이디가 없거나 비밀번호가 틀림 | `invalid_credentials()` | `200 {"ok":false,"reason":"invalid_credentials"}` |
| 비밀번호는 맞지만 정지·탈퇴 | `inactive()` | `200 {"ok":false,"reason":"inactive"}` |
| 비밀번호는 맞지만 잠김 | `locked()` | `200 {"ok":false,"reason":"locked"}` |
| 비밀번호는 맞지만 허브 연결 불가 | `not_allowed()` | `200 {"ok":false,"reason":"not_allowed"}` |

요청 검사는 패키지가 한다: 서명 없음·틀림·다른 client_id → `401 invalid_signature`, 시각이 ±300초 밖 → `401 stale_request`, 같은 nonce 재사용(660초 동안 기억) → `401 replayed_request`, 본문 형식 오류 → `400 invalid_request`, 확인 함수의 예외 → `500 server_error`.

## Flask 가 아닌 경우 (코어만)

```python
from wecar_hub_sso import HubSsoClient, MappingStateStore, AccountVerifyEndpoint, FileNonceStore

client = HubSsoClient(issuer=..., client_id=..., client_secret=..., redirect_uri=...,
                      state_store=MappingStateStore(request.session))   # 요청의 세션(dict 처럼 쓰는 객체)
url = client.authorization_url('/돌아갈/경로')        # 로그인 시작: 이 주소로 302
hub_user = client.handle_callback(query_dict)        # 콜백: 실패하면 HubSsoError (user_message() 가 화면용 문구)

endpoint = AccountVerifyEndpoint(link_verify_secret, client_id=client_id, nonce_store=FileNonceStore('/전용/디렉터리'))
response = endpoint.handle(raw_body_bytes, headers, verify_function)    # response.status / .headers / .body
```

discovery·JWKS 는 `HubSsoClient` 객체가 사는 동안 메모리에 1시간 캐시하므로 객체를 요청마다 새로 만들지 말고 하나를 계속 쓴다.

## 확인

```sh
pip install -e '.[test]'
pytest                                                  # 전체 (가짜 허브로 프로토콜 전부)
HUB_SSO_PHP_LIB=/경로/wecarhub-sso-client pytest tests/test_php_compat.py   # PHP 라이브러리와 교차 확인 (php 필요)
```

`tests/test_php_compat.py` 는 같은 입력을 PHP 라이브러리와 이 패키지에 넣어 서명 값, 계정 확인 응답(상태 코드·본문), id_token 판정, return_to 판정이 같은지 본다.

## PHP 라이브러리와 다른 점

- 계정 확인 nonce 저장: PHP 는 캐시에 "읽고 → 쓰기", 여기는 파일을 "없을 때만 만들기"로 원자적으로 처리한다(`FileNonceStore`). 판정 결과는 같다.
- return_to: PHP 와 같은 규칙. Flask 어댑터는 쿠키 세션에 담기 때문에 512자를 넘는 값은 무시한다.
- Flask 어댑터는 id_token 을 기본으로는 세션에 두지 않는다(쿠키 세션이 커진다). 허브 로그아웃까지 하려면 `store_id_token=True`.
- 파일 캐시(discovery·JWKS)는 없다. 메모리 캐시만 있고, 다른 저장소가 필요하면 `Cache` 를 구현해 넘긴다.

## 라이선스

위카모빌리티 서비스 연동용으로 공개한 코드다. 별도 허락 없이 다른 용도로 쓰거나 재배포할 수 없다(proprietary).
