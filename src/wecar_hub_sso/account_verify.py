"""계정 연결 확인 엔드포인트 (허브 → 서비스, 서버 간). PHP AccountVerify\\AccountVerifyEndpoint 와 같은 동작.

허브 화면에서 직원이 이 서비스의 아이디·비밀번호를 입력하면 허브가 서비스의 "계정 확인 주소"로 POST 한다.
AccountVerifyEndpoint 가 서명·시각·재전송을 검사한 뒤 서비스의 확인 함수를 부르고, 허브에 돌려줄 응답을 만든다.

요청: Content-Type application/json, 본문 {"login_id","password","hub_sub","hub_email","timestamp","nonce"}
  헤더 X-Hub-Client-Id, X-Hub-Timestamp(유닉스 초), X-Hub-Signature: sha256=hex(HMAC-SHA256(키, timestamp + "." + 원시 본문))
응답 (JSON):
  200 {"ok":true,"account_id":"…","display":"…","login_id":"…"} / 200 {"ok":false,"reason":"invalid_credentials|not_allowed|inactive|locked"}
  400 {"ok":false,"error":"invalid_request"}       본문 형식 오류
  401 {"ok":false,"error":"invalid_signature"}     서명 없음·틀림, 다른 client_id
  401 {"ok":false,"error":"stale_request"}         시각이 허용 오차(기본 ±300초) 밖
  401 {"ok":false,"error":"replayed_request"}      이미 쓴 nonce (nonce 저장소를 줬을 때)
  500 {"ok":false,"error":"server_error"}          확인 함수가 예외를 던짐·형식에 맞지 않는 값을 돌려줌

비밀번호는 확인 함수에만 넘기고 응답·로그·예외 메시지 어디에도 넣지 않는다. 확인 함수 쪽도 같게 할 것.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Mapping, Optional

from .exceptions import ConfigurationError

SIGNATURE_HEADER = "X-Hub-Signature"
TIMESTAMP_HEADER = "X-Hub-Timestamp"
CLIENT_ID_HEADER = "X-Hub-Client-Id"
MAX_BODY_BYTES = 16384

_logger = logging.getLogger("wecar_hub_sso")

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_TIMESTAMP = re.compile(r"[0-9]{1,12}")
_NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}")


class HubVerifyResult:
    """계정 확인 결과 — 서비스의 확인 함수가 돌려준다.

        return HubVerifyResult.success(str(user.id), user.name, user.username)  # 아이디·비밀번호가 맞고 허브 연결을 허용
        return HubVerifyResult.invalid_credentials()   # 아이디가 없거나 비밀번호가 틀림 (둘을 구분하지 말 것)
        return HubVerifyResult.not_allowed()           # 비밀번호는 맞지만 허브 연결을 허용하지 않는 계정
        return HubVerifyResult.inactive()              # 비밀번호는 맞지만 정지·탈퇴·승인 대기
        return HubVerifyResult.locked()                # 비밀번호는 맞지만 잠긴 계정

    inactive·locked·not_allowed 는 비밀번호가 맞았을 때만 쓴다. 비밀번호가 틀렸으면 항상 invalid_credentials()
    (아이디가 있는지·상태가 어떤지를 비밀번호 없이 알아낼 수 없게).
    """

    INVALID_CREDENTIALS = "invalid_credentials"
    NOT_ALLOWED = "not_allowed"
    INACTIVE = "inactive"
    LOCKED = "locked"
    REASONS = (INVALID_CREDENTIALS, NOT_ALLOWED, INACTIVE, LOCKED)

    def __init__(
        self,
        account_id: Optional[str],
        display: Optional[str],
        reason: Optional[str],
        login_id: Optional[str] = None,
    ) -> None:
        self.account_id = account_id
        self.display = display
        self.reason = reason
        self.login_id = login_id

    @classmethod
    def success(
        cls, account_id: str, display: Optional[str] = None, login_id: Optional[str] = None
    ) -> "HubVerifyResult":
        """account_id: 이 서비스의 불변·유일한 계정 ID (보통 기본키, 문자열). 1~191자, 제어문자 불가.
        display: 허브 화면에 보여 줄 이름(선택, 최대 100자). login_id: 이 서비스의 로그인 아이디(선택, 최대 255자) —
        허브가 연결 목록에 "로그인 아이디 (표시 이름)" 으로 보여 준다. 토큰의 account_id 는 항상 account_id 다.
        """
        if not isinstance(account_id, str):
            raise ValueError("계정 ID 는 문자열이어야 합니다 (예: str(user.id)).")

        account_id = account_id.strip()

        if not cls.is_valid_account_id(account_id):
            raise ValueError("계정 ID 는 1~191자 문자열이어야 하고 제어문자를 넣을 수 없습니다.")

        return cls(account_id, _clean(display, 100), None, _clean(login_id, 255))

    @classmethod
    def invalid_credentials(cls) -> "HubVerifyResult":
        return cls(None, None, cls.INVALID_CREDENTIALS)

    @classmethod
    def not_allowed(cls) -> "HubVerifyResult":
        return cls(None, None, cls.NOT_ALLOWED)

    @classmethod
    def inactive(cls) -> "HubVerifyResult":
        return cls(None, None, cls.INACTIVE)

    @classmethod
    def locked(cls) -> "HubVerifyResult":
        return cls(None, None, cls.LOCKED)

    @classmethod
    def failure(cls, reason: str) -> "HubVerifyResult":
        if reason not in cls.REASONS:
            raise ValueError("실패 사유는 " + ", ".join(cls.REASONS) + " 중 하나여야 합니다.")
        return cls(None, None, reason)

    @property
    def is_success(self) -> bool:
        return self.account_id is not None

    def to_dict(self) -> Dict[str, Any]:
        """허브에 돌려줄 응답 본문."""
        if self.is_success:
            body: Dict[str, Any] = {"ok": True, "account_id": self.account_id}
            if self.display is not None:
                body["display"] = self.display
            if self.login_id is not None:
                body["login_id"] = self.login_id
            return body
        return {"ok": False, "reason": self.reason}

    @staticmethod
    def is_valid_account_id(account_id: str) -> bool:
        return account_id != "" and len(account_id) <= 191 and _CONTROL.search(account_id) is None


def _clean(value: Optional[str], length: int) -> Optional[str]:
    if value is None:
        return None
    value = _CONTROL.sub("", str(value)).strip()
    return value[:length] if value != "" else None


class VerifyResponse:
    """확인 엔드포인트가 허브에 돌려줄 HTTP 응답 (상태 코드, 헤더, JSON 본문)."""

    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
    }

    def __init__(self, status: int, data: Dict[str, Any]) -> None:
        self.status = status
        self.data = data

    @property
    def body(self) -> str:
        return json.dumps(self.data, ensure_ascii=False, separators=(",", ":"))


class NonceStore:
    """재전송 방지용 nonce 저장소 인터페이스."""

    def claim(self, key: str, ttl_seconds: int, now: int) -> bool:
        """key 를 처음 보면 ttl_seconds 동안 기억하고 True, 이미 기억하고 있으면 False. 원자적이어야 한다."""
        raise NotImplementedError


class MemoryNonceStore(NonceStore):
    """프로세스 메모리 저장소. 워커(프로세스)가 하나일 때와 테스트에만 쓴다."""

    def __init__(self) -> None:
        self._items: Dict[str, int] = {}
        self._lock = threading.Lock()

    def claim(self, key: str, ttl_seconds: int, now: int) -> bool:
        with self._lock:
            for stored in [name for name, expires in self._items.items() if expires < now]:
                del self._items[stored]
            if key in self._items:
                return False
            self._items[key] = now + ttl_seconds
            return True


class FileNonceStore(NonceStore):
    """디렉터리에 nonce 하나당 파일 하나. 같은 디렉터리를 보는 여러 워커·프로세스가 함께 쓸 수 있다.

    파일을 "없을 때만 만들기"(O_EXCL)로 만들어 두 요청이 동시에 와도 하나만 통과한다.
    디렉터리는 이 용도 전용으로 두고(웹에서 보이지 않는 곳), 컨테이너라면 워커들이 공유하는 경로를 준다.
    """

    #: 만료된 파일 청소 간격(초)
    SWEEP_INTERVAL = 300

    def __init__(self, directory: str) -> None:
        directory = str(directory).rstrip("/\\") if directory else ""

        if directory == "":
            raise ConfigurationError("FileNonceStore 디렉터리가 비어 있습니다.")

        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        except OSError:
            raise ConfigurationError("FileNonceStore 디렉터리를 만들 수 없습니다: " + directory) from None

        self._directory = directory
        self._last_sweep = 0

    def claim(self, key: str, ttl_seconds: int, now: int) -> bool:
        self._sweep(now)

        path = os.path.join(self._directory, "hub-sso-" + hashlib.sha256(key.encode("utf-8")).hexdigest() + ".nonce")

        for _ in range(2):
            try:
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                if not self._remove_if_expired(path, now):
                    return False
                continue

            with os.fdopen(descriptor, "w") as handle:
                handle.write(str(now + ttl_seconds))
            return True

        return False

    def _remove_if_expired(self, path: str, now: int) -> bool:
        """만료된 파일이면 지우고 True. 읽을 수 없는 파일은 방금 만들어지는 중일 수 있으므로 mtime 으로 판단한다."""
        try:
            with open(path, "r") as handle:
                expires = int(handle.read().strip() or "0")
            if expires == 0:
                # 다른 워커가 방금 만들고 아직 쓰기 전일 수 있다 — 파일이 하루 넘게 묵었을 때만 버린다
                expires = int(os.path.getmtime(path)) + 86400
        except (OSError, ValueError):
            return False

        if expires >= now:
            return False

        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError:
            return False

        return True

    def _sweep(self, now: int) -> None:
        if now - self._last_sweep < self.SWEEP_INTERVAL and now >= self._last_sweep:
            return

        self._last_sweep = now

        try:
            names = os.listdir(self._directory)
        except OSError:
            return

        for name in names:
            if name.startswith("hub-sso-") and name.endswith(".nonce"):
                self._remove_if_expired(os.path.join(self._directory, name), now)


def default_nonce_directory() -> str:
    """nonce 디렉터리를 정하지 않았을 때 쓰는 곳 (시스템 임시 폴더 아래). 재시작에도 남는 전용 경로를 주는 편이 낫다."""
    return os.path.join(tempfile.gettempdir(), "wecar-hub-sso-nonce")


def sign(secret: str, timestamp: str, raw_body: bytes) -> str:
    """서명 값: "sha256=" + hex(HMAC-SHA256(키, timestamp + "." + 원시 본문)). 허브와 같은 계산."""
    if isinstance(raw_body, str):
        raw_body = raw_body.encode("utf-8")
    message = str(timestamp).encode("utf-8") + b"." + raw_body
    return "sha256=" + hmac.new(secret.strip().encode("utf-8"), message, hashlib.sha256).hexdigest()


def _default_log(event: str, context: Dict[str, Any], exception: Optional[BaseException] = None) -> None:
    # 예외 객체(추적 정보)는 남기지 않는다 — 인자에 비밀번호가 들어 있을 수 있다
    _logger.warning("[hub-sso] 계정 확인 %s %s", event, json.dumps(context, ensure_ascii=False))


class AccountVerifyEndpoint:
    """
    secret:      허브 관리자에게 받은 연결 확인 키 (32자 이상, client_secret 과 다른 값)
    client_id:   (선택) 주면 X-Hub-Client-Id 가 같아야 한다
    tolerance:   허브 요청 시각 허용 오차(초), 기본 300 (30~3600)
    nonce_store: 재전송 방지용 NonceStore (권장). 없으면 시각 검사만 한다
    logger:      (선택) function(event, context, exception) — 거절·예외 기록
    clock:       현재 시각(초)을 돌려주는 함수 (테스트용)
    """

    def __init__(
        self,
        secret: str,
        *,
        client_id: Optional[str] = None,
        tolerance: int = 300,
        nonce_store: Optional[NonceStore] = None,
        logger: Optional[Callable[..., None]] = None,
        clock: Optional[Callable[[], int]] = None,
    ) -> None:
        secret = secret.strip() if isinstance(secret, str) else ""

        if len(secret.encode("utf-8")) < 32:
            raise ConfigurationError(
                "연결 확인 키(link verify secret)가 비었거나 너무 짧습니다. 허브 관리자에게 받은 값을 넣으세요."
            )

        tolerance = int(tolerance)
        if tolerance < 30 or tolerance > 3600:
            raise ConfigurationError("tolerance 는 30~3600 초 사이여야 합니다.")

        self._secret = secret
        self._client_id = client_id.strip() if isinstance(client_id, str) and client_id.strip() != "" else None
        self._tolerance = tolerance
        self._nonce_store = nonce_store
        self._logger = logger if callable(logger) else _default_log
        self._clock = clock if clock is not None else (lambda: int(time.time()))

    def handle(
        self,
        raw_body: bytes,
        headers: Mapping[str, Any],
        verifier: Callable[[str, str, Dict[str, Any]], Any],
    ) -> VerifyResponse:
        """허브 요청 하나를 처리한다.

        raw_body: 원시 요청 본문(bytes). 파싱한 값을 다시 인코딩하면 서명이 맞지 않는다 (Flask: request.get_data())
        headers:  요청 헤더 (이름 대소문자 무관)
        verifier: function(login_id, password, hub) -> HubVerifyResult | str | None
                  문자열 = 성공(계정 ID), None = invalid_credentials.
                  hub = {'sub': 허브 사용자 ID, 'email': 허브 이메일 또는 None, 'client_id': …}
        """
        if isinstance(raw_body, str):
            raw_body = raw_body.encode("utf-8")

        normalized: Dict[str, str] = {}
        for name, value in dict(headers).items():
            if isinstance(value, (list, tuple)):
                value = value[0] if value else None
            if isinstance(name, str) and isinstance(value, str):
                normalized[name.replace("_", "-").lower()] = value.strip()

        if len(raw_body) > MAX_BODY_BYTES:
            return self._reject(400, "invalid_request", "body_too_large")

        timestamp = normalized.get(TIMESTAMP_HEADER.lower(), "")
        signature = normalized.get(SIGNATURE_HEADER.lower(), "")
        client_id = normalized.get(CLIENT_ID_HEADER.lower(), "")

        if timestamp == "" or signature == "":
            return self._reject(401, "invalid_signature", "missing_signature")

        if _TIMESTAMP.fullmatch(timestamp) is None:
            return self._reject(401, "invalid_signature", "malformed_timestamp")

        if not _equals(sign(self._secret, timestamp, raw_body), signature):
            return self._reject(401, "invalid_signature", "signature_mismatch")

        if self._client_id is not None and not _equals(self._client_id, client_id):
            return self._reject(401, "invalid_signature", "client_id_mismatch")

        now = int(self._clock())

        if abs(now - int(timestamp)) > self._tolerance:
            return self._reject(401, "stale_request", "timestamp_out_of_range")

        payload = _parse_payload(raw_body, int(timestamp))

        if payload is None:
            return self._reject(400, "invalid_request", "malformed_body")

        if self._nonce_store is not None:
            # 허용 오차 앞뒤 전체 동안 기억하면 같은 요청을 다시 받아들일 틈이 없다
            if not self._nonce_store.claim("hub-verify-nonce:" + payload["nonce"], self._tolerance * 2 + 60, now):
                return self._reject(401, "replayed_request", "nonce_reused")

        hub = {
            "sub": payload["hub_sub"],
            "email": payload["hub_email"],
            "client_id": client_id if client_id != "" else None,
        }

        try:
            result = verifier(payload["login_id"], payload["password"], hub)
        except Exception as exception:  # noqa: BLE001 — 확인 함수의 어떤 오류든 500 으로
            # 예외 메시지·추적 정보에는 비밀번호가 섞일 수 있으므로 기본 로그에는 종류만 남긴다
            self._log("exception", {"exception": type(exception).__name__, "hub_sub": payload["hub_sub"]}, exception)
            return VerifyResponse(500, {"ok": False, "error": "server_error"})

        if result is None:
            result = HubVerifyResult.invalid_credentials()
        elif isinstance(result, str):
            if not HubVerifyResult.is_valid_account_id(result.strip()):
                self._log("invalid_result", {"type": "str", "hub_sub": payload["hub_sub"]})
                return VerifyResponse(500, {"ok": False, "error": "server_error"})
            result = HubVerifyResult.success(result)
        elif not isinstance(result, HubVerifyResult):
            self._log("invalid_result", {"type": type(result).__name__, "hub_sub": payload["hub_sub"]})
            return VerifyResponse(500, {"ok": False, "error": "server_error"})

        return VerifyResponse(200, result.to_dict())

    def _reject(self, status: int, error: str, detail: str) -> VerifyResponse:
        self._log("rejected", {"status": status, "error": error, "detail": detail})
        return VerifyResponse(status, {"ok": False, "error": error})

    def _log(self, event: str, context: Dict[str, Any], exception: Optional[BaseException] = None) -> None:
        try:
            self._logger(event, context, exception)
        except Exception:  # noqa: BLE001 — 로그 실패로 응답이 바뀌지 않게 한다
            pass


def _equals(expected: str, given: str) -> bool:
    return hmac.compare_digest(expected.encode("utf-8"), given.encode("utf-8", "replace"))


def _byte_length(value: str) -> int:
    return len(value.encode("utf-8"))


def _parse_payload(raw_body: bytes, timestamp: int) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(raw_body.decode("utf-8"))
    except (ValueError, RecursionError):
        return None

    if not isinstance(data, dict):
        return None

    for key in ("login_id", "password", "hub_sub", "nonce"):
        if not isinstance(data.get(key), str) or data[key] == "":
            return None

    try:
        # 짝이 맞지 않는 서러게이트처럼 UTF-8 로 쓸 수 없는 문자열은 받지 않는다
        if (
            _byte_length(data["login_id"]) > 255
            or _byte_length(data["password"]) > 1024
            or _byte_length(data["hub_sub"]) > 64
            or (isinstance(data.get("hub_email"), str) and _byte_length(data["hub_email"]) > 255)
        ):
            return None
    except UnicodeEncodeError:
        return None

    if _NONCE.fullmatch(data["nonce"]) is None:
        return None

    # 본문의 시각은 헤더와 같아야 한다 (서명은 둘 다 덮지만, 어긋난 요청은 받지 않는다)
    body_timestamp = data.get("timestamp")
    if isinstance(body_timestamp, bool) or not isinstance(body_timestamp, int) or body_timestamp != timestamp:
        return None

    email = data.get("hub_email")
    if email is not None and not isinstance(email, str):
        return None

    return {
        "login_id": data["login_id"],
        "password": data["password"],
        "hub_sub": data["hub_sub"],
        "hub_email": email,
        "nonce": data["nonce"],
    }
