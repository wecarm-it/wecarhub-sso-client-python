"""허브 SSO 예외. user_message() 는 로그인 화면에 그대로 보여도 되는 문구다 (PHP 라이브러리와 같은 문구)."""

from typing import Optional


class HubSsoError(Exception):
    """허브 로그인 처리 중 생기는 모든 오류의 부모."""

    def user_message(self) -> str:
        return "허브 로그인에 실패했습니다. 잠시 후 다시 시도해 주세요."


class ConfigurationError(HubSsoError):
    """설정값이 비었거나 잘못됨."""

    def user_message(self) -> str:
        return "허브 로그인 설정이 올바르지 않습니다. 관리자에게 문의해 주세요."


class HttpRequestError(HubSsoError):
    """허브와 통신하지 못함 (discovery·JWKS·토큰 요청)."""

    def user_message(self) -> str:
        return "허브에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요."


class HubError(HubSsoError):
    """허브가 콜백으로 error 파라미터를 돌려줌 (예: access_denied)."""

    def __init__(self, error: str, error_description: Optional[str] = None) -> None:
        self.error = error
        self.error_description = error_description
        super().__init__(
            "허브가 오류를 돌려주었습니다: "
            + error
            + (" (" + error_description + ")" if error_description is not None else "")
        )

    def user_message(self) -> str:
        if self.error == "access_denied":
            return "허브에서 로그인이 거부되었습니다."
        return "허브 로그인 중 오류가 발생했습니다. 다시 시도해 주세요."


class InvalidStateError(HubSsoError):
    """state 없음·불일치·재사용·만료."""

    def user_message(self) -> str:
        return "로그인 요청이 만료되었거나 올바르지 않습니다. 처음부터 다시 시도해 주세요."


class InvalidCallbackError(HubSsoError):
    """콜백에 code 가 없음."""


class TokenRequestError(HubSsoError):
    """토큰 교환 실패."""

    def __init__(
        self,
        message: str,
        status_code: int = 0,
        error: Optional[str] = None,
        error_description: Optional[str] = None,
    ) -> None:
        self.status_code = status_code
        self.error = error
        self.error_description = error_description
        super().__init__(message)


class InvalidIdTokenError(HubSsoError):
    """id_token 검증 실패 (서명·iss·aud·exp·nonce 등)."""


class MissingAccountIdError(HubSsoError):
    """id_token 에 account_id 가 없음 = 허브에 이 사용자의 이 서비스 계정 연결이 없음.

    허브는 연결이 없는 사용자에게 code 를 주지 않으므로 정상 흐름에서는 생기지 않는다(방어용).
    """

    def __init__(self, subject: Optional[str]) -> None:
        self.subject = subject
        super().__init__(
            "id_token 에 account_id 클레임이 없습니다 (허브 사용자 sub=" + (subject or "?") + ")."
        )

    def user_message(self) -> str:
        return (
            "이 서비스에 연결된 계정이 없습니다. 위카 허브의 서비스 바로가기에서 계정을 연결하거나 "
            "허브 관리자에게 문의해 주세요."
        )
