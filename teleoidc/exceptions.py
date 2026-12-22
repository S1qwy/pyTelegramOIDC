"""Public errors. No exception includes a token, callback URL or response body."""


class TelegramOIDCException(Exception):
    """Base class for library errors."""


class ConfigurationError(TelegramOIDCException):
    """The client settings or authorization parameters are invalid."""


class StateMismatchError(TelegramOIDCException):
    """The callback did not match the saved login attempt."""


class TokenExchangeError(TelegramOIDCException):
    """The code could not be exchanged for a usable token response."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class TokenValidationError(TelegramOIDCException):
    """The ID token could not be verified."""


class NonceMismatchError(TokenValidationError):
    """The expected nonce is absent or does not match the token."""


class JWKSFetchError(TokenValidationError):
    """Telegram's signing keys are unavailable or invalid."""
