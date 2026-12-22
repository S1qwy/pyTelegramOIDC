"""Async Telegram Login and OpenID Connect for Python."""

from ._version import __version__
from .client import TelegramAsyncOIDCClient
from .exceptions import (
    ConfigurationError,
    JWKSFetchError,
    NonceMismatchError,
    StateMismatchError,
    TelegramOIDCException,
    TokenExchangeError,
    TokenValidationError,
)
from .models import AuthRequestParams, TelegramUser, TokenResponse
from .utils import generate_nonce, generate_pkce_pair, generate_state

__all__ = [
    "AuthRequestParams",
    "ConfigurationError",
    "JWKSFetchError",
    "NonceMismatchError",
    "StateMismatchError",
    "TelegramAsyncOIDCClient",
    "TelegramOIDCException",
    "TelegramUser",
    "TokenExchangeError",
    "TokenResponse",
    "TokenValidationError",
    "__version__",
    "generate_nonce",
    "generate_pkce_pair",
    "generate_state",
]
