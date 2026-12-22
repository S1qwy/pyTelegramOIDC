"""Telegram Login with PKCE and server-side OpenID Connect verification."""

from __future__ import annotations

import asyncio
import math
import re
import secrets
import threading
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from types import TracebackType
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from ._keys import KeyCache
from ._verification import SUPPORTED_ALGORITHMS, decode_user, read_header
from .exceptions import (
    ConfigurationError,
    JWKSFetchError,
    StateMismatchError,
    TokenExchangeError,
)
from .models import AuthRequestParams, TelegramUser, TokenResponse
from .utils import generate_pkce_pair, generate_state

_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")
_SCOPE = re.compile(r"[\x21\x23-\x5B\x5D-\x7E]+")  # RFC 6749 scope-token


def _check_redirect_uri(uri: str) -> None:
    try:
        if not isinstance(uri, str) or re.search(r"[\s\\#\x00-\x1f\x7f]", uri):
            raise ValueError
        parsed = urlsplit(uri)
        loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.port == 0
            or not (parsed.scheme == "https" or (parsed.scheme == "http" and loopback))
        ):
            raise ValueError
    except ValueError:
        raise ConfigurationError(
            "Use an absolute HTTPS redirect URI without credentials or a fragment. "
            "HTTP is allowed only on loopback."
        ) from None


def _scopes(scopes: Sequence[str] | None, algorithm: str) -> str:
    minimal = algorithm in {"EdDSA", "ES256K"}
    if scopes is None:
        return "openid" if minimal else "openid profile"
    if (
        not isinstance(scopes, Sequence)
        or isinstance(scopes, (str, bytes))
        or any(not isinstance(scope, str) or not _SCOPE.fullmatch(scope) for scope in scopes)
    ):
        raise ConfigurationError("Pass scopes as a sequence of individual scope names.")
    unique = dict.fromkeys(["openid", *scopes])
    if minimal and len(unique) > 1:
        raise ConfigurationError("Telegram requires openid alone with EdDSA or ES256K.")
    return " ".join(unique)


class TelegramAsyncOIDCClient:
    """Verify Telegram ID tokens or run an authorization code flow.

    For multiple requests, use one async context per application event loop.
    A supplied http_client remains owned by the caller.
    """

    AUTH_URL = "https://oauth.telegram.org/auth"
    TOKEN_URL = "https://oauth.telegram.org/token"
    JWKS_URL = "https://oauth.telegram.org/.well-known/jwks.json"
    ISSUER = "https://oauth.telegram.org"

    def __init__(
        self,
        client_id: str | int,
        client_secret: str | None = None,
        redirect_uri: str | None = None,
        *,
        algorithm: str = "RS256",
        leeway: int = 0,
        timeout: float = 10.0,
        jwks_ttl: int = 300,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if (
            isinstance(client_id, bool)
            or not isinstance(client_id, (str, int))
            or not re.fullmatch(r"[1-9][0-9]*", str(client_id))
        ):
            raise ConfigurationError("Use the numeric Client ID from BotFather.")
        if client_secret is not None and (
            not isinstance(client_secret, str) or not client_secret.strip()
        ):
            raise ConfigurationError("The client secret cannot be blank.")
        if redirect_uri is not None:
            _check_redirect_uri(redirect_uri)
        if not isinstance(algorithm, str) or algorithm not in SUPPORTED_ALGORITHMS:
            raise ConfigurationError("Use RS256, ES256, EdDSA or ES256K.")
        if type(leeway) is not int or leeway < 0:
            raise ConfigurationError("leeway must be a non-negative number of seconds.")
        if type(jwks_ttl) is not int or jwks_ttl <= 0:
            raise ConfigurationError("jwks_ttl must be a positive number of seconds.")
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
            raise ConfigurationError("timeout must be a positive finite number of seconds.")

        self.client_id = str(client_id)
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.algorithm = algorithm
        self.leeway = leeway
        self.timeout = timeout
        self._http = http_client
        self._owns_http = http_client is None
        self._entered = False
        self._async_cache = KeyCache(algorithm, jwks_ttl)
        self._sync_cache = KeyCache(algorithm, jwks_ttl)
        self._async_lock = asyncio.Lock()
        self._sync_lock = threading.Lock()

    async def __aenter__(self) -> TelegramAsyncOIDCClient:
        if self._entered:
            raise ConfigurationError("Use a single async context per client.")
        if self._http is None:
            self._http = httpx.AsyncClient()
        self._entered = True
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Release the connection pool created by this client, if any."""
        self._entered = False
        if self._owns_http and self._http is not None:
            http, self._http = self._http, None
            await http.aclose()

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[httpx.AsyncClient]:
        if self._http is not None:
            if self._http.is_closed:
                raise ConfigurationError("The supplied HTTP client is closed.")
            yield self._http
        else:
            # One-shot calls outside an async context need no manual cleanup.
            async with httpx.AsyncClient() as http:
                yield http

    def get_auth_request(
        self,
        scopes: Sequence[str] | None = None,
        state: str | None = None,
        *,
        nonce: str | None = None,
    ) -> AuthRequestParams:
        """Build a redirect. Keep the returned request in a one-use server-side session."""
        if self.redirect_uri is None:
            raise ConfigurationError("Set redirect_uri to start a redirect login.")
        if state is None:
            state = generate_state()
        if not isinstance(state, str) or not state.strip():
            raise ConfigurationError("state cannot be blank.")
        if nonce is not None and (not isinstance(nonce, str) or not nonce.strip()):
            raise ConfigurationError("nonce cannot be blank.")
        verifier, challenge = generate_pkce_pair()
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": _scopes(scopes, self.algorithm),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if nonce is not None:
            params["nonce"] = nonce
        return AuthRequestParams(
            auth_url=f"{self.AUTH_URL}?{urlencode(params)}",
            state=state,
            code_verifier=verifier,
            nonce=nonce,
        )

    async def exchange_code_for_token(self, code: str, code_verifier: str) -> TokenResponse:
        """Exchange a single-use code. This low-level call does not verify the ID token."""
        if self.client_secret is None or self.redirect_uri is None:
            raise ConfigurationError("Code exchange requires client_secret and redirect_uri.")
        if not isinstance(code, str) or not code.strip():
            raise TokenExchangeError("Missing authorization code.")
        if not isinstance(code_verifier, str) or not _VERIFIER.fullmatch(code_verifier):
            raise TokenExchangeError("Invalid PKCE verifier.")
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "client_id": self.client_id,
            "code_verifier": code_verifier,
        }
        try:
            async with self._session() as http:
                response = await http.post(
                    self.TOKEN_URL,
                    auth=(self.client_id, self.client_secret),
                    data=data,
                    timeout=self.timeout,
                    follow_redirects=False,
                )
        except httpx.HTTPError:
            raise TokenExchangeError("The Telegram token request failed.") from None
        if response.status_code != 200:
            raise TokenExchangeError(
                "Telegram declined the token request.", status_code=response.status_code
            )
        try:
            return TokenResponse.model_validate(response.json(), strict=True)
        except (ValueError, RecursionError):
            raise TokenExchangeError("Invalid Telegram token response.", status_code=200) from None

    async def complete_login(
        self, *, code: str, state: str, request: AuthRequestParams
    ) -> TelegramUser:
        """Check callback state, exchange the code and verify the resulting identity.

        Consume the original request in the browser's server-side session before calling.
        """
        if (
            not isinstance(state, str)
            or not state
            or not secrets.compare_digest(state.encode(), request.state.encode())
        ):
            raise StateMismatchError("Missing or mismatched login state.")
        tokens = await self.exchange_code_for_token(code, request.code_verifier)
        return await self.validate_id_token_async(tokens.id_token, nonce=request.nonce)

    def _decode(self, token: str, key: jwt.PyJWK, nonce: str | None) -> TelegramUser:
        return decode_user(
            token,
            key,
            client_id=self.client_id,
            issuer=self.ISSUER,
            algorithm=self.algorithm,
            nonce=nonce,
            leeway=self.leeway,
        )

    async def validate_id_token_async(
        self, id_token: str, *, nonce: str | None = None
    ) -> TelegramUser:
        """Verify an ID token, fetching Telegram's public keys asynchronously as needed."""
        kid = read_header(id_token, self.algorithm)
        async with self._async_lock:
            key = self._async_cache.lookup(kid)
            if key is None:
                try:
                    async with self._session() as http:
                        response = await http.get(
                            self.JWKS_URL, auth=None, timeout=self.timeout, follow_redirects=False
                        )
                except httpx.HTTPError:
                    self._async_cache.failed()
                    raise JWKSFetchError("Cannot load Telegram signing keys.") from None
                key = self._async_cache.update(response, kid)
        return self._decode(id_token, key, nonce)

    def validate_id_token(self, id_token: str, *, nonce: str | None = None) -> TelegramUser:
        """Synchronous compatibility API. Use validate_id_token_async in an event loop."""
        kid = read_header(id_token, self.algorithm)
        with self._sync_lock:
            key = self._sync_cache.lookup(kid)
            if key is None:
                try:
                    response = httpx.get(
                        self.JWKS_URL, timeout=self.timeout, follow_redirects=False
                    )
                except httpx.HTTPError:
                    self._sync_cache.failed()
                    raise JWKSFetchError("Cannot load Telegram signing keys.") from None
                key = self._sync_cache.update(response, kid)
        return self._decode(id_token, key, nonce)
