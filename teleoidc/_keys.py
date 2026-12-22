"""Per-client signing key cache for the fixed Telegram JWKS endpoint."""

from time import monotonic
from typing import Any

import httpx
import jwt

from ._verification import select_key
from .exceptions import JWKSFetchError, TokenValidationError


class KeyCache:
    """Call under the owning client's lock, including the fetch between lookup and update."""

    def __init__(self, algorithm: str, ttl: int) -> None:
        self.algorithm = algorithm
        self.ttl = ttl
        self._document: dict[str, Any] | None = None
        self._expires_at = 0.0
        self._retry_after = 0.0
        self._refresh_after = 0.0
        self._keys: dict[str, jwt.PyJWK] = {}

    def lookup(self, kid: str) -> jwt.PyJWK | None:
        """Return None if the caller should fetch a new key set."""
        now = monotonic()
        if self._document is not None and now < self._expires_at:
            if kid in self._keys:
                return self._keys[kid]
            key = select_key(self._document, kid, self.algorithm)
            if key is not None:
                self._keys[kid] = key
                return key
            if now < self._refresh_after:
                raise TokenValidationError("Unknown ID token signing key.")
            # Allow one immediate rotation refresh. Bound subsequent misses across all kids.
            self._refresh_after = now + 30
        if now < self._retry_after:
            raise JWKSFetchError("Telegram signing keys are temporarily unavailable.")
        return None

    def failed(self) -> None:
        """Slow retries on provider outages without serving expired keys."""
        self._retry_after = monotonic() + 5

    def update(self, response: httpx.Response, kid: str) -> jwt.PyJWK:
        try:
            if response.status_code != 200:
                raise JWKSFetchError("Telegram signing key request failed.")
            try:
                document = response.json()
            except (ValueError, RecursionError):
                raise JWKSFetchError("Invalid Telegram signing key response.") from None
            key = select_key(document, kid, self.algorithm)
        except JWKSFetchError:
            self.failed()
            raise
        except TokenValidationError:
            # A real key ID for another algorithm must not force a fetch on every call.
            self._store(document)
            raise

        self._store(document)
        if key is None:
            self._refresh_after = monotonic() + 30
            raise TokenValidationError("Unknown ID token signing key.")
        self._keys[kid] = key
        return key

    def _store(self, document: dict[str, Any]) -> None:
        self._document = document
        self._expires_at = monotonic() + self.ttl
        self._keys.clear()
