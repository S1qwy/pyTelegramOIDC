"""Network-independent checks shared by sync and async Telegram Login clients."""

import re
import secrets
from typing import Any

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.exceptions import PyJWTError

from .exceptions import JWKSFetchError, NonceMismatchError, TokenValidationError
from .models import TelegramUser

_KEY_TYPES = {
    "RS256": ("RSA", None),
    "ES256": ("EC", "P-256"),
    "EdDSA": ("OKP", "Ed25519"),
    "ES256K": ("EC", "secp256k1"),
}
SUPPORTED_ALGORITHMS = frozenset(_KEY_TYPES)
_COMPACT_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_UNSUPPORTED_HEADERS = frozenset({"crit", "b64", "jwk", "jku", "x5u", "x5c", "enc"})


def read_header(id_token: str, algorithm: str) -> str:
    """Extract only the key ID from an untrusted token, before any network access."""
    if (
        not isinstance(id_token, str)
        or len(id_token) > 16 * 1024
        or not _COMPACT_JWT.fullmatch(id_token)
    ):
        raise TokenValidationError("Malformed ID token.")
    try:
        header = jwt.get_unverified_header(id_token)
    except (PyJWTError, ValueError, TypeError, RecursionError):
        raise TokenValidationError("Malformed ID token header.") from None

    if algorithm not in SUPPORTED_ALGORITHMS or header.get("alg") != algorithm:
        raise TokenValidationError("Unexpected ID token signing algorithm.")
    token_type = header.get("typ", "JWT")
    if (
        not isinstance(token_type, str)
        or token_type.lower() not in ("jwt", "application/jwt")
        or not _UNSUPPORTED_HEADERS.isdisjoint(header)
    ):
        raise TokenValidationError("Unsupported ID token header.")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise TokenValidationError("Missing or invalid ID token key ID.")
    return kid


def select_key(jwks: dict[str, Any], kid: str, algorithm: str) -> jwt.PyJWK | None:
    """Return None only for a key ID absent from the provider's current key set."""
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        raise JWKSFetchError("Invalid Telegram signing key set.")

    matched = None
    for candidate in keys:
        key_id = candidate.get("kid") if isinstance(candidate, dict) else None
        if not isinstance(key_id, str) or not key_id.strip():
            raise JWKSFetchError("Missing or invalid Telegram signing key ID.")
        if key_id == kid:
            if matched is not None:
                raise JWKSFetchError("Ambiguous Telegram signing key ID.")
            matched = candidate

    if matched is None:
        return None
    if not isinstance(matched.get("alg"), str):
        raise JWKSFetchError("Missing Telegram signing key algorithm.")
    if algorithm not in SUPPORTED_ALGORITHMS or matched["alg"] != algorithm:
        raise TokenValidationError("Signing key does not match the configured algorithm.")

    # Telegram's RSA key advertises key_ops without use. Other keys specify use="sig".
    if (
        (matched.get("kty"), matched.get("crv")) != _KEY_TYPES[algorithm]
        or matched.get("use", "sig") != "sig"
        or matched.get("key_ops", ["verify"]) != ["verify"]
        or "d" in matched
    ):
        raise JWKSFetchError("Unexpected Telegram signing key metadata.")
    try:
        key = jwt.PyJWK.from_dict(matched, algorithm=algorithm)
    except (PyJWTError, ValueError, TypeError, OverflowError, UnsupportedAlgorithm):
        raise JWKSFetchError("Invalid Telegram signing key.") from None
    if isinstance(key.key, RSAPublicKey) and key.key.key_size < 2048:
        raise JWKSFetchError("Telegram RSA signing key is too short.")
    return key


def decode_user(
    id_token: str,
    key: jwt.PyJWK,
    *,
    client_id: str,
    issuer: str,
    algorithm: str,
    nonce: str | None,
    leeway: int,
) -> TelegramUser:
    """Verify a signed ID token before exposing any identity or profile data."""
    if algorithm not in SUPPORTED_ALGORITHMS or key.algorithm_name != algorithm:
        raise TokenValidationError("Unexpected ID token signing algorithm.")
    try:
        claims = jwt.decode(
            id_token,
            key,
            algorithms=[algorithm],
            audience=client_id,
            issuer=issuer,
            leeway=leeway,
            options={"require": ["iss", "aud", "sub", "iat", "exp"]},
        )
        # PyJWT accepts coercible timestamps. Telegram uses integer seconds.
        if "nbf" in claims and type(claims["nbf"]) is not int:
            raise TokenValidationError("Invalid ID token not-before time.")
        audience = claims["aud"]
        multiple_audiences = isinstance(audience, list) and len(audience) > 1
        if ("azp" in claims or multiple_audiences) and claims.get("azp") != client_id:
            raise TokenValidationError("Invalid ID token authorized party.")
        if nonce is not None:
            received = claims.get("nonce")
            if (
                not isinstance(nonce, str)
                or not nonce
                or not isinstance(received, str)
                or not secrets.compare_digest(received.encode(), nonce.encode())
            ):
                raise NonceMismatchError("Missing or mismatched ID token nonce.")
        user = TelegramUser.model_validate(claims, strict=True)
    except (PyJWTError, ValueError, TypeError, OverflowError, RecursionError, UnsupportedAlgorithm):
        # PyJWT and Pydantic error messages may include untrusted claims or personal data.
        raise TokenValidationError("Invalid ID token signature or claims.") from None
    if not user.sub.strip() or user.exp <= user.iat:
        raise TokenValidationError("Invalid ID token subject or lifetime.")
    return user
