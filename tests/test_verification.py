"""Verify the ID token boundary with ephemeral local keys and no network."""

import json
import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwt.utils import base64url_encode

from teleoidc._verification import SUPPORTED_ALGORITHMS, decode_user, read_header, select_key
from teleoidc.exceptions import JWKSFetchError, NonceMismatchError, TokenValidationError
from teleoidc.models import TelegramUser

ISSUER = "https://oauth.telegram.org"
CLIENT_ID = "123456789"
KID = "test-key"


@pytest.fixture(scope="module")
def signing_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def jwk(signing_key: rsa.RSAPrivateKey) -> dict[str, Any]:
    # Telegram's RSA key specifies key_ops instead of use.
    data = jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key(), as_dict=True)
    return {**data, "kid": KID, "alg": "RS256", "key_ops": ["verify"]}


@pytest.fixture
def claims() -> dict[str, Any]:
    now = int(time.time())
    return {"iss": ISSUER, "aud": CLIENT_ID, "sub": "42", "iat": now, "exp": now + 600}


def _sign(key: rsa.RSAPrivateKey, claims: dict[str, Any]) -> str:
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": KID})


def _verify(
    token: str,
    jwk: dict[str, Any],
    *,
    algorithm: str = "RS256",
    nonce: str | None = None,
    leeway: int = 0,
) -> TelegramUser:
    kid = read_header(token, algorithm)
    key = select_key({"keys": [jwk]}, kid, algorithm)
    assert key is not None
    return decode_user(
        token,
        key,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        algorithm=algorithm,
        nonce=nonce,
        leeway=leeway,
    )


@pytest.mark.parametrize("algorithm", ["ES256", "ES256K", "EdDSA"])
def test_optional_signing_algorithms(algorithm: str, claims: dict[str, Any]) -> None:
    assert algorithm in SUPPORTED_ALGORITHMS
    key: ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey
    if algorithm == "EdDSA":
        key = ed25519.Ed25519PrivateKey.generate()
    else:
        curve = ec.SECP256K1() if algorithm == "ES256K" else ec.SECP256R1()
        key = ec.generate_private_key(curve)
    token = jwt.encode(claims, key, algorithm=algorithm, headers={"kid": KID})
    data = jwt.algorithms.get_default_algorithms()[algorithm].to_jwk(key.public_key(), as_dict=True)
    public = {**data, "alg": algorithm, "kid": KID, "use": "sig"}
    user = _verify(token, public, algorithm=algorithm)
    assert user.sub == "42"
    assert user.id is None and user.name is None
    with pytest.raises(TokenValidationError):
        read_header(token, "RS256")
    with pytest.raises(JWKSFetchError):
        _verify(token, {**public, "crv": "P-384"}, algorithm=algorithm)


@pytest.mark.parametrize("value", ["", "not-a-token", "e30.e30.", "x.y.z", "x" * 17000])
def test_invalid_compact_token(value: str) -> None:
    with pytest.raises(TokenValidationError):
        read_header(value, "RS256")


@pytest.mark.parametrize(
    "headers",
    [
        {"alg": "RS256"},
        {"alg": "RS256", "kid": " "},
        {"alg": "RS256", "kid": KID, "typ": "at+jwt"},
        {"alg": "RS256", "kid": KID, "jku": "https://example.org"},
        {"alg": "RS256", "kid": KID, "jwk": {}},
        {"alg": "RS256", "kid": KID, "crit": ["example"]},
        {"alg": "HS256", "kid": KID},
    ],
)
def test_header_rejected_before_fetch(headers: dict[str, Any]) -> None:
    header = base64url_encode(json.dumps(headers).encode()).decode()
    with pytest.raises(TokenValidationError):
        read_header(f"{header}.e30.e30", "RS256")


def test_only_absent_kid_triggers_rotation(jwk: dict[str, Any]) -> None:
    assert select_key({"keys": [jwk]}, "new-id", "RS256") is None
    with pytest.raises(JWKSFetchError):
        select_key({"keys": [jwk, jwk]}, KID, "RS256")
    with pytest.raises(TokenValidationError):
        select_key({"keys": [jwk]}, KID, "ES256")


@pytest.mark.parametrize("keys", [None, "invalid", [], [None], [{}], [{"kid": KID}]])
def test_malformed_provider_data(keys: object) -> None:
    with pytest.raises(JWKSFetchError):
        select_key({"keys": keys}, KID, "RS256")


@pytest.mark.parametrize(
    "changes",
    [
        {"use": "enc"},
        {"key_ops": ["sign"]},
        {"kty": "EC"},
        {"d": "value"},
        {"e": ""},
        {"n": "AQABAAE"},
    ],
)
def test_invalid_public_key(jwk: dict[str, Any], changes: dict[str, Any]) -> None:
    with pytest.raises(JWKSFetchError):
        select_key({"keys": [{**jwk, **changes}]}, KID, "RS256")


def test_wrong_signing_key(claims: dict[str, Any], jwk: dict[str, Any]) -> None:
    unrelated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(TokenValidationError):
        _verify(_sign(unrelated, claims), jwk)


def test_cached_key_must_match_configured_algorithm(
    signing_key: rsa.RSAPrivateKey, claims: dict[str, Any], jwk: dict[str, Any]
) -> None:
    key = jwt.PyJWK.from_dict(jwk)
    with pytest.raises(TokenValidationError, match="algorithm"):
        decode_user(
            _sign(signing_key, claims),
            key,
            client_id=CLIENT_ID,
            issuer=ISSUER,
            algorithm="ES256",
            nonce=None,
            leeway=0,
        )


@pytest.mark.parametrize("required", ["iss", "aud", "sub", "exp", "iat"])
def test_missing_claim(
    signing_key: rsa.RSAPrivateKey, claims: dict[str, Any], jwk: dict[str, Any], required: str
) -> None:
    del claims[required]
    with pytest.raises(TokenValidationError):
        _verify(_sign(signing_key, claims), jwk)


@pytest.mark.parametrize(
    "changes",
    [
        {"aud": "other"},
        {"aud": [CLIENT_ID, "other"]},
        {"aud": [CLIENT_ID, "other"], "azp": "other"},
        {"azp": "other"},
        {"iss": "https://oauth.telegram.org/"},
        {"sub": 42},
        {"sub": " "},
        {"exp": 1},
        {"exp": "4102444800"},
        {"iat": 4102444800},
        {"iat": True},
        {"iat": []},
        {"nbf": 4102444800},
        {"nbf": "1000"},
        {"id": "private-value"},
    ],
)
def test_invalid_claims_are_redacted(
    signing_key: rsa.RSAPrivateKey,
    claims: dict[str, Any],
    jwk: dict[str, Any],
    changes: dict[str, Any],
) -> None:
    token = _sign(signing_key, {**claims, **changes})
    with pytest.raises(TokenValidationError) as error:
        _verify(token, jwk)
    assert token not in str(error.value)
    assert "private-value" not in str(error.value)


def test_audience_list_and_leeway(
    signing_key: rsa.RSAPrivateKey, claims: dict[str, Any], jwk: dict[str, Any]
) -> None:
    claims.update(aud=["other", CLIENT_ID], azp=CLIENT_ID, nonce="одноразовый", id=123)
    claims["iat"] -= 300
    claims["exp"] = claims["iat"] + 290
    token = _sign(signing_key, claims)
    with pytest.raises(TokenValidationError):
        _verify(token, jwk)
    user = _verify(token, jwk, nonce="одноразовый", leeway=60)
    assert user.aud == ["other", CLIENT_ID]
    assert user.id == 123 and user.sub == "42"


@pytest.mark.parametrize("changes", [{}, {"nonce": "different"}, {"nonce": 42}])
def test_expected_nonce_required(
    signing_key: rsa.RSAPrivateKey,
    claims: dict[str, Any],
    jwk: dict[str, Any],
    changes: dict[str, Any],
) -> None:
    token = _sign(signing_key, {**claims, **changes})
    with pytest.raises(NonceMismatchError):
        _verify(token, jwk, nonce="expected")
