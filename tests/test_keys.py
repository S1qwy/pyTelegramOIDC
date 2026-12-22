"""Exercise both verification APIs against a controlled Telegram JWKS endpoint."""

import asyncio
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from teleoidc import (
    JWKSFetchError,
    NonceMismatchError,
    TelegramAsyncOIDCClient,
    TokenValidationError,
    _keys,
)

CLIENT_ID = "123456789"


@pytest.fixture(scope="module")
def first() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def second() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(key: rsa.RSAPrivateKey, kid: str = "first") -> dict[str, Any]:
    data = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    return {**data, "alg": "RS256", "kid": kid}


def _token(key: rsa.RSAPrivateKey, kid: str = "first") -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": "https://oauth.telegram.org",
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 600,
            "sub": "verified",
            "nonce": "expected",
        },
        key,
        algorithm="RS256",
        headers={"kid": kid},
    )


@dataclass
class Provider:
    keys: list[dict[str, Any]]
    now: float = 100.0
    calls: int = 0
    failure: httpx.Response | httpx.HTTPError | None = None

    def fetch(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        assert request.method == "GET"
        assert str(request.url) == "https://oauth.telegram.org/.well-known/jwks.json"
        assert "authorization" not in request.headers
        assert request.extensions["timeout"]["read"] == 2.5
        if isinstance(self.failure, httpx.HTTPError):
            raise self.failure
        if self.failure is not None:
            return self.failure
        return httpx.Response(200, json={"keys": self.keys})

    async def fetch_async(self, request: httpx.Request) -> httpx.Response:
        # Let concurrent callers reach the cache while the first fetch is outstanding.
        await asyncio.sleep(0)
        return self.fetch(request)


@pytest.fixture
def provider(first: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch) -> Provider:
    endpoint = Provider([_jwk(first)])
    monkeypatch.setattr(_keys, "monotonic", lambda: endpoint.now)
    return endpoint


@pytest.fixture
async def client(provider: Provider) -> AsyncIterator[TelegramAsyncOIDCClient]:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(provider.fetch_async),
        auth=("unused", "unused"),
        follow_redirects=True,
    ) as http:
        yield TelegramAsyncOIDCClient(CLIENT_ID, timeout=2.5, jwks_ttl=60, http_client=http)


def test_sync_validation_caches_keys_and_backs_off_on_timeout(
    provider: Provider, first: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _token(first)
    client = TelegramAsyncOIDCClient(CLIENT_ID, timeout=2.5, jwks_ttl=60)
    with httpx.Client(transport=httpx.MockTransport(provider.fetch)) as http:
        monkeypatch.setattr(httpx, "get", http.get)
        with pytest.raises(TokenValidationError):
            client.validate_id_token("malformed")
        assert provider.calls == 0
        assert client.validate_id_token(token, nonce="expected").sub == "verified"
        with pytest.raises(NonceMismatchError):
            client.validate_id_token(token, nonce="wrong")
        assert provider.calls == 1

        provider.now += 60
        provider.failure = httpx.ReadTimeout("private details")
        with pytest.raises(JWKSFetchError) as error:
            client.validate_id_token(token)
        assert "private details" not in str(error.value)
        provider.failure = None
        with pytest.raises(JWKSFetchError):
            client.validate_id_token(token)
        assert provider.calls == 2
        provider.now += 5
        assert client.validate_id_token(token).sub == "verified"
        assert provider.calls == 3


async def test_concurrent_verification_shares_cold_fetch_and_ttl_refresh(
    provider: Provider,
    client: TelegramAsyncOIDCClient,
    first: rsa.RSAPrivateKey,
    second: rsa.RSAPrivateKey,
) -> None:
    token = _token(first)
    users = await asyncio.gather(*(client.validate_id_token_async(token) for _ in range(12)))
    assert all(user.sub == "verified" for user in users)
    assert provider.calls == 1

    # A provider may replace the public key under an existing ID.
    provider.keys = [_jwk(second)]
    provider.now += 59
    replacement = _token(second)
    with pytest.raises(TokenValidationError):
        await client.validate_id_token_async(replacement)
    assert provider.calls == 1
    provider.now += 1
    users = await asyncio.gather(*(client.validate_id_token_async(replacement) for _ in range(8)))
    assert all(user.sub == "verified" for user in users)
    with pytest.raises(TokenValidationError):
        await client.validate_id_token_async(token)
    assert provider.calls == 2


async def test_rotated_kid_refreshes_once_and_keeps_other_keys(
    provider: Provider,
    client: TelegramAsyncOIDCClient,
    first: rsa.RSAPrivateKey,
    second: rsa.RSAPrivateKey,
) -> None:
    old = _token(first)
    await client.validate_id_token_async(old, nonce="expected")
    provider.keys.append(_jwk(second, "second"))
    new = _token(second, "second")
    await asyncio.gather(*(client.validate_id_token_async(new) for _ in range(8)))
    assert (await client.validate_id_token_async(old)).sub == "verified"
    with pytest.raises(NonceMismatchError):
        await client.validate_id_token_async(new, nonce="other")
    assert provider.calls == 2


async def test_unknown_kid_cooldown_applies_across_distinct_misses(
    provider: Provider, client: TelegramAsyncOIDCClient, first: rsa.RSAPrivateKey
) -> None:
    for kid in ("missing", "another", "yet-another"):
        with pytest.raises(TokenValidationError, match="Unknown"):
            await client.validate_id_token_async(_token(first, kid))
    assert provider.calls == 1
    assert (await client.validate_id_token_async(_token(first))).sub == "verified"
    provider.now += 30
    with pytest.raises(TokenValidationError, match="Unknown"):
        await client.validate_id_token_async(_token(first, "missing"))
    assert provider.calls == 2


async def test_cold_mismatched_algorithm_does_not_discard_valid_jwks(
    provider: Provider, client: TelegramAsyncOIDCClient, first: rsa.RSAPrivateKey
) -> None:
    other = ec.generate_private_key(ec.SECP256R1())
    data = jwt.algorithms.ECAlgorithm.to_jwk(other.public_key(), as_dict=True)
    provider.keys.append({**data, "alg": "ES256", "kid": "ec"})
    for _ in range(2):
        with pytest.raises(TokenValidationError, match="algorithm"):
            await client.validate_id_token_async(_token(first, "ec"))
    assert (await client.validate_id_token_async(_token(first))).sub == "verified"
    assert provider.calls == 1


@pytest.mark.parametrize(
    "failure",
    [
        httpx.ConnectError("private details"),
        httpx.Response(503, text="private details"),
        httpx.Response(302, headers={"Location": "https://example.com/redirect"}),
        httpx.Response(200, text="private details"),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"keys": []}),
        httpx.Response(200, json={"keys": [{"kid": "first", "kty": "RSA"}]}),
    ],
)
async def test_invalid_jwks_or_outage_blocks_expired_keys_and_backs_off(
    provider: Provider,
    client: TelegramAsyncOIDCClient,
    first: rsa.RSAPrivateKey,
    failure: httpx.Response | httpx.HTTPError,
) -> None:
    token = _token(first)
    await client.validate_id_token_async(token)
    provider.now += 60
    provider.failure = failure
    failures = await asyncio.gather(
        *(client.validate_id_token_async(token) for _ in range(4)), return_exceptions=True
    )
    assert all(isinstance(exc, JWKSFetchError) for exc in failures)
    assert "private details" not in str(failures)
    assert provider.calls == 2
    provider.failure = None
    provider.now += 5
    assert (await client.validate_id_token_async(token)).sub == "verified"
    assert provider.calls == 3


async def test_failed_rotation_keeps_unexpired_keys(
    provider: Provider, client: TelegramAsyncOIDCClient, first: rsa.RSAPrivateKey
) -> None:
    token = _token(first)
    await client.validate_id_token_async(token)
    provider.failure = httpx.Response(503)
    with pytest.raises(JWKSFetchError):
        await client.validate_id_token_async(_token(first, "missing"))
    assert (await client.validate_id_token_async(token)).sub == "verified"
    assert provider.calls == 2
