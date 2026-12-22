"""Public OAuth and Telegram Login API, using only in-process HTTP responses."""

import base64
import hashlib
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from teleoidc import (
    AuthRequestParams,
    ConfigurationError,
    NonceMismatchError,
    StateMismatchError,
    TelegramAsyncOIDCClient,
    TokenExchangeError,
    TokenResponse,
    TokenValidationError,
    generate_nonce,
)

CLIENT_ID = "123456789"
SECRET = "demo:secret"
CALLBACK = "https://login.example.org/auth/callback?source=a%2Bb"
VERIFIER = "a" * 43
Client = TelegramAsyncOIDCClient


@pytest.mark.parametrize(
    "settings",
    [
        {"client_id": ""},
        {"client_id": True},
        {"client_id": 0},
        {"client_id": "123:token"},
        {"client_secret": " "},
        {"algorithm": "HS256"},
        {"timeout": 0},
        {"timeout": float("inf")},
        {"leeway": -1},
        {"jwks_ttl": 0},
        {"redirect_uri": "http://example.org"},
        {"redirect_uri": "https://user@site.org/callback"},
        {"redirect_uri": "https://example.org/test#abc"},
        {"redirect_uri": "https://example.org:80000/"},
        {"redirect_uri": "//example.org"},
        {"redirect_uri": "https://example.org\\@host/"},
    ],
)
def test_invalid_configuration(settings: dict[str, Any]) -> None:
    with pytest.raises(ConfigurationError):
        Client(**{"client_id": CLIENT_ID, **settings})


@pytest.mark.parametrize("algorithm", ["RS256", "ES256", "EdDSA", "ES256K"])
def test_scopes_and_request_privacy(algorithm: str) -> None:
    client = Client(int(CLIENT_ID), SECRET, CALLBACK, algorithm=algorithm)
    auth = client.get_auth_request()
    assert auth != client.get_auth_request()
    assert SECRET not in auth.auth_url and auth.code_verifier not in auth.auth_url
    assert auth.state not in repr(auth)
    assert auth.code_verifier not in repr(auth)
    query = parse_qs(urlsplit(auth.auth_url).query, strict_parsing=True)
    assert query["client_id"] == [CLIENT_ID]
    assert query["redirect_uri"] == [CALLBACK]
    assert query["state"] == [auth.state]
    assert query["response_type"] == ["code"]
    assert query["code_challenge_method"] == ["S256"]
    assert "nonce" not in query
    digest = hashlib.sha256(auth.code_verifier.encode("ascii")).digest()
    assert query["code_challenge"] == [base64.urlsafe_b64encode(digest).decode().rstrip("=")]
    if algorithm in {"EdDSA", "ES256K"}:
        assert query["scope"] == ["openid"]
        with pytest.raises(ConfigurationError):
            client.get_auth_request(["profile"])
    else:
        assert query["scope"] == ["openid profile"]


def test_scopes_not_mutated_and_nonce_roundtrip() -> None:
    scopes = ["phone", "telegram:bot_access", "phone"]
    nonce = generate_nonce()
    req = Client(CLIENT_ID, redirect_uri="http://[::1]:8000/cb").get_auth_request(
        scopes, "café&a=b", nonce=nonce
    )
    query = parse_qs(urlsplit(req.auth_url).query)
    assert query["state"] == ["café&a=b"]
    assert query["scope"] == ["openid phone telegram:bot_access"]
    assert scopes == ["phone", "telegram:bot_access", "phone"]
    assert query["nonce"] == [nonce] and nonce not in repr(req)
    assert AuthRequestParams.model_validate_json(req.model_dump_json()) == req


@pytest.mark.parametrize(
    "options", [{"scopes": "phone"}, {"scopes": ["a b"]}, {"state": ""}, {"nonce": ""}]
)
def test_bad_request(options: dict[str, Any]) -> None:
    with pytest.raises(ConfigurationError):
        Client(CLIENT_ID, SECRET, CALLBACK).get_auth_request(**options)


async def test_widget_only_and_context_lifecycle() -> None:
    client = Client(CLIENT_ID)
    with pytest.raises(ConfigurationError):
        client.get_auth_request()
    with pytest.raises(ConfigurationError):
        await client.exchange_code_for_token("code", VERIFIER)
    async with client:
        with pytest.raises(ConfigurationError):
            async with client:
                pytest.fail("Nested client context")
        pool = client._http
        assert pool and not pool.is_closed
    assert pool.is_closed
    await client.aclose()


async def test_callback_roundtrip() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    public = jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
    now = int(time.time())
    nonce = generate_nonce()
    claims = {
        "iss": Client.ISSUER,
        "sub": "9999",
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 60,
        "nonce": nonce,
        "id": 789,
        "given_name": "Alex",
        "phone_number": "5550123",
        "phone_number_verified": True,
    }
    id_token = jwt.encode(claims, key, algorithm="ES256", headers={"kid": "local"})
    calls = []

    def respond(http_req: httpx.Request) -> httpx.Response:
        calls.append(http_req.method)
        assert http_req.extensions["timeout"]["read"] == 2.5
        if http_req.method == "POST":
            assert str(http_req.url) == Client.TOKEN_URL
            auth = base64.b64encode(f"{CLIENT_ID}:{SECRET}".encode()).decode()
            assert http_req.headers["Authorization"] == f"Basic {auth}"
            assert parse_qs(http_req.content.decode()) == {
                "grant_type": ["authorization_code"],
                "code": ["once+&="],
                "redirect_uri": [CALLBACK],
                "client_id": [CLIENT_ID],
                "code_verifier": [pending.code_verifier],
            }
            return httpx.Response(
                200, json={"access_token": "private-token", "expires_in": 600, "id_token": id_token}
            )
        assert str(http_req.url) == Client.JWKS_URL
        assert "Authorization" not in http_req.headers
        return httpx.Response(200, json={"keys": [{**public, "kid": "local", "alg": "ES256"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        async with Client(
            CLIENT_ID, SECRET, CALLBACK, algorithm="ES256", timeout=2.5, http_client=http
        ) as client:
            pending = client.get_auth_request(["phone"], nonce=nonce)
            for wrong_state in ("", "other", "другой"):
                with pytest.raises(StateMismatchError):
                    await client.complete_login(code="once+&=", state=wrong_state, request=pending)
            assert calls == []
            user = await client.complete_login(code="once+&=", state=pending.state, request=pending)
            assert (user.sub, user.id, user.given_name) == ("9999", 789, "Alex")
            assert user.phone_number_verified is True and user.phone_number == "5550123"
            assert user.phone_number not in repr(user) and nonce not in repr(user)
            pending = client.get_auth_request(nonce=generate_nonce())
            with pytest.raises(NonceMismatchError):
                await client.complete_login(code="once+&=", state=pending.state, request=pending)
            assert calls == ["POST", "GET", "POST"]
        assert not http.is_closed
    with pytest.raises(ConfigurationError):
        await client.exchange_code_for_token("code", VERIFIER)


@pytest.mark.parametrize(
    ("code", "verifier"), [("", VERIFIER), ("ok", "short"), ("ok", "a" * 129), ("ok", "!" * 50)]
)
async def test_reject_bad_inputs_before_exchange(code: str, verifier: str) -> None:
    with pytest.raises(TokenExchangeError):
        await Client(CLIENT_ID, SECRET, CALLBACK).exchange_code_for_token(code, verifier)


@pytest.mark.parametrize("status", [200, 307, 400, 503, None])
async def test_exchange_errors_are_private(status: int | None) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == Client.TOKEN_URL
        if status is None:
            raise httpx.ReadTimeout("private")
        return httpx.Response(status, text="private", headers={"location": "https://example.org"})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), follow_redirects=True
    ) as http:
        client = Client(CLIENT_ID, SECRET, CALLBACK, http_client=http)
        with pytest.raises(TokenExchangeError) as error:
            await client.exchange_code_for_token("private", VERIFIER)
        assert error.value.status_code == status
        assert "private" not in str(error.value)


async def test_one_shot_exchange_and_unverified_result(monkeypatch: pytest.MonkeyPatch) -> None:
    data = {"expires_in": 600, "access_token": "my-access", "id_token": "my-id"}
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=data))
    )
    monkeypatch.setattr(httpx, "AsyncClient", lambda: http)
    client = Client(CLIENT_ID, SECRET, CALLBACK)
    tokens = await client.exchange_code_for_token("sample", VERIFIER)
    assert tokens == TokenResponse.model_validate(data)
    assert "my-id" not in repr(tokens) and "my-access" not in repr(tokens)
    assert http.is_closed
    with pytest.raises(TokenValidationError):
        await client.validate_id_token_async(tokens.id_token)
