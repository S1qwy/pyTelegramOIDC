"""Exercise the browser redirects and server-side session without contacting Telegram."""

from collections.abc import AsyncIterator
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import pytest_asyncio

from examples import fastapi_app as demo
from teleoidc import TelegramAsyncOIDCClient, TelegramOIDCException

pytestmark = pytest.mark.asyncio
ORIGIN = "https://login.example.com"
CALLBACK = "/auth/callback"


@pytest_asyncio.fixture
async def browser(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[httpx.AsyncClient]:
    monkeypatch.setenv("TELEGRAM_CLIENT_ID", "123456789")
    monkeypatch.setenv("TELEGRAM_CLIENT_SECRET", "test-secret")
    monkeypatch.setenv("TELEGRAM_REDIRECT_URI", ORIGIN + CALLBACK)
    complete = AsyncMock(return_value=SimpleNamespace(sub="verified"))
    monkeypatch.setattr(TelegramAsyncOIDCClient, "complete_login", complete)
    async with demo.lifespan(demo.app):
        transport = httpx.ASGITransport(app=demo.app)
        async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as session:
            yield session


async def test_login_is_bound_to_browser_and_consumed_once(
    browser: httpx.AsyncClient,
) -> None:
    start = await browser.get("/login")
    assert start.status_code == 303
    cookie = start.headers["set-cookie"]
    assert all(flag in cookie.lower() for flag in ("httponly", "secure", "samesite=lax", "path=/"))
    session_id = browser.cookies[demo.COOKIE]
    _, auth = demo.app.state.pending[session_id]
    assert auth.state == parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    assert auth.state not in cookie
    assert auth.code_verifier not in str(start.headers)
    params = {"code": "one-time-code", "state": auth.state}

    transport = httpx.ASGITransport(app=demo.app)
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as stranger:
        assert (await stranger.get(CALLBACK, params=params)).status_code == 400

    result = await browser.get(CALLBACK, params=params)
    assert result.json() == {"sub": "verified"}
    assert result.headers["cache-control"] == "no-store"
    assert result.headers["referrer-policy"] == "no-referrer"
    assert demo.COOKIE not in browser.cookies
    browser.cookies.set(demo.COOKIE, session_id)
    assert (await browser.get(CALLBACK, params=params)).status_code == 400
    demo.app.state.client.complete_login.assert_awaited_once_with(**params, request=auth)


@pytest.mark.parametrize(
    "query",
    [
        "state=x&code=a&code=b",
        "state=x&state=y&code=a",
        "state=x&code=a&error=access_denied",
        "state=x&error=access_denied",
        "code=a",
        "code=&state=x",
    ],
)
async def test_malformed_callback_consumes_session(browser: httpx.AsyncClient, query: str) -> None:
    await browser.get("/login")
    assert (await browser.get(f"{CALLBACK}?{query}")).status_code == 400
    assert not demo.app.state.pending
    assert demo.COOKIE not in browser.cookies
    demo.app.state.client.complete_login.assert_not_awaited()


async def test_capacity_and_expiry(
    browser: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo, "MAX_PENDING", 1)
    monkeypatch.setattr(demo, "monotonic", lambda: 0)
    await browser.get("/login")
    transport = httpx.ASGITransport(app=demo.app)
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as stranger:
        assert (await stranger.get("/login")).status_code == 503
        monkeypatch.setattr(demo, "monotonic", lambda: demo.TTL)
        assert (await browser.get(f"{CALLBACK}?code=a&state=x")).status_code == 400
        assert (await stranger.get("/login")).status_code == 303
        monkeypatch.setattr(demo, "monotonic", lambda: demo.TTL * 2)
        assert (await browser.get("/login")).status_code == 303
    demo.app.state.client.complete_login.assert_not_awaited()


async def test_provider_error_is_private(browser: httpx.AsyncClient) -> None:
    await browser.get("/login")
    demo.app.state.client.complete_login.side_effect = TelegramOIDCException("sensitive")
    response = await browser.get(f"{CALLBACK}?code=a&state=x")
    assert response.status_code == 400
    assert "sensitive" not in response.text
    assert not demo.app.state.pending


async def test_requires_https_callback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TELEGRAM_REDIRECT_URI", "http://login.example.com/auth/callback")
    with pytest.raises(ValueError, match="TELEGRAM_REDIRECT_URI"):
        async with demo.lifespan(demo.app):
            pytest.fail("Started with an insecure callback")
