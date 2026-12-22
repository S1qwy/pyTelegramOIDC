"""Telegram Login with FastAPI. Run behind HTTPS as described in examples/README.md."""

import os
import secrets
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from time import monotonic
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from teleoidc import AuthRequestParams, TelegramAsyncOIDCClient, TelegramOIDCException

COOKIE = "__Host-teleoidc-login"
TTL = 300
MAX_PENDING = 1024
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
Pending = OrderedDict[str, tuple[float, AuthRequestParams]]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    redirect_uri = os.environ["TELEGRAM_REDIRECT_URI"]
    url = urlsplit(redirect_uri)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.path != "/auth/callback"
        or url.username is not None
        or url.query
        or url.fragment
    ):
        raise ValueError("Set TELEGRAM_REDIRECT_URI to https://your-host/auth/callback")

    async with TelegramAsyncOIDCClient(
        os.environ["TELEGRAM_CLIENT_ID"],
        os.environ["TELEGRAM_CLIENT_SECRET"],
        redirect_uri,
    ) as client:
        app.state.client = client
        app.state.pending = Pending()
        yield


app = FastAPI(lifespan=lifespan)


@app.get("/login")
async def login(request: Request) -> Response:
    pending: Pending = request.app.state.pending
    now = monotonic()
    # Fixed TTL means the oldest entries expire first. One active login per browser.
    while pending and next(iter(pending.values()))[0] <= now:
        pending.popitem(last=False)
    pending.pop(request.cookies.get(COOKIE, ""), None)
    if len(pending) >= MAX_PENDING:
        return JSONResponse({"error": "Try again later."}, status_code=503, headers=HEADERS)

    client: TelegramAsyncOIDCClient = request.app.state.client
    auth = client.get_auth_request()
    session_id = secrets.token_urlsafe(32)
    pending[session_id] = (now + TTL, auth)
    response = RedirectResponse(auth.auth_url, status_code=303, headers=HEADERS)
    response.set_cookie(COOKIE, session_id, max_age=TTL, secure=True, httponly=True, samesite="lax")
    return response


def finish(sub: str | None = None) -> JSONResponse:
    if sub is None:
        response = JSONResponse({"error": "Start a new login."}, status_code=400, headers=HEADERS)
    else:
        # A real app would create a new application session and redirect to a clean URL.
        response = JSONResponse({"sub": sub}, headers=HEADERS)
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="lax")
    return response


@app.get("/auth/callback")
async def callback(request: Request) -> Response:
    # Consume the request before the first await, including denied or failed logins.
    pending: Pending = request.app.state.pending
    entry = pending.pop(request.cookies.get(COOKIE, ""), None)
    if entry is None:
        return finish()
    deadline, auth = entry
    query = request.query_params
    if deadline <= monotonic() or "error" in query:
        return finish()

    codes, states = query.getlist("code"), query.getlist("state")
    if len(codes) != 1 or len(states) != 1 or not codes[0] or not states[0]:
        return finish()

    client: TelegramAsyncOIDCClient = request.app.state.client
    try:
        user = await client.complete_login(code=codes[0], state=states[0], request=auth)
    except TelegramOIDCException:
        return finish()  # Never echo provider messages or tokens.
    return finish(user.sub)
