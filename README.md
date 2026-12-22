<p align="center">
  <img src="https://raw.githubusercontent.com/S1qwy/pyTelegramOIDC/main/assets/logo.png" width="108" height="108" alt="pyTelegramOIDC">
</p>

<h1 align="center">pyTelegramOIDC</h1>

<p align="center">
  <strong>Sign in with Telegram from your Python backend.</strong>
</p>

<p align="center">
  Login SDKs · OpenID Connect · PKCE · Async verification
</p>

<p align="center">
  <a href="https://pypi.org/project/pyTelegramOIDC/"><img src="https://img.shields.io/pypi/v/pyTelegramOIDC?style=flat-square&color=0098EA&label=PyPI" alt="PyPI version"></a>
  <a href="https://pypi.org/project/pyTelegramOIDC/"><img src="https://img.shields.io/badge/Python-3.10%2B-182C44?style=flat-square" alt="Python 3.10 and newer"></a>
  <a href="https://github.com/S1qwy/pyTelegramOIDC/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/S1qwy/pyTelegramOIDC/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/S1qwy/pyTelegramOIDC/wiki"><img src="https://img.shields.io/badge/Documentation-Wiki-0098EA?style=flat-square" alt="Documentation"></a>
  <a href="https://github.com/S1qwy/pyTelegramOIDC/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-182C44?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://github.com/S1qwy/pyTelegramOIDC/wiki"><strong>Documentation</strong></a>
  &nbsp; / &nbsp;
  <a href="https://github.com/S1qwy/pyTelegramOIDC/tree/main/examples"><strong>Examples</strong></a>
  &nbsp; / &nbsp;
  <a href="https://github.com/S1qwy/pyTelegramOIDC/blob/main/CHANGELOG.md"><strong>Changelog</strong></a>
  &nbsp; / &nbsp;
  <a href="https://github.com/S1qwy/pyTelegramOIDC/issues"><strong>Issues</strong></a>
</p>

---

**pyTelegramOIDC** is an independent Python client for [Telegram Login](https://core.telegram.org/bots/telegram-login). Verify a signed ID token from a popup or mobile app, or run the full redirect flow on your server. Both paths return a typed `TelegramUser`.

| Start with | Configure | Call |
|:--|:--|:--|
| [A JavaScript or native SDK token](https://github.com/S1qwy/pyTelegramOIDC/wiki/SDK-Tokens) | Client ID | `await client.validate_id_token_async(...)` |
| [A browser redirect](https://github.com/S1qwy/pyTelegramOIDC/wiki/Redirect-Login) | Client ID, secret and callback URL | `client.get_auth_request()` → `await client.complete_login(...)` |
| [A synchronous backend](https://github.com/S1qwy/pyTelegramOIDC/wiki/Client-Reference) | Client ID | `client.validate_id_token(...)` |

## Install

```sh
python -m pip install pyTelegramOIDC
```

Requires Python 3.10+. Import the package as `teleoidc`. Upgrading from 1.0.0? Read the [migration guide](https://github.com/S1qwy/pyTelegramOIDC/wiki/Migration).

In [@BotFather](https://t.me/BotFather), open your bot's **Login Widget** settings. Register the website origin for the popup or the exact callback URL for a redirect. Use the Client ID shown there. Keep the Client Secret on your server.

## Verify an SDK token

Generate a new `generate_nonce()` value on the server for each login. Save it in a short-lived session and pass it to the SDK as `nonce`. When the SDK returns an `id_token`, consume the saved nonce once and verify both values on your backend.

```python
import os

from teleoidc import TelegramAsyncOIDCClient, TelegramUser


async def verify_login(id_token: str, saved_nonce: str) -> TelegramUser:
    async with TelegramAsyncOIDCClient(os.environ["TELEGRAM_CLIENT_ID"]) as client:
        return await client.validate_id_token_async(id_token, nonce=saved_nonce)
```

Reject a missing session before calling this function. Passing `nonce=None` skips the nonce check. For a web service, reuse one client across requests to share connections and cached signing keys.

Use `(user.iss, user.sub)` as the account key. Telegram usernames can change. A minimal `openid` token can omit both `user.id` and `user.name`.

## Start a redirect login

```python
import os

from teleoidc import AuthRequestParams, TelegramAsyncOIDCClient, TelegramUser

client = TelegramAsyncOIDCClient(
    client_id=os.environ["TELEGRAM_CLIENT_ID"],
    client_secret=os.environ["TELEGRAM_CLIENT_SECRET"],
    redirect_uri=os.environ["TELEGRAM_REDIRECT_URI"],
)


def start_login() -> AuthRequestParams:
    return client.get_auth_request(scopes=["openid", "profile"])


async def finish_login(code: str, state: str, saved: AuthRequestParams) -> TelegramUser:
    return await client.complete_login(code=code, state=state, request=saved)
```

1. Call `start_login()`. Store the entire result in a short-lived server-side session tied to the browser. Redirect to `auth_url`.
2. On the callback, take the saved request out of the session exactly once. Reject provider errors and duplicate or missing parameters.
3. Pass the callback's `code` and `state` to `finish_login()` with the saved request. The client checks state before exchanging the code with S256 PKCE, then verifies the ID token.

[Run the FastAPI example](https://github.com/S1qwy/pyTelegramOIDC/tree/main/examples#redirect-flow-with-fastapi) for the routes, secure cookie and one-use session store.

## Request only the data you need

| OIDC scope | Result |
|:--|:--|
| `openid` | Required. Stable subject, issuer, audience and timestamps |
| `profile` | Optional Telegram ID, display name, username and photo |
| `phone` | Phone number with consent, plus verification status when present |
| `telegram:bot_access` | Asks for permission to send direct messages |

The default is `openid profile` with RS256 or ES256. Select the same signing algorithm as in BotFather. With EdDSA or ES256K the client requests only `openid`. See [claims and algorithms](https://github.com/S1qwy/pyTelegramOIDC/wiki/Identity-and-Scopes).

## Handle failures

Catch `TelegramOIDCException` to handle all library errors, or distinguish a state mismatch, provider outage and invalid token with [specific exceptions](https://github.com/S1qwy/pyTelegramOIDC/wiki/Errors-and-Recovery). The client never automatically retries a code exchange. Start a fresh login after an uncertain result.

Token and verifier values are hidden from model representations. Serialized models still contain sensitive data. Keep them out of logs, URLs and browser storage.

## Development

[Contributing](https://github.com/S1qwy/pyTelegramOIDC/blob/main/CONTRIBUTING.md) covers offline tests, type checks, packaging and releases. This project is distributed under the [MIT license](https://github.com/S1qwy/pyTelegramOIDC/blob/main/LICENSE).
