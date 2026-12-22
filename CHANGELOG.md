# Changelog

## 2.0.0

Telegram Login now works with just a client ID for ID token verification. For a server-side redirect, keep the generated request in the browser's server-side session and pass it to `complete_login()` after the callback.

### What's new

- Await `validate_id_token_async()` for non-blocking key retrieval. Reuse an HTTP connection pool with `async with`, or supply your own HTTPX client.
- Verify a one-time nonce, pin the signing algorithm configured in BotFather and handle signing key rotation. RS256 remains the default. ES256, EdDSA and ES256K are also supported.
- Use `complete_login()` for state verification, S256 PKCE exchange and ID token validation in a single call.
- Read optional names and phone verification status from typed results. Dedicated errors distinguish a rejected callback, an invalid identity and unavailable signing keys.
- Try the [FastAPI and SDK examples](https://github.com/S1qwy/pyTelegramOIDC/tree/v2.0.0/examples) and the [integration guides](https://github.com/S1qwy/pyTelegramOIDC/wiki).

### Upgrading from 1.0.0

Python 3.10+ is required. The import remains `teleoidc`. The synchronous `validate_id_token()` method is still available. Treat `id` and `name` as optional and key accounts by `(iss, sub)`. Use a numeric client ID and an HTTPS redirect URI, with HTTP accepted for loopback development. See the [migration guide](https://github.com/S1qwy/pyTelegramOIDC/wiki/Migration).

```sh
python -m pip install --upgrade pyTelegramOIDC==2.0.0
```

## 1.0.0

Initial PyPI distribution with authorization URLs, PKCE, code exchange and synchronous RS256 ID token verification.
