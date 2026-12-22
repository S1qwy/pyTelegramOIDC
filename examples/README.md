# Telegram Login examples

## Verify an SDK token in a terminal

The [verification example](verify_token.py) checks one ID token from a JavaScript or native SDK that accepts a login nonce. It only needs the client ID.

1. From the repository root, run `python -m pip install -e .` and set `TELEGRAM_CLIENT_ID` to your Login Widget client ID.
2. Run `python -m examples.verify_token` in a private terminal. Leave the prompt open.
3. Start a fresh login in your test app with the displayed value as the SDK’s `nonce` and the same client ID. For Telegram’s JavaScript library, set `nonce` in the login options.
4. Paste the resulting `id_token` into the hidden prompt. The example prints the verified subject on success. Run it again for a new nonce on each attempt.

In a deployed app, generate the nonce on the server, bind it to the browser session and consume it once. Keep tokens out of logs and shell history.

## Redirect flow with FastAPI

The [example](fastapi_app.py) redirects a browser to Telegram and returns only the verified OIDC subject as JSON. It uses the default `openid profile` scopes.

### Run locally

1. In [@BotFather](https://t.me/BotFather), open your bot’s **Login Widget** and register the exact HTTPS callback, for example `https://login.example.com/auth/callback`.
2. Set `TELEGRAM_CLIENT_ID`, `TELEGRAM_CLIENT_SECRET` and `TELEGRAM_REDIRECT_URI` in the server environment. Use the Login Widget credentials. Keep the secret out of source control.
3. Forward the registered HTTPS host to `127.0.0.1:8000` using an HTTPS tunnel or reverse proxy. Disable query-string logging there, since callbacks contain authorization codes.
4. From the repository root, run the following commands.

```sh
python -m pip install -e ".[example]"
python -m uvicorn examples.fastapi_app:app --no-access-log
```

Visit `https://login.example.com/login` on your own registered host. Keep the same host for both routes so the browser sends its secure cookie back to the callback. A denied, failed or expired login requires a fresh visit to `/login`.

### Before deploying

The cookie contains an opaque identifier. The server stores the state and PKCE verifier for five minutes and consumes the entry once. A second login replaces the first in the same browser. The demo holds up to 1,024 pending logins in one process. A restart clears them.

For multiple workers, use a shared store with expiry and atomic consumption, such as Redis with `GETDEL`. Rate-limit login attempts. After verification, create a fresh application session keyed to the verified issuer and subject, then redirect to a URL without callback parameters.
