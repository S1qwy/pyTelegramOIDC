"""Verify one Telegram Login SDK token in a private terminal."""

import asyncio
import os
import warnings
from getpass import GetPassWarning, getpass

from teleoidc import TelegramAsyncOIDCClient, TelegramOIDCException, generate_nonce


async def verify(client_id: str, id_token: str, nonce: str) -> str:
    async with TelegramAsyncOIDCClient(client_id) as client:
        user = await client.validate_id_token_async(id_token, nonce=nonce)
        return user.sub


def main() -> None:
    client_id = os.environ.get("TELEGRAM_CLIENT_ID")
    if not client_id:
        raise SystemExit("Set TELEGRAM_CLIENT_ID to the Login Widget client ID.")

    nonce = generate_nonce()
    print(f"Use this nonce for the next SDK login.\n{nonce}", flush=True)
    try:
        # Refuse the fallback that would echo the token in an unsupported terminal.
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            id_token = getpass("ID token (hidden): ").strip()
    except (GetPassWarning, EOFError):
        raise SystemExit("Use an interactive terminal with hidden input.") from None

    try:
        subject = asyncio.run(verify(client_id, id_token, nonce))
    except TelegramOIDCException:
        raise SystemExit("Verification failed. Restart the example for a fresh login.") from None
    print(f"Verified sub={subject}")


if __name__ == "__main__":
    main()
