import warnings
from getpass import GetPassWarning
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from examples import verify_token as demo
from teleoidc import TokenValidationError


@pytest.mark.parametrize("valid", [True, False])
def test_terminal_verification(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], valid: bool
) -> None:
    monkeypatch.setenv("TELEGRAM_CLIENT_ID", "123456789")
    monkeypatch.setattr(demo, "generate_nonce", lambda: "fresh-nonce")
    monkeypatch.setattr(demo, "getpass", lambda _: "private-token")
    factory = MagicMock()
    validate = AsyncMock(return_value=SimpleNamespace(sub="verified-user"))
    factory.return_value.__aenter__.return_value.validate_id_token_async = validate
    monkeypatch.setattr(demo, "TelegramAsyncOIDCClient", factory)

    if valid:
        demo.main()
    else:
        validate.side_effect = TokenValidationError("private-token")
        with pytest.raises(SystemExit, match="Verification failed") as error:
            demo.main()
        assert "private-token" not in str(error.value)

    factory.assert_called_once_with("123456789")
    validate.assert_awaited_once_with("private-token", nonce="fresh-nonce")
    captured = capsys.readouterr()
    assert "fresh-nonce" in captured.out
    assert ("verified-user" in captured.out) is valid
    assert "private-token" not in captured.out + captured.err


def test_prompt_refuses_visible_input(monkeypatch: pytest.MonkeyPatch) -> None:
    def visible_prompt(prompt: str) -> str:
        warnings.warn("Cannot hide input", GetPassWarning, stacklevel=2)
        pytest.fail("Prompt fell back to visible input")

    monkeypatch.setenv("TELEGRAM_CLIENT_ID", "123456789")
    monkeypatch.setattr(demo, "getpass", visible_prompt)
    with pytest.raises(SystemExit, match="hidden input"):
        demo.main()
