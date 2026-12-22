"""Typed Telegram Login data. Store model dumps securely, even if repr is redacted."""

from pydantic import BaseModel, ConfigDict, Field


class TelegramUser(BaseModel):
    """Verified OIDC identity. Profile fields depend on scopes and consent."""

    model_config = ConfigDict(hide_input_in_errors=True)

    iss: str
    aud: str | list[str]
    sub: str = Field(min_length=1)
    iat: int
    exp: int
    azp: str | None = None
    nonce: str | None = Field(default=None, repr=False)
    id: int | None = None
    name: str | None = None
    given_name: str | None = None
    family_name: str | None = None
    preferred_username: str | None = None
    picture: str | None = None
    phone_number: str | None = Field(default=None, repr=False)
    phone_number_verified: bool | None = None


class TokenResponse(BaseModel):
    """Token endpoint response. The ID token still needs verification."""

    model_config = ConfigDict(hide_input_in_errors=True)

    access_token: str = Field(min_length=1, repr=False)
    token_type: str = Field(default="Bearer", min_length=1)
    expires_in: int = Field(gt=0)
    id_token: str = Field(min_length=1, repr=False)


class AuthRequestParams(BaseModel):
    """A pending login. Only auth_url should be sent to the browser."""

    model_config = ConfigDict(hide_input_in_errors=True)

    auth_url: str = Field(repr=False)
    state: str = Field(min_length=1, repr=False)
    code_verifier: str = Field(pattern=r"^[a-zA-Z0-9._~-]{43,128}$", repr=False)
    nonce: str | None = Field(default=None, min_length=1, repr=False)
