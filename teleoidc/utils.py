"""Random values for independent login attempts."""

import base64
import hashlib
import secrets


def generate_pkce_pair() -> tuple[str, str]:
    """Return a new RFC 7636 verifier and its unpadded S256 challenge."""
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_state() -> str:
    """Return an unpredictable OAuth state value."""
    return secrets.token_urlsafe(32)


def generate_nonce() -> str:
    """Return an independent OIDC nonce for a single login."""
    return secrets.token_urlsafe(32)
