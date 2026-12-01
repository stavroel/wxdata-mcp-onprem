"""
External identity provider (e.g. Microsoft Entra ID) access-token support.

Software Hub, federated to an IdP over SAML, does not accept the IdP's access token. The MCP server therefore:

1. validates the IdP token (signature via the IdP's JWKS, ``iss``, ``aud``, ``exp``),
2. maps a claim (default ``preferred_username``) to a Software Hub user and that user's API key,
3. lets the client exchange username + API key at ``/icp4d-api/v1/authorize`` as for a ``ZenApiKey``.

The per-user API keys are read from a JSON file (typically a mounted Kubernetes/OpenShift secret)::

    {
      "alice@contoso.com": "<zen api key>",
      "bob@contoso.com":   {"username": "bob", "api_key": "<zen api key>"}
    }

A plain string value means the Software Hub username equals the claim value.

This file has been modified with the assistance of IBM Bob AI tool
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import TYPE_CHECKING, Any

import jwt
from fastmcp.exceptions import ToolError
from jwt import PyJWKClient

from lakehouse_mcp.observability import get_logger

if TYPE_CHECKING:
    from lakehouse_mcp.config import WatsonXConfig

logger = get_logger(__name__)

_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]


class UserKeyStore:
    """Claim value -> (Software Hub username, API key), reloaded when the file changes."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._mtime: float | None = None
        self._entries: dict[str, tuple[str, str]] = {}

    def _load(self) -> None:
        try:
            mtime = os.stat(self._path).st_mtime
            if mtime == self._mtime:
                return
            with open(self._path, encoding="utf-8") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                raise ValueError("top level must be a JSON object")
            entries: dict[str, tuple[str, str]] = {}
            for claim_value, entry in raw.items():
                if isinstance(entry, str):
                    username, api_key = claim_value, entry
                elif isinstance(entry, dict):
                    username, api_key = entry.get("username") or claim_value, entry.get("api_key")
                else:
                    raise ValueError(f"invalid entry for {claim_value!r}")
                if not isinstance(username, str) or not isinstance(api_key, str) or not api_key:
                    raise ValueError(f"invalid entry for {claim_value!r}")
                entries[claim_value.strip().lower()] = (username, api_key)
        except (OSError, ValueError) as exc:
            logger.error("idp_user_keys_unreadable", error=type(exc).__name__)
            raise ToolError("The server's IdP user-key mapping is unavailable or invalid.") from None
        self._entries = entries
        self._mtime = mtime

    def lookup(self, claim_value: str) -> tuple[str, str] | None:
        self._load()
        return self._entries.get(claim_value.strip().lower())


class IdPAuthenticator:
    """Validates IdP access tokens and resolves them to Software Hub credentials."""

    def __init__(self, config: WatsonXConfig) -> None:
        assert config.idp_issuer and config.idp_audience and config.idp_user_keys_file  # enforced by config
        self._issuer = config.idp_issuer
        self._audience = config.idp_audience
        self._claim = config.idp_username_claim
        self._jwks = PyJWKClient(config.idp_jwks_uri, cache_keys=True, timeout=10)
        self._store = UserKeyStore(config.idp_user_keys_file)

    def matches(self, token: str) -> bool:
        """True when the (still unverified) token claims to be issued by the configured IdP."""
        try:
            return jwt.decode(token, options={"verify_signature": False}).get("iss") == self._issuer
        except jwt.PyJWTError:
            return False

    async def credentials_for(self, token: str) -> tuple[str, str]:
        """Validate ``token`` and return the caller's (Software Hub username, API key)."""
        claims = await self._validate(token)
        claim_value = claims.get(self._claim)
        if not isinstance(claim_value, str) or not claim_value:
            raise ToolError(f"IdP token has no '{self._claim}' claim.")
        found = self._store.lookup(claim_value)
        if found is None:
            raise ToolError(f"No Software Hub API key is registered for '{claim_value}'.")
        return found

    async def _validate(self, token: str) -> dict[str, Any]:
        try:
            signing_key = await asyncio.to_thread(self._jwks.get_signing_key_from_jwt, token)
            return jwt.decode(
                token,
                signing_key.key,
                algorithms=_ALGORITHMS,
                audience=self._audience,
                issuer=self._issuer,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            logger.warning("idp_token_rejected", error=type(exc).__name__)
            raise ToolError("IdP token rejected: invalid, expired, or not issued for this server.") from None
