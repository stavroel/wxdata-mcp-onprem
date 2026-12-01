"""
watsonx.data REST API client.

This module provides async HTTP client for watsonx.data API with:
- IBM Cloud IAM authentication (SaaS)
- IBM Software Hub / Cloud Pak for Data authentication (on-premises)
- Per-user identity pass-through (SSO): the caller's own credential is used
  for every request, so watsonx.data enforces that user's access
- Automatic token refresh
- OpenTelemetry instrumentation
- Structured logging

This file has been modified with the assistance of IBM Bob AI tool
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import time
from typing import TYPE_CHECKING, Any

import httpx
import jwt
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers
from ibm_cloud_sdk_core.authenticators import IAMAuthenticator

from lakehouse_mcp.idp import IdPAuthenticator
from lakehouse_mcp.observability import get_logger, get_tracer

if TYPE_CHECKING:
    from lakehouse_mcp.config import WatsonXConfig

logger = get_logger(__name__)
tracer = get_tracer(__name__)

# Refresh CPD tokens this many seconds before they expire.
_TOKEN_EXPIRY_MARGIN = 60
# Used when a token carries no readable ``exp`` claim.
_TOKEN_DEFAULT_TTL = 300
# Upper bound on cached per-user tokens (ZenApiKey exchange).
_USER_TOKEN_CACHE_MAX = 1024


class _CachedToken:
    """A bearer token with its (local) expiry time."""

    __slots__ = ("expires_at", "token")

    def __init__(self, token: str) -> None:
        self.token = token
        try:
            exp = jwt.decode(token, options={"verify_signature": False}).get("exp")
        except jwt.PyJWTError:
            exp = None
        self.expires_at = float(exp) if exp else time.time() + _TOKEN_DEFAULT_TTL

    def valid(self) -> bool:
        return time.time() < self.expires_at - _TOKEN_EXPIRY_MARGIN


class WatsonXClient:
    """Async HTTP client for watsonx.data API."""

    def __init__(self, config: WatsonXConfig) -> None:
        """Initialize WatsonX client.

        Args:
            config: WatsonX configuration
        """
        self.config = config
        self.logger = logger

        # IBM IAM authenticator: only for SaaS with a configured service credential
        self.authenticator: IAMAuthenticator | None = None
        if config.deployment == "saas" and config.auth_mode == "service":
            self.authenticator = IAMAuthenticator(
                apikey=config.api_key,
                disable_ssl_verification=config.tls_insecure_skip_verify,
            )

        # Optional IdP (Entra ID) access-token login
        self._idp = IdPAuthenticator(config) if config.idp_issuer else None

        # Software Hub token caches
        self._service_token: _CachedToken | None = None
        self._service_token_lock = asyncio.Lock()
        self._user_tokens: dict[str, _CachedToken] = {}
        self._user_token_lock = asyncio.Lock()

        # SaaS identifies the instance with AuthInstanceId (CRN); software with LhInstanceId
        instance_header = "AuthInstanceId" if config.deployment == "saas" else "LhInstanceId"

        # Create async HTTP client with httpx
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(config.timeout_seconds),
            verify=config.tls_verify,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                instance_header: config.instance_id,
            },
        )

        logger.debug(
            "watsonx_client_initialized",
            base_url=config.base_url,
            deployment=config.deployment,
            auth_mode=config.auth_mode,
            timeout=config.timeout_seconds,
        )

    async def __aenter__(self) -> WatsonXClient:
        """Async context manager entry."""
        return self

    async def __aexit__(self, *args: Any) -> None:
        """Async context manager exit."""
        await self.close()

    async def close(self) -> None:
        """Close the HTTP client."""
        await self.client.aclose()

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def get_token(self) -> str:
        """Return the bearer token used for the current request (SaaS only).

        In pass-through mode this is the caller's own bearer token; otherwise the
        IBM IAM token of the configured service credential.

        Returns:
            Raw token string (without the "Bearer " prefix)
        """
        if self.config.auth_mode == "passthrough":
            scheme, value = self._caller_credential()
            if scheme != "bearer":
                raise ToolError("This operation requires a Bearer token from the caller.")
            return value
        if self.authenticator is None:
            raise ToolError("IBM IAM tokens are only available for deployment=saas.")
        return self.authenticator.token_manager.get_token()

    @staticmethod
    def _caller_credential() -> tuple[str, str]:
        """Return (scheme, value) of the Authorization header sent by the MCP caller.

        Raises:
            ToolError: When no usable Authorization header is present (for example
                over stdio, where there is no HTTP request).
        """
        auth = get_http_headers(include={"authorization"}).get("authorization", "").strip()
        scheme, _, value = auth.partition(" ")
        scheme = scheme.lower()
        value = value.strip()
        if scheme not in ("bearer", "zenapikey") or not value:
            raise ToolError(
                "Authentication required: this server runs in pass-through mode and needs an "
                "'Authorization: Bearer <token>' or 'Authorization: ZenApiKey <base64(user:apikey)>' "
                "header on the MCP HTTP request."
            )
        return scheme, value

    async def _authorize(self, username: str, api_key: str) -> _CachedToken:
        """Exchange a CPD username + API key for a bearer token."""
        url = f"{self.config.cpd_base_url}/icp4d-api/v1/authorize"
        response = await self.client.post(url, json={"username": username, "api_key": api_key})
        if response.status_code >= 400:
            logger.error("cpd_authorize_failed", status_code=response.status_code)
            raise ToolError(f"Software Hub authentication failed (HTTP {response.status_code}).")
        try:
            return _CachedToken(response.json()["accessToken"])
        except (ValueError, KeyError):
            raise ToolError("Software Hub authentication returned no accessToken.") from None

    async def _service_bearer(self) -> str:
        """Bearer token for the configured service credential (software)."""
        async with self._service_token_lock:
            if self._service_token is None or not self._service_token.valid():
                self._service_token = await self._authorize(self.config.username or "", self.config.api_key or "")
            return self._service_token.token

    async def _user_bearer_from_zen_key(self, zen_key: str) -> str:
        """Exchange a caller's ZenApiKey for a bearer token (cached per credential)."""
        try:
            username, _, api_key = base64.b64decode(zen_key, validate=True).decode().partition(":")
        except (binascii.Error, UnicodeDecodeError):
            raise ToolError("Malformed ZenApiKey: expected base64(username:api_key).") from None
        if not username or not api_key:
            raise ToolError("Malformed ZenApiKey: expected base64(username:api_key).")

        cache_key = hashlib.sha256(zen_key.encode()).hexdigest()
        async with self._user_token_lock:
            cached = self._user_tokens.get(cache_key)
            if cached is None or not cached.valid():
                if len(self._user_tokens) >= _USER_TOKEN_CACHE_MAX:
                    self._user_tokens = {k: v for k, v in self._user_tokens.items() if v.valid()}
                    if len(self._user_tokens) >= _USER_TOKEN_CACHE_MAX:
                        self._user_tokens.clear()
                cached = await self._authorize(username, api_key)
                self._user_tokens[cache_key] = cached
            return cached.token

    async def _get_auth_header(self) -> dict[str, str]:
        """Build the Authorization header for the current request.

        - passthrough: the calling user's credential (identity of the user)
        - service + software: Software Hub token of the configured service user
        - service + saas: IBM IAM token of the configured service credential

        Returns:
            Authorization header dict
        """
        if self.config.auth_mode == "passthrough":
            scheme, value = self._caller_credential()
            if scheme == "bearer" and self._idp is not None and self._idp.matches(value):
                username, api_key = await self._idp.credentials_for(value)
                zen_key = base64.b64encode(f"{username}:{api_key}".encode()).decode()
                token = await self._user_bearer_from_zen_key(zen_key)
            elif scheme == "bearer":
                token = value
            elif self.config.deployment == "software":
                token = await self._user_bearer_from_zen_key(value)
            else:
                raise ToolError("ZenApiKey is only supported for deployment=software.")
            self._log_caller(token)
            return {"Authorization": f"Bearer {token}"}

        if self.config.deployment == "software":
            return {"Authorization": f"Bearer {await self._service_bearer()}"}

        return {"Authorization": f"Bearer {self.get_token()}"}

    @staticmethod
    def _log_caller(token: str) -> None:
        """Debug-log which user a request is made for (token is never logged)."""
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError:
            return
        logger.debug("watsonx_request_identity", user=claims.get("username") or claims.get("sub"))

    async def get(self, path: str, extra_headers: dict[str, str] | None = None) -> dict[str, Any]:
        """Perform GET request to watsonx.data API.

        Args:
            path: API path (relative or absolute URL)
            extra_headers: Optional additional headers to include in the request.
                           These are merged on top of the standard auth headers.

        Returns:
            Response JSON as dictionary

        Raises:
            httpx.HTTPStatusError: For HTTP error responses
            httpx.RequestError: For network errors
        """
        with tracer.start_as_current_span("watsonx.get") as span:
            span.set_attribute("http.path", path)

            # Build full URL
            url = path if path.startswith("http") else f"{self.config.base_url}{path}"

            # Get authorization header, then merge any extra headers
            auth_headers = await self._get_auth_header()
            if extra_headers:
                auth_headers = {**auth_headers, **extra_headers}

            logger.info(
                "watsonx_get_request",
                url=url,
                path=path,
            )

            # Make request
            response = await self.client.get(url, headers=auth_headers)

            span.set_attribute("http.status_code", response.status_code)

            # Check status
            if response.status_code >= 400:
                try:
                    error_data = response.json()
                    # Build comprehensive error message including all available fields
                    error_parts = []
                    if "message" in error_data:
                        error_parts.append(f"Message: {error_data['message']}")
                    if "exception" in error_data:
                        error_parts.append(f"Exception: {error_data['exception']}")
                    if "message_code" in error_data:
                        error_parts.append(f"Code: {error_data['message_code']}")
                    error_msg = " | ".join(error_parts) if error_parts else str(error_data)
                    logger.error("watsonx_get_error", url=url, status_code=response.status_code, error=error_msg, response=error_data)
                    raise ToolError(f"HTTP {response.status_code}: {error_msg}")
                except (ValueError, KeyError):
                    logger.error("watsonx_get_error_no_json", url=url, status_code=response.status_code)
                    raise ToolError(f"HTTP {response.status_code}: {response.reason_phrase}")

            data = response.json()

            logger.info(
                "watsonx_get_success",
                url=url,
                status_code=response.status_code,
            )

            return data

    async def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        """Perform POST request to watsonx.data API.

        Args:
            path: API path (relative or absolute URL)
            body: Request body as dictionary

        Returns:
            Response JSON as dictionary

        Raises:
            httpx.HTTPStatusError: For HTTP error responses
            httpx.RequestError: For network errors
        """
        with tracer.start_as_current_span("watsonx.post") as span:
            span.set_attribute("http.path", path)

            # Build full URL
            url = path if path.startswith("http") else f"{self.config.base_url}{path}"

            # Get authorization header
            auth_headers = await self._get_auth_header()

            logger.info(
                "watsonx_post_request",
                url=url,
                path=path,
            )

            # Make request
            response = await self.client.post(url, json=body, headers=auth_headers)

            span.set_attribute("http.status_code", response.status_code)

            # Check status (200, 201, 202 are all success)
            if response.status_code >= 400:
                # Try to get error details from response body
                try:
                    error_data = response.json()
                    # Build comprehensive error message including all available fields
                    error_parts = []
                    if "message" in error_data:
                        error_parts.append(f"Message: {error_data['message']}")
                    if "exception" in error_data:
                        error_parts.append(f"Exception: {error_data['exception']}")
                    if "message_code" in error_data:
                        error_parts.append(f"Code: {error_data['message_code']}")
                    error_msg = " | ".join(error_parts) if error_parts else str(error_data)
                    logger.error("watsonx_post_error", url=url, status_code=response.status_code, error=error_msg, response=error_data)
                    raise ToolError(f"HTTP {response.status_code}: {error_msg}")
                except (ValueError, KeyError):
                    logger.error("watsonx_post_error_no_json", url=url, status_code=response.status_code)
                    raise ToolError(f"HTTP {response.status_code}: {response.reason_phrase}")
            
            data = response.json()

            # If response is exactly {}, return success response
            if data == {}:
                data = {"success": True}

            logger.info(
                "watsonx_post_success",
                url=url,
                status_code=response.status_code,
            )

            return data


    async def patch(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        """Perform PATCH request to watsonx.data API.

        Used for updating existing resources (engines, configurations, etc.).

        Args:
            path: API path (relative or absolute URL)
            body: Request body as dictionary with fields to update

        Returns:
            Response JSON as dictionary

        Raises:
            httpx.HTTPStatusError: For HTTP error responses
            httpx.RequestError: For network errors

        Example:
            >>> client = WatsonXClient(config)
            >>> await client.patch(
            ...     "/v2/presto_engines/engine-123",
            ...     {"description": "Updated description"}
            ... )
        """
        with tracer.start_as_current_span("watsonx.patch") as span:
            span.set_attribute("http.path", path)

            # Build full URL
            url = path if path.startswith("http") else f"{self.config.base_url}{path}"

            # Get authorization header
            auth_headers = await self._get_auth_header()

            logger.info(
                "watsonx_patch_request",
                url=url,
                path=path,
            )

            # Make request
            response = await self.client.patch(url, json=body, headers=auth_headers)

            span.set_attribute("http.status_code", response.status_code)

            # Check status
            if response.status_code >= 400:
                try:
                    error_data = response.json()
                    # Build comprehensive error message including all available fields
                    error_parts = []
                    if "message" in error_data:
                        error_parts.append(f"Message: {error_data['message']}")
                    if "exception" in error_data:
                        error_parts.append(f"Exception: {error_data['exception']}")
                    if "message_code" in error_data:
                        error_parts.append(f"Code: {error_data['message_code']}")
                    error_msg = " | ".join(error_parts) if error_parts else str(error_data)
                    logger.error("watsonx_patch_error", url=url, status_code=response.status_code, error=error_msg, response=error_data)
                    raise ToolError(f"HTTP {response.status_code}: {error_msg}")
                except (ValueError, KeyError):
                    logger.error("watsonx_patch_error_no_json", url=url, status_code=response.status_code)
                    raise ToolError(f"HTTP {response.status_code}: {response.reason_phrase}")

            data = response.json()

            # If response is exactly {}, return success response
            if data == {}:
                data = {"success": True}

            logger.info(
                "watsonx_patch_success",
                url=url,
                status_code=response.status_code,
            )

            return data

    async def delete(self, path: str) -> dict[str, Any]:
        """Perform DELETE request to watsonx.data API.

        Used for deleting resources (engines, applications, jobs, etc.).

        Args:
            path: API path (relative or absolute URL)

        Returns:
            Response JSON as dictionary. For empty responses ({}),
            returns {"success": True}.

        Raises:
            httpx.HTTPStatusError: For HTTP error responses
            httpx.RequestError: For network errors

        Example:
            >>> client = WatsonXClient(config)
            >>> await client.delete("/v2/presto_engines/engine-123")
        """
        with tracer.start_as_current_span("watsonx.delete") as span:
            span.set_attribute("http.path", path)

            # Build full URL
            url = path if path.startswith("http") else f"{self.config.base_url}{path}"

            # Get authorization header
            auth_headers = await self._get_auth_header()

            logger.info(
                "watsonx_delete_request",
                url=url,
                path=path,
            )

            # Make request
            response = await self.client.delete(url, headers=auth_headers)

            span.set_attribute("http.status_code", response.status_code)

            # Check status
            if response.status_code >= 400:
                try:
                    error_data = response.json()
                    # Build comprehensive error message including all available fields
                    error_parts = []
                    if "message" in error_data:
                        error_parts.append(f"Message: {error_data['message']}")
                    if "exception" in error_data:
                        error_parts.append(f"Exception: {error_data['exception']}")
                    if "message_code" in error_data:
                        error_parts.append(f"Code: {error_data['message_code']}")
                    error_msg = " | ".join(error_parts) if error_parts else str(error_data)
                    logger.error("watsonx_delete_error", url=url, status_code=response.status_code, error=error_msg, response=error_data)
                    raise ToolError(f"HTTP {response.status_code}: {error_msg}")
                except (ValueError, KeyError):
                    logger.error("watsonx_delete_error_no_json", url=url, status_code=response.status_code)
                    raise ToolError(f"HTTP {response.status_code}: {response.reason_phrase}")

            # Handle 204 No Content responses or empty JSON
            if response.status_code == 204:
                data = {}
            else:
                try:
                    data = response.json()
                except ValueError:
                    # Response has no content or invalid JSON
                    data = {}

            # If response is exactly {}, return success response
            if data == {}:
                data = {"success": True}

            logger.info(
                "watsonx_delete_success",
                url=url,
                status_code=response.status_code,
            )

            return data
