"""
Configuration management using Pydantic Settings.

This module provides type-safe configuration loading from environment variables.

Supports two deployments and two authentication modes:

- deployment=saas      IBM Cloud / AWS SaaS, IBM Cloud IAM tokens (original behaviour)
- deployment=software  watsonx.data on-premises (IBM Software Hub / Cloud Pak for Data)

- auth_mode=service      One configured credential is used for every request (original behaviour)
- auth_mode=passthrough  The caller's own ``Authorization`` header is forwarded to watsonx.data,
                         so every request runs with the identity (and data access) of that user.

This file has been modified with the assistance of IBM Bob AI tool
"""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class WatsonXConfig(BaseSettings):
    """watsonx.data API configuration."""

    model_config = SettingsConfigDict(
        env_prefix="WATSONX_DATA_",
        case_sensitive=False,
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    deployment: Literal["saas", "software"] = Field(
        default="saas",
        description="saas = IBM Cloud/AWS SaaS (IAM). software = on-premises (Software Hub / Cloud Pak for Data).",
    )
    auth_mode: Literal["service", "passthrough"] = Field(
        default="service",
        description=(
            "service = use the configured credential for every request. "
            "passthrough = forward the calling user's Authorization header (SSO identity)."
        ),
    )
    base_url: str = Field(
        ...,
        description="watsonx.data API base URL",
        examples=[
            "https://console-ibm-ussouth.lakehouse.test.saas.ibm.com/lakehouse/api",
            "https://cpd-wxd.apps.mycluster.example.com/lakehouse/api",
        ],
    )
    api_key: str | None = Field(
        default=None,
        description="IBM Cloud IAM API key (saas) or CPD API key (software). Not used in passthrough mode.",
    )
    username: str | None = Field(
        default=None,
        description="CPD username that owns api_key (software + service mode only).",
    )
    instance_id: str = Field(
        ...,
        description="watsonx.data instance ID. CRN for saas, instance ID (e.g. 1700000000000000) for software.",
        examples=["crn:v1:bluemix:public:lakehouse:us-south:a/...", "1700000000000000"],
    )
    cpd_url: str | None = Field(
        default=None,
        description=(
            "Software Hub platform route used to obtain service tokens "
            "(e.g. https://cpd-wxd.apps.mycluster.example.com). "
            "Defaults to base_url without the /lakehouse/api suffix."
        ),
    )
    ca_bundle_path: str | None = Field(
        default=None,
        description="Path to a PEM CA bundle used to verify on-prem (private CA) TLS certificates.",
    )
    timeout_seconds: int = Field(
        default=120,
        description="HTTP request timeout in seconds",
        ge=10,
        le=300,
    )
    tls_insecure_skip_verify: bool = Field(
        default=False,
        description="Skip TLS certificate verification (dev/test only)",
    )
    idp_issuer: str | None = Field(
        default=None,
        description=(
            "Enable IdP access-token login (passthrough + software). Bearer tokens whose 'iss' equals this "
            "value are validated and mapped to a Software Hub user, e.g. "
            "https://login.microsoftonline.com/<tenant-id>/v2.0"
        ),
    )
    idp_audience: str | None = Field(
        default=None,
        description="Expected 'aud' of IdP tokens (e.g. api://<app-client-id>). Required with idp_issuer.",
    )
    idp_jwks_url: str | None = Field(
        default=None,
        description="JWKS URL of the IdP. Default (Entra ID): <tenant>/discovery/v2.0/keys derived from idp_issuer.",
    )
    idp_username_claim: str = Field(
        default="preferred_username",
        description="IdP token claim identifying the user in the key mapping file.",
    )
    idp_user_keys_file: str | None = Field(
        default=None,
        description="JSON file mapping the claim value to the user's Software Hub API key. Required with idp_issuer.",
    )

    @model_validator(mode="after")
    def _validate_idp(self) -> WatsonXConfig:
        if not self.idp_issuer:
            return self
        if self.deployment != "software" or self.auth_mode != "passthrough":
            raise ValueError("WATSONX_DATA_IDP_ISSUER requires DEPLOYMENT=software and AUTH_MODE=passthrough")
        if not self.idp_audience or not self.idp_user_keys_file:
            raise ValueError("WATSONX_DATA_IDP_AUDIENCE and WATSONX_DATA_IDP_USER_KEYS_FILE are required with IDP_ISSUER")
        return self

    @property
    def idp_jwks_uri(self) -> str:
        """JWKS endpoint used to verify IdP token signatures."""
        if self.idp_jwks_url:
            return self.idp_jwks_url
        issuer = (self.idp_issuer or "").rstrip("/")
        return f"{issuer.removesuffix('/v2.0')}/discovery/v2.0/keys"

    @model_validator(mode="after")
    def _validate_auth(self) -> WatsonXConfig:
        if self.auth_mode == "service":
            if not self.api_key:
                raise ValueError("WATSONX_DATA_API_KEY is required when WATSONX_DATA_AUTH_MODE=service")
            if self.deployment == "software" and not self.username:
                raise ValueError(
                    "WATSONX_DATA_USERNAME is required when WATSONX_DATA_DEPLOYMENT=software and AUTH_MODE=service"
                )
        return self

    @property
    def cpd_base_url(self) -> str:
        """Platform route used for /icp4d-api/v1/authorize (software deployments)."""
        if self.cpd_url:
            return self.cpd_url.rstrip("/")
        parsed = urlparse(self.base_url)
        return f"{parsed.scheme}://{parsed.netloc}"

    @property
    def tls_verify(self) -> bool | str:
        """Value for httpx ``verify``: False, True, or a CA bundle path."""
        if self.tls_insecure_skip_verify:
            return False
        return self.ca_bundle_path or True


class ServerConfig(BaseSettings):
    """MCP server configuration."""

    model_config = SettingsConfigDict(
        case_sensitive=False,
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    mode: str = Field(
        default="local",
        description="Deployment mode (local, self-hosted, ibm-managed)",
        pattern="^(local|self-hosted|ibm-managed)$",
    )
    log_level: str = Field(
        default="info",
        description="Logging level",
        pattern="^(debug|info|warn|warning|error|critical)$",
    )
    otel_enabled: bool = Field(
        default=False,
        description="Enable OpenTelemetry traces and metrics",
    )
    otel_service_name: str = Field(
        default="ibm-watsonxdata-mcp-server",
        description="OpenTelemetry service name",
    )
    allowed_hosts: str = Field(
        default="",
        validation_alias="MCP_ALLOWED_HOSTS",
        description=(
            "Comma-separated extra Host/Origin hostnames accepted by the HTTP transport "
            "(in addition to loopback), e.g. the route of the MCP server on OpenShift."
        ),
    )


class Config:
    """Application configuration container."""

    def __init__(self) -> None:
        """Initialize configuration from environment variables."""
        self.watsonx = WatsonXConfig()
        self.server = ServerConfig()

    def __repr__(self) -> str:
        """Return string representation (without sensitive data)."""
        return (
            f"Config(watsonx_url={self.watsonx.base_url}, deployment={self.watsonx.deployment}, "
            f"auth_mode={self.watsonx.auth_mode}, mode={self.server.mode}, log_level={self.server.log_level})"
        )
