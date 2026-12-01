"""Tests for on-premises deployment support and SSO identity pass-through."""

from __future__ import annotations

import base64
import time
from unittest.mock import patch

import httpx
import jwt
import pytest
import respx
from fastmcp.exceptions import ToolError
from pydantic import ValidationError

from lakehouse_mcp.client.watsonx import WatsonXClient
from lakehouse_mcp.config import WatsonXConfig
from lakehouse_mcp.http_security import DNSRebindingProtectionMiddleware

BASE = "https://cpd.example.com/lakehouse/api"
CPD = "https://cpd.example.com"


def make_config(**overrides) -> WatsonXConfig:
    values = {
        "deployment": "software",
        "auth_mode": "passthrough",
        "base_url": BASE,
        "instance_id": "1700000000000000",
        "_env_file": None,
    }
    values.update(overrides)
    return WatsonXConfig(**values)


def make_jwt(user: str = "alice", ttl: int = 3600) -> str:
    return jwt.encode({"username": user, "exp": int(time.time()) + ttl}, "k" * 32, algorithm="HS256")


def caller(authorization: str | None):
    headers = {"authorization": authorization} if authorization else {}
    return patch("lakehouse_mcp.client.watsonx.get_http_headers", return_value=headers)


# ---------------------------------------------------------------- config


def test_service_mode_requires_api_key():
    with pytest.raises(ValidationError, match="API_KEY"):
        make_config(auth_mode="service", deployment="saas")


def test_software_service_mode_requires_username():
    with pytest.raises(ValidationError, match="USERNAME"):
        make_config(auth_mode="service", api_key="k")


def test_passthrough_needs_no_credentials():
    cfg = make_config()
    assert cfg.api_key is None


def test_cpd_base_url_derived_and_overridable():
    assert make_config().cpd_base_url == CPD
    assert make_config(cpd_url="https://hub.example.com/").cpd_base_url == "https://hub.example.com"


def test_tls_verify_options():
    assert make_config().tls_verify is True
    assert make_config(ca_bundle_path="/etc/ca.pem").tls_verify == "/etc/ca.pem"
    assert make_config(tls_insecure_skip_verify=True, ca_bundle_path="/etc/ca.pem").tls_verify is False


# ---------------------------------------------------------------- client


async def test_instance_header_is_lhinstanceid_on_software_and_authinstanceid_on_saas():
    sw = WatsonXClient(make_config())
    assert sw.client.headers["LhInstanceId"] == "1700000000000000"
    assert "AuthInstanceId" not in sw.client.headers
    saas = WatsonXClient(make_config(deployment="saas", auth_mode="service", api_key="k"))
    assert saas.client.headers["AuthInstanceId"] == "1700000000000000"
    await sw.close()
    await saas.close()


@respx.mock
async def test_passthrough_forwards_caller_bearer_token():
    token = make_jwt("alice")
    route = respx.get(f"{BASE}/v3/presto_engines").mock(return_value=httpx.Response(200, json={"ok": 1}))
    client = WatsonXClient(make_config())
    with caller(f"Bearer {token}"):
        assert await client.get("/v3/presto_engines") == {"ok": 1}
    sent = route.calls.last.request.headers
    assert sent["authorization"] == f"Bearer {token}"
    assert sent["lhinstanceid"] == "1700000000000000"
    await client.close()


@respx.mock
async def test_each_request_uses_its_own_callers_identity():
    route = respx.get(f"{BASE}/v3/spark_engines").mock(return_value=httpx.Response(200, json={}))
    client = WatsonXClient(make_config())
    alice, bob = make_jwt("alice"), make_jwt("bob")
    with caller(f"Bearer {alice}"):
        await client.get("/v3/spark_engines")
    with caller(f"Bearer {bob}"):
        await client.get("/v3/spark_engines")
    assert [c.request.headers["authorization"] for c in route.calls] == [f"Bearer {alice}", f"Bearer {bob}"]
    await client.close()


@pytest.mark.parametrize("auth", [None, "", "Basic abc", "Bearer ", "Bearer"])
async def test_passthrough_without_usable_credential_fails_closed(auth):
    client = WatsonXClient(make_config())
    with caller(auth), pytest.raises(ToolError, match="Authentication required"):
        await client.get("/v3/presto_engines")
    await client.close()


@respx.mock
async def test_zenapikey_is_exchanged_once_and_cached():
    token = make_jwt("carol")
    zen = base64.b64encode(b"carol:secret-key").decode()
    auth = respx.post(f"{CPD}/icp4d-api/v1/authorize").mock(
        return_value=httpx.Response(200, json={"accessToken": token})
    )
    api = respx.get(f"{BASE}/v3/presto_engines").mock(return_value=httpx.Response(200, json={}))
    client = WatsonXClient(make_config())
    with caller(f"ZenApiKey {zen}"):
        await client.get("/v3/presto_engines")
        await client.get("/v3/presto_engines")
    assert auth.call_count == 1
    assert auth.calls.last.request.read() == b'{"username":"carol","api_key":"secret-key"}'
    assert api.calls.last.request.headers["authorization"] == f"Bearer {token}"
    await client.close()


@respx.mock
async def test_expired_cached_token_is_refreshed():
    expired, fresh = make_jwt("carol", ttl=10), make_jwt("carol", ttl=3600)
    zen = base64.b64encode(b"carol:k").decode()
    auth = respx.post(f"{CPD}/icp4d-api/v1/authorize").mock(
        side_effect=[httpx.Response(200, json={"accessToken": expired}), httpx.Response(200, json={"accessToken": fresh})]
    )
    respx.get(f"{BASE}/v3/x").mock(return_value=httpx.Response(200, json={}))
    client = WatsonXClient(make_config())
    with caller(f"ZenApiKey {zen}"):
        await client.get("/v3/x")  # token inside the refresh margin -> not reusable
        await client.get("/v3/x")
    assert auth.call_count == 2
    await client.close()


@pytest.mark.parametrize("bad", ["!!!notbase64", base64.b64encode(b"nocolon").decode(), base64.b64encode(b":k").decode()])
async def test_malformed_zenapikey_rejected(bad):
    client = WatsonXClient(make_config())
    with caller(f"ZenApiKey {bad}"), pytest.raises(ToolError, match="Malformed ZenApiKey"):
        await client.get("/v3/x")
    await client.close()


@respx.mock
async def test_rejected_credentials_surface_as_tool_error_without_leaking_secret():
    zen = base64.b64encode(b"carol:very-secret").decode()
    respx.post(f"{CPD}/icp4d-api/v1/authorize").mock(return_value=httpx.Response(401, json={}))
    client = WatsonXClient(make_config())
    with caller(f"ZenApiKey {zen}"), pytest.raises(ToolError) as exc:
        await client.get("/v3/x")
    assert "very-secret" not in str(exc.value)
    assert "401" in str(exc.value)
    await client.close()


@respx.mock
async def test_service_mode_software_uses_configured_user_and_caches_token():
    token = make_jwt("svc")
    auth = respx.post(f"{CPD}/icp4d-api/v1/authorize").mock(return_value=httpx.Response(200, json={"accessToken": token}))
    api = respx.post(f"{BASE}/v3/x").mock(return_value=httpx.Response(200, json={"a": 1}))
    client = WatsonXClient(make_config(auth_mode="service", username="svc", api_key="svc-key"))
    await client.post("/v3/x", {})
    await client.post("/v3/x", {})
    assert auth.call_count == 1
    assert auth.calls.last.request.read() == b'{"username":"svc","api_key":"svc-key"}'
    assert api.calls.last.request.headers["authorization"] == f"Bearer {token}"
    await client.close()


@respx.mock
async def test_passthrough_applies_to_post_patch_delete_too():
    token = make_jwt("alice")
    respx.post(f"{BASE}/v3/a").mock(return_value=httpx.Response(200, json={}))
    respx.patch(f"{BASE}/v3/a").mock(return_value=httpx.Response(200, json={}))
    respx.delete(f"{BASE}/v3/a").mock(return_value=httpx.Response(204))
    client = WatsonXClient(make_config())
    with caller(f"Bearer {token}"):
        await client.post("/v3/a", {})
        await client.patch("/v3/a", {})
        await client.delete("/v3/a")
    assert all(request.headers["authorization"] == f"Bearer {token}" for request, _ in respx.calls)
    assert len(respx.calls) == 3
    await client.close()


async def test_get_token_unavailable_for_software_service_mode():
    client = WatsonXClient(make_config(auth_mode="service", username="u", api_key="k"))
    with pytest.raises(ToolError, match="only available for deployment=saas"):
        client.get_token()
    await client.close()


# ---------------------------------------------------------------- HTTP security


async def _run_middleware(allowed, host, origin=None) -> int:
    status = {}

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def send(message):
        if message["type"] == "http.response.start":
            status["code"] = message["status"]

    headers = [(b"host", host.encode())]
    if origin:
        headers.append((b"origin", origin.encode()))
    mw = DNSRebindingProtectionMiddleware(app, allowed_hosts=allowed)
    await mw({"type": "http", "headers": headers}, None, send)
    return status["code"]


async def test_loopback_always_allowed():
    assert await _run_middleware(None, "localhost:8080") == 200


async def test_non_loopback_blocked_by_default():
    assert await _run_middleware(None, "mcp.apps.example.com") == 403


async def test_configured_route_allowed_and_others_still_blocked():
    allowed = frozenset({"mcp.apps.example.com"})
    assert await _run_middleware(allowed, "mcp.apps.example.com") == 200
    assert await _run_middleware(allowed, "mcp.apps.example.com", "https://mcp.apps.example.com") == 200
    assert await _run_middleware(allowed, "mcp.apps.example.com", "https://evil.example.org") == 403
    assert await _run_middleware(allowed, "evil.example.org") == 403


# ---------------------------------------------------------------- IdP (Entra ID) token login

ISSUER = "https://login.microsoftonline.com/tenant-1/v2.0"
AUDIENCE = "api://wxdata-mcp"


class _StubJWKS:
    def __init__(self, public_key):
        self._key = type("SigningKey", (), {"key": public_key})()

    def get_signing_key_from_jwt(self, _token):
        return self._key


@pytest.fixture(scope="module")
def rsa_keys():
    from cryptography.hazmat.primitives.asymmetric import rsa

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def make_idp_token(private_key, **overrides) -> str:
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "exp": int(time.time()) + 3600,
        "preferred_username": "alice@contoso.com",
    }
    claims.update(overrides)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, private_key, algorithm="RS256")


def make_idp_client(tmp_path, public_key, mapping=None) -> WatsonXClient:
    keys_file = tmp_path / "keys.json"
    keys_file.write_text(__import__("json").dumps(mapping or {"alice@contoso.com": {"username": "alice", "api_key": "zk"}}))
    client = WatsonXClient(
        make_config(idp_issuer=ISSUER, idp_audience=AUDIENCE, idp_user_keys_file=str(keys_file))
    )
    client._idp._jwks = _StubJWKS(public_key)
    return client


def test_idp_config_requires_audience_and_keys_file_and_passthrough_software():
    with pytest.raises(ValidationError, match="IDP_AUDIENCE"):
        make_config(idp_issuer=ISSUER)
    with pytest.raises(ValidationError, match="passthrough"):
        make_config(idp_issuer=ISSUER, idp_audience="a", idp_user_keys_file="f", deployment="saas")


def test_idp_jwks_uri_derived_from_entra_issuer():
    cfg = make_config(idp_issuer=ISSUER, idp_audience="a", idp_user_keys_file="f")
    assert cfg.idp_jwks_uri == "https://login.microsoftonline.com/tenant-1/discovery/v2.0/keys"


@respx.mock
async def test_idp_token_is_exchanged_for_the_users_software_hub_token(rsa_keys, tmp_path):
    private, public = rsa_keys
    hub_token = make_jwt("alice")
    auth = respx.post(f"{CPD}/icp4d-api/v1/authorize").mock(
        return_value=httpx.Response(200, json={"accessToken": hub_token})
    )
    api = respx.get(f"{BASE}/v3/presto_engines").mock(return_value=httpx.Response(200, json={}))
    client = make_idp_client(tmp_path, public)
    with caller(f"Bearer {make_idp_token(private)}"):
        await client.get("/v3/presto_engines")
        await client.get("/v3/presto_engines")
    assert auth.call_count == 1
    assert auth.calls.last.request.read() == b'{"username":"alice","api_key":"zk"}'
    assert api.calls.last.request.headers["authorization"] == f"Bearer {hub_token}"
    await client.close()


@respx.mock
async def test_non_idp_bearer_is_still_forwarded_unchanged(rsa_keys, tmp_path):
    _, public = rsa_keys
    token = make_jwt("alice")
    route = respx.get(f"{BASE}/v3/x").mock(return_value=httpx.Response(200, json={}))
    client = make_idp_client(tmp_path, public)
    with caller(f"Bearer {token}"):
        await client.get("/v3/x")
    assert route.calls.last.request.headers["authorization"] == f"Bearer {token}"
    await client.close()


@pytest.mark.parametrize(
    "overrides",
    [{"aud": "api://other"}, {"exp": int(time.time()) - 10}, {"exp": None}],
)
async def test_idp_token_with_bad_claims_rejected(rsa_keys, tmp_path, overrides):
    private, public = rsa_keys
    client = make_idp_client(tmp_path, public)
    with caller(f"Bearer {make_idp_token(private, **overrides)}"), pytest.raises(ToolError, match="IdP token rejected"):
        await client.get("/v3/x")
    await client.close()


async def test_idp_token_with_wrong_signature_rejected(rsa_keys, tmp_path):
    from cryptography.hazmat.primitives.asymmetric import rsa

    _, public = rsa_keys
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client = make_idp_client(tmp_path, public)
    with caller(f"Bearer {make_idp_token(attacker)}"), pytest.raises(ToolError, match="IdP token rejected"):
        await client.get("/v3/x")
    await client.close()


async def test_idp_user_without_registered_key_rejected(rsa_keys, tmp_path):
    private, public = rsa_keys
    client = make_idp_client(tmp_path, public)
    token = make_idp_token(private, preferred_username="mallory@contoso.com")
    with caller(f"Bearer {token}"), pytest.raises(ToolError, match="No Software Hub API key"):
        await client.get("/v3/x")
    await client.close()


async def test_idp_token_missing_username_claim_rejected(rsa_keys, tmp_path):
    private, public = rsa_keys
    client = make_idp_client(tmp_path, public)
    with caller(f"Bearer {make_idp_token(private, preferred_username=None)}"), pytest.raises(ToolError, match="claim"):
        await client.get("/v3/x")
    await client.close()


@respx.mock
async def test_idp_username_lookup_is_case_insensitive_and_string_entry_uses_claim_as_username(rsa_keys, tmp_path):
    private, public = rsa_keys
    auth = respx.post(f"{CPD}/icp4d-api/v1/authorize").mock(
        return_value=httpx.Response(200, json={"accessToken": make_jwt("alice")})
    )
    respx.get(f"{BASE}/v3/x").mock(return_value=httpx.Response(200, json={}))
    client = make_idp_client(tmp_path, public, mapping={"Alice@Contoso.com": "zk"})
    with caller(f"Bearer {make_idp_token(private)}"):
        await client.get("/v3/x")
    assert auth.calls.last.request.read() == b'{"username":"Alice@Contoso.com","api_key":"zk"}'
    await client.close()
