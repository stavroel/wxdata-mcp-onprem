# wxdata-mcp-onprem

Fork of `ibm-watsonxdata-mcp-server` 0.1.5 (Apache-2.0) with two additions:

1. **On-premises support**: watsonx.data on IBM Software Hub / Cloud Pak for Data (`WATSONX_DATA_DEPLOYMENT=software`).
2. **SSO identity pass-through**: each MCP request runs as the calling user (`WATSONX_DATA_AUTH_MODE=passthrough`),
   so watsonx.data applies *that user's* roles and data-access policies. The server holds no shared credential.

Defaults (`saas` + `service`) behave exactly like upstream.

## What changed vs. upstream

| Area | Upstream | This fork |
|---|---|---|
| Token source | IBM Cloud IAM, one service API key | SaaS IAM **or** Software Hub `/icp4d-api/v1/authorize`, **or** the caller's own token |
| Instance header | `AuthInstanceId` (CRN) | `LhInstanceId` (instance ID) when `deployment=software` |
| TLS | on/off | + `WATSONX_DATA_CA_BUNDLE_PATH` for the cluster's private CA |
| `get_instance_details` | always sends `IamToken` | only on SaaS |
| HTTP host check | loopback only | + `MCP_ALLOWED_HOSTS` (the OpenShift route of this server) |

Code: [`config.py`](lakehouse_mcp/config.py), [`client/watsonx.py`](lakehouse_mcp/client/watsonx.py),
[`http_security.py`](lakehouse_mcp/http_security.py), [`__main__.py`](lakehouse_mcp/__main__.py).

## How user identity flows

```
Bob / MCP client ──(Authorization: Bearer <user token> | ZenApiKey <b64 user:apikey>)──▶ MCP server
MCP server ──(same user's Bearer token, LhInstanceId)──▶ watsonx.data  /lakehouse/api/v3/...
```

- `Bearer <token>`: forwarded unchanged.
- `ZenApiKey <base64(username:api_key)>`: exchanged at `/icp4d-api/v1/authorize` for a bearer token, cached per
  credential until shortly before it expires.
- No usable header → the tool call fails closed with "Authentication required". The server never falls back to a
  shared identity in this mode, and refuses to start in pass-through mode over stdio (no per-request identity there).

### SSO with Software Hub

Software Hub itself federates to your IdP (SAML / OIDC / LDAP) – configure that in the platform, not here. The
platform documentation states that when SAML SSO is enabled, API access must use an **API key**. So each user:

1. Signs in to the Software Hub web client via SSO → **Profile and settings → API key → Generate**.
2. Configures their MCP client with `ZenApiKey base64(username:api_key)`.

The resulting token belongs to the SSO-federated user, so watsonx.data roles, Presto/Spark access and data
policies (access management, IBM Knowledge Catalog, Ranger) are enforced for them.

If you front the MCP server with a gateway that already authenticates users and mints Software Hub bearer tokens,
send those as `Authorization: Bearer …`; the server does not need to change.

### IdP access token (Microsoft Entra ID) → Software Hub user

Software Hub does not accept an Entra access token, so the MCP server can accept it and do the exchange itself
([`idp.py`](lakehouse_mcp/idp.py)). Set `WATSONX_DATA_IDP_ISSUER` to enable it:

```
agent ──Authorization: Bearer <Entra token>──▶ MCP server
  1. validate signature (Entra JWKS), iss, aud, exp
  2. claim (preferred_username) ──▶ user's Software Hub API key (mapping file)
  3. POST /icp4d-api/v1/authorize (username + api_key) ──▶ Software Hub bearer token (cached)
  4. call watsonx.data as that user
```

```bash
WATSONX_DATA_IDP_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0   # must equal the token's "iss"
WATSONX_DATA_IDP_AUDIENCE=api://<mcp-app-client-id>                          # must equal the token's "aud"
WATSONX_DATA_IDP_USER_KEYS_FILE=/etc/wxdata-mcp/user-keys.json               # mounted secret
# WATSONX_DATA_IDP_USERNAME_CLAIM=preferred_username                         # default
# WATSONX_DATA_IDP_JWKS_URL=...   # default: https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys
```

`user-keys.json` maps the claim value (case-insensitive) to the user's Software Hub API key (each user generates one
via **Profile and settings → API key**; an admin or the user registers it in the secret):

```json
{
  "alice@contoso.com": {"username": "alice", "api_key": "<zen api key>"},
  "bob@contoso.com": "<zen api key>"
}
```

A plain string value uses the claim value as the Software Hub username. The file is re-read when it changes.
Bearer tokens whose `iss` differs from `WATSONX_DATA_IDP_ISSUER` are still forwarded unchanged, and `ZenApiKey`
works as before. Users without a registered key, or with an invalid/expired/wrong-audience token, are rejected.
The server needs outbound HTTPS to the IdP's JWKS URL.

## Configuration

```bash
WATSONX_DATA_DEPLOYMENT=software
WATSONX_DATA_AUTH_MODE=passthrough
WATSONX_DATA_BASE_URL=https://cpd-wxd.apps.mycluster.example.com/lakehouse/api
WATSONX_DATA_INSTANCE_ID=1700000000000000          # from the watsonx.data instance URL
WATSONX_DATA_CA_BUNDLE_PATH=/etc/pki/ca/cluster-ca.pem
# WATSONX_DATA_CPD_URL=https://cpd-wxd.apps.mycluster.example.com   # default: scheme+host of BASE_URL
MCP_ALLOWED_HOSTS=wxdata-mcp.apps.mycluster.example.com             # route that fronts this server
```

Single-user / service mode on-prem (no SSO): `WATSONX_DATA_AUTH_MODE=service` plus `WATSONX_DATA_USERNAME` and
`WATSONX_DATA_API_KEY`.

Run (pass-through requires HTTP):

```bash
python -m lakehouse_mcp --transport streamable-http --host 0.0.0.0 --port 8080
```

Bob `mcp.json`:

```json
{
  "mcpServers": {
    "watsonx-data": {
      "type": "streamable-http",
      "url": "https://wxdata-mcp.apps.mycluster.example.com/mcp",
      "headers": { "Authorization": "ZenApiKey ${WXD_ZEN_KEY}" }
    }
  }
}
```

## Security notes

- Terminate **TLS** in front of the server (OpenShift route / ingress); it receives user credentials.
- Tokens and API keys are never logged. Only the username claim is logged, at debug level.
- The server does not validate token signatures; watsonx.data does, on every call. A forged token is rejected upstream.
- Do not set `WATSONX_DATA_TLS_INSECURE_SKIP_VERIFY` outside testing; use `CA_BUNDLE_PATH`.

## Tests

```bash
uv venv && uv pip install -e '.[dev]' && .venv/bin/python -m pytest
```

## Not verified

Tested with mocked Software Hub / watsonx.data endpoints and through the real MCP HTTP transport, **not against a
live cluster**. Please confirm on your environment: the `/lakehouse/api` path of `BASE_URL`, that your release
accepts `LhInstanceId` on the v3 APIs, and that the `/v3/instance` response shape matches for
`get_instance_details`.
