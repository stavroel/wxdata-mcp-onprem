# wxdata-mcp-onprem

Fork of `ibm-watsonxdata-mcp-server` 0.1.5 (Apache-2.0) with three additions:

1. **On-premises support**: watsonx.data on IBM Software Hub / Cloud Pak for Data (`WATSONX_DATA_DEPLOYMENT=software`).
2. **SSO identity pass-through**: each MCP request runs as the calling user (`WATSONX_DATA_AUTH_MODE=passthrough`),
   so watsonx.data applies *that user's* roles and data-access policies. The server holds no shared credential.
3. **IdP token exchange (Microsoft Entra ID)**: the server accepts the caller's Entra access token, validates it and
   exchanges it for that user's Software Hub token (`WATSONX_DATA_IDP_ISSUER`).

Defaults (`saas` + `service`) behave exactly like upstream.

## What changed vs. upstream

| Area | Upstream | This fork |
|---|---|---|
| Token source | IBM Cloud IAM, one service API key | SaaS IAM **or** Software Hub `/icp4d-api/v1/authorize`, **or** the caller's own token |
| Caller credentials | n/a | `Bearer` (Software Hub token or Entra token), `ZenApiKey` |
| Instance header | `AuthInstanceId` (CRN) | `LhInstanceId` (instance ID) when `deployment=software` |
| TLS | on/off | + `WATSONX_DATA_CA_BUNDLE_PATH` for the cluster's private CA |
| `get_instance_details` | always sends `IamToken` | only on SaaS |
| HTTP host check | loopback only | + `MCP_ALLOWED_HOSTS` (the OpenShift route of this server) |

Code: [`config.py`](lakehouse_mcp/config.py), [`client/watsonx.py`](lakehouse_mcp/client/watsonx.py),
[`idp.py`](lakehouse_mcp/idp.py), [`http_security.py`](lakehouse_mcp/http_security.py),
[`__main__.py`](lakehouse_mcp/__main__.py).

## How user identity flows

In pass-through mode the server reads the `Authorization` header of every MCP HTTP request and resolves it to a
Software Hub bearer token for that user:

| Header | What the server does | When to use it |
|---|---|---|
| `Bearer <Software Hub token>` | Forwarded unchanged. | A gateway or the client already holds a Software Hub token. |
| `ZenApiKey <base64(username:api_key)>` | Exchanged at `/icp4d-api/v1/authorize` for a bearer token, cached per credential until shortly before it expires. | The user has a personal Software Hub API key. |
| `Bearer <Entra ID token>` | Validated, mapped to the user's API key, then exchanged as above. Enabled by `WATSONX_DATA_IDP_ISSUER`. | The agent only has an Entra ID access token. |

A `Bearer` token is treated as an Entra token only when its `iss` equals `WATSONX_DATA_IDP_ISSUER`; any other bearer
token is forwarded unchanged.

No usable header → the tool call fails closed with "Authentication required". The server never falls back to a shared
identity in this mode, and refuses to start in pass-through mode over stdio (no per-request identity there).

### SSO with Software Hub

Software Hub itself federates to your IdP (SAML / OIDC / LDAP) – configure that in the platform, not here. The
platform documentation states that when SAML SSO is enabled, API access must use an **API key**, and Software Hub
does not accept the IdP's own access token. So each user needs a Software Hub API key:

1. Sign in to the Software Hub web client via SSO → **Profile and settings → API key → Generate**.
2. Either configure the MCP client with `ZenApiKey base64(username:api_key)`, or register the key for the
   [Entra ID flow](#entra-id-access-token--software-hub-user) below.

The resulting token belongs to the SSO-federated user, so watsonx.data roles, Presto/Spark access and data
policies (access management, IBM Knowledge Catalog, Ranger) are enforced for them.

If you front the MCP server with a gateway that already authenticates users and mints Software Hub bearer tokens,
send those as `Authorization: Bearer …`; the server does not need to change.

### Entra ID access token → Software Hub user

Software Hub does not accept an Entra access token, so the MCP server accepts it and does the exchange itself
([`idp.py`](lakehouse_mcp/idp.py)):

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent / MCP client
    participant E as Entra ID
    participant M as MCP server
    participant K as user-keys.json
    participant S as Software Hub
    participant W as watsonx.data API

    A->>M: MCP request, Authorization: Bearer Entra token
    M->>M: iss equals WATSONX_DATA_IDP_ISSUER?
    opt JWKS not cached
        M->>E: GET /discovery/v2.0/keys
        E-->>M: Signing keys
    end
    M->>M: Verify signature, iss, aud, exp
    M->>K: Look up preferred_username
    K-->>M: Software Hub username + API key
    alt Software Hub token not cached or expired
        M->>S: POST /icp4d-api/v1/authorize
        S-->>M: accessToken
    end
    M->>W: /lakehouse/api/v3/... with Bearer Software Hub token
    W-->>M: Response for that user
    M-->>A: Tool result
```

Configuration:

```bash
WATSONX_DATA_IDP_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0   # must equal the token's "iss"
WATSONX_DATA_IDP_AUDIENCE=api://<mcp-app-client-id>                          # must equal the token's "aud"
WATSONX_DATA_IDP_USER_KEYS_FILE=/etc/wxdata-mcp/user-keys.json               # mounted secret
# WATSONX_DATA_IDP_USERNAME_CLAIM=preferred_username                         # default
# WATSONX_DATA_IDP_JWKS_URL=...   # default: https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys
```

`user-keys.json` maps the claim value (case-insensitive) to the user's Software Hub API key:

```json
{
  "alice@contoso.com": {"username": "alice", "api_key": "<zen api key>"},
  "bob@contoso.com": "<zen api key>"
}
```

A plain string value uses the claim value as the Software Hub username. The file is re-read when it changes.

Requirements and behaviour:

- Only `deployment=software` with `auth_mode=passthrough` is supported; the server refuses to start otherwise.
- Only asymmetric signatures (RS/ES) are accepted; `exp`, `iss` and `aud` are required and checked.
- Users without a registered key, or with an invalid, expired or wrong-audience token, are rejected.
- The Software Hub `username` must match the account that SAML SSO created (often, but not always, the email).
- Entra v1 tokens use `https://sts.windows.net/<tenant>/` as issuer, v2 tokens use `…/v2.0`. Decode a token
  (for example at jwt.ms) and copy its `iss` and `aud` exactly.
- The server needs outbound HTTPS to the IdP's JWKS URL.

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

Bob `mcp.json` with a Zen API key:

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

Build the key with `export WXD_ZEN_KEY=$(printf '%s:%s' '<username>' '<api_key>' | base64)`. For the Entra flow, the
client sends `Authorization: Bearer <Entra token>` instead.

## Security notes

- Terminate **TLS** in front of the server (OpenShift route / ingress); it receives user credentials.
- Tokens and API keys are never logged. Only the username claim is logged, at debug level.
- Entra tokens are verified by the server (signature, `iss`, `aud`, `exp`). Other `Bearer` tokens and Software Hub
  tokens obtained from a `ZenApiKey` are not verified by the server; watsonx.data validates them on every call, so a
  forged token is rejected upstream.
- `user-keys.json` holds per-user API keys: mount it as a secret, restrict its permissions, and rotate keys when
  users leave. Each key grants that user's full platform access.
- Do not set `WATSONX_DATA_TLS_INSECURE_SKIP_VERIFY` outside testing; use `CA_BUNDLE_PATH`.

## Tests

```bash
uv venv && uv pip install -e '.[dev]' && .venv/bin/python -m pytest
```

## Not verified

Tested with mocked Software Hub / watsonx.data / Entra endpoints and through the real MCP HTTP transport, **not
against a live cluster or tenant**. Please confirm on your environment: the `/lakehouse/api` path of `BASE_URL`, that
your release accepts `LhInstanceId` on the v3 APIs, that the `/v3/instance` response shape matches for
`get_instance_details`, and that your Entra tokens' `iss`, `aud` and username claim match the configuration.
