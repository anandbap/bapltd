# Sign in to an MCP server through BAP

Your identity provider (Keycloak here) signs the person in. BAP decides which tools that person's
client may call, and writes every call to the audit trail. The MCP server needs no sign-in code.

## Run it

You need Docker. From the repository root:

    docker compose -f quickstart/docker-compose.yml up --build

Then, in a second terminal, check the whole flow without a browser:

    python quickstart/smoke.py

Or try it yourself from Python (it opens the browser; user `dev`, password `quickstart-dev`):

    cd python-agent
    python -c "from bap_sdk.mcp import BAPMCPClient as C; c=C('http://localhost:8090/mcp','demo'); c.sign_in(); print(c.call('tools/call', {'name':'read_note'}))"

An MCP client that supports OAuth with a pre-registered client ID can use the same server, for example
`claude mcp add --transport http --client-id demo --callback-port 33418 demo http://localhost:8090/mcp`
(not yet tried against this demo).

## What is in it

| Address | What |
|---|---|
| http://localhost:8090/mcp | the gateway, in front of the sample MCP server |
| http://localhost:8080 | the control plane (admin token `quickstart-admin-token`) |
| http://localhost:8180 | Keycloak (admin `admin` / `quickstart-admin`) |

## Who may call what

`mcp.json` (the control plane reads it from `BAP_MCP_CONFIG`):

- `resources`: each protected MCP server, with `allow` rules of `groups` or `emails` to `tools`
  (`"*"` is every tool). Tokens last `token_minutes` (default 15, at most 60).
- `clients`: clients registered by hand, with their redirect URIs.
- `client_metadata_hosts`: hosts whose Client ID Metadata Documents are accepted.

Gateway: `BAP_MCP_RESOURCE` (the public URL of the MCP server), `BAP_MCP_BACKEND` (where it really is),
`BAP_GATEWAY_TOKEN` (shared with the control plane).

With Entra ID: register an app with redirect URI `<issuer>/oauth2/callback`, set
`BAP_OIDC_ISSUER_URL`, `BAP_OIDC_CLIENT_ID`, `BAP_OIDC_CLIENT_SECRET`, add the `groups` claim to the ID
token, and use the group IDs in `mcp.json`. Not tested against Entra.

## Limits

- These tokens are bearer tokens: whoever holds one can use it until it expires. BAP agents enrolled
  with the edge get key-bound, single-use grants instead, which are stronger.
- No refresh tokens: the client signs in again when the token expires.
- A token cannot be revoked by itself. Removing the person's rule (and restarting) or freezing the
  fleet stops it at once; disabling them at the identity provider takes effect when it expires.
- Tool access is per tool name. Arguments are not checked.
