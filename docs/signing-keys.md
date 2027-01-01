# Separate signing keys

By default every key the control plane signs with is derived from `BAP_SECRET_KEY`. You can give each
purpose its own secret, so that a leaked one forges only its own kind of thing:

| Name | Protects |
|---|---|
| `grant` | grants |
| `workstation` | workstation enrollment credentials |
| `svid` | JWT-SVIDs |
| `internal` | cookies, sign-in state, MCP and stream tokens, intent attestations |

Each is at least 32 characters (`openssl rand -hex 32`), and all four must differ.
`BAP_SECRET_KEY` stays set: it names the database's authority.

**From files** (for example a mounted Kubernetes secret): set `BAP_KEY_DIR` to a folder holding
`grant.key`, `workstation.key`, `svid.key` and `internal.key`.

**From HashiCorp Vault** (KV version 2): put the four names in one secret and set `BAP_VAULT_ADDR`
(https), `BAP_VAULT_KEY_PATH` (for example `secret/data/bap/keys`) and `BAP_VAULT_TOKEN_FILE`.

If either is set and a key is missing, the control plane refuses to start.

## Generated service credentials

The control plane stores generated admin credentials, policy signing material and
automatic TLS files under the service account's OS configuration directory in
`bap/controlplane/private`. The folder is private to that account. Each portable
install uses a separate folder. `BAP_KEY_DIR` remains a separate input for the four
purpose-specific keys above. Production refuses key paths in Git working trees.

The server no longer searches project or parent directories. Existing files are
left in place. If a project copy may have exposed them, the operator must rotate
the credentials and remove the old files after verifying the replacement.

## What this does not do

Keys are read once at startup and held in the process's memory. This is not hardware key protection,
and a new key needs a restart. Give every node of a cluster the same keys: a node with different ones
signs grants the others refuse.

## Switching an existing deployment

1. Stop all nodes.
2. Set the new keys. Set `BAP_PREVIOUS_SECRET_KEY` to the current `BAP_SECRET_KEY` so that live grants
   and SVIDs still verify.
3. Start. **Every workstation must enroll again**: credentials signed with the old workstation key are
   refused. Signed-in approvers and MCP clients sign in again.
4. When the grant lifetime has passed, remove `BAP_PREVIOUS_SECRET_KEY`.

To rotate only the grant or SVID key later, keep the old value as `grant.previous.key` or
`svid.previous.key` (or `grant.previous`, `svid.previous` in Vault) for one grant lifetime.

Tested against a stand-in for Vault's API, not a real Vault.
