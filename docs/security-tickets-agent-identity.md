# Agent identity and authority: tickets to file

Status: DRAFT, not yet in Jira. Nothing below is fixed unless it says "fixed in working tree".
Found by reading the code, not by running an exploit. Each ticket has a failing test to write first.

Epic: **Permissions must be bound to a cryptographically proven agent identity**

## Root cause
Identities are cryptographic (Ed25519 key, signed SVID, grants record `PrincipalSVID`), but the caller is
never asked to prove it holds one. `EnsureSessionPrincipal(zspDir, sessionID, clientType)`
(`bap-edge/internal/authz/zsp_store.go:390`) takes a session id *string* and derives that session's key
from the workstation secret itself (`deriveAgentKeypair`, `principal_key.go:19`). The session id comes
from `BAP_SESSION_ID` or `--session-id` (`bapsh_cmd.go:35`, `exec.go:1026`). Anyone who names a session
is treated as that session.

## SEC-1 (Critical): session id is a claim, not an identity
- Agent B sets `BAP_SESSION_ID` to agent A's id and uses A's task grants and session approvals.
- Fix: per-session secret issued at session start to that process tree only (inherited handle or pipe,
  not an environment variable, not derivable from the workstation secret). Every exec, hook callback and
  approval request carries the SVID plus a signature over request, nonce and time. The broker takes the
  identity from the verified SVID. `BAP_SESSION_ID` becomes a display label.
- Tests: B presents A's id (refused); B copies A's principal file (refused); replayed request (refused);
  expired SVID (refused); missing signature (refused, not downgraded to the id).

## SEC-2 (High): grant check passes on session OR principal
- `zsp_store.go:970`: `!sessionMatches && g.PrincipalSVID != svid.Subject` rejects only when both differ.
- Fix: require the verified principal to equal the grant's principal. Session match is not sufficient.

## SEC-3 (High): delegation by unsigned strings
- `RequestingSessionID` and `LinkedSessionIDs` (`zsp_store.go:515`, `1339`) let any listed id use a grant.
- Fix: groups are signed membership lists created by the parent; children get child SVIDs; a child may
  hold only a subset of the parent; revoking the parent revokes the children.
- Tests: child asks for more than parent holds (refused); child outlives parent (refused);
  unrelated agent added to a link list without a signature (refused).

## SEC-4 (Medium): remembered rules apply to every agent in the workspace
- `MatchRememberedRule` skips session rules and matches command, workspace, shell and file hashes only
  (`approval_coach.go:317`).
- Fix: every rule records an owner type (agent, group, workspace). Workspace rules are labelled
  "any agent" in the approval prompt and in history. Default for agent-initiated requests: agent.

## SEC-5 (Deployment, document it): keys readable by the same OS user
- Workstation secret and process environment are readable by any process of the same user
  (`principal_key.go:15`). Protocol-following agents are separated by SEC-1..4; a hostile same-user
  process is not.
- Fix: deployment guidance, stated plainly in the docs: run the broker and key store as a separate
  service account (and the agent as a different user where the OS allows), keys never in the agent's profile.

## SEC-6 (Critical, fixed in working tree, untested): policy pin could be re-pointed
- `BAP_ALLOW_REPIN=1` let any caller enroll the machine against another control plane. Removed.
- Danger-zone options (audit mode, `BAP_HOOKS=false`, dev override, insecure TLS, auto-approve) now need a
  signed, short-lived, per-machine grant from the pinned control plane, bound to its domain and key.

## SEC-7 (High): derived local authority is not bound to the pin
- Remembered/session rules, task grants and the auto-approve window survive a move to another control plane.
- Fix: include the pin fingerprint (key id + server URL) in each; invalidate on re-pin.

## SEC-8 (Medium): human-only commands incomplete
- `humanOnlyBAPCommand` (`shadow_floor.go`, `cchook/broker_exec.go`) does not cover `login`, `register`,
  `logout`, `managed`, or inline `BAP_*=` prefixes.

## SEC-9 (Medium): copilot module has no danger-zone gate and no release flag for dev override.

## SEC-10 (Low): danger-zone refusals from `exec.go`, config and login only print to stderr, not to audit.

**2027-01-01 (backlog B17), not yet built or tested:** SEC-8 has a table test. SEC-9: the Copilot build now
allows developer overrides only when built to. SEC-10: a refused danger-zone option is written to the audit log.

## Process ticket: why this was missed
Reviews checked each control (signing, pinning, grants) but not whether the *caller* was bound to the
identity the control assumed. Add an "identity confusion" test class: for every permission type, a test
where agent B tries to use agent A's permission. Gate merges on it.
