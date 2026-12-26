package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/sandbox"
	"bap-edge/pkg/types"
)

// A connector (MCP) tool is judged by its name. Its arguments can only add a refusal that no approval
// lifts: a `command` argument is often a verb such as "create", not a shell command.

// credentialArgument returns the first path-shaped argument, at any depth, that names a credential
// store. Prose that only mentions one is not a path.
func credentialArgument(input any) string {
	switch v := input.(type) {
	case string:
		pathShaped := len(v) <= 1024 && !strings.ContainsAny(v, "\r\n") && (!strings.ContainsAny(v, " \t") || strings.ContainsAny(v, `/\`))
		if pathShaped && authz.LooksLikeCredentialPath(v) {
			return v
		}
	case map[string]any:
		for _, item := range v {
			if found := credentialArgument(item); found != "" {
				return found
			}
		}
	case []any:
		for _, item := range v {
			if found := credentialArgument(item); found != "" {
				return found
			}
		}
	}
	return ""
}

// refuseConnectorArguments applies the refusals that hold even for an approved connector: credentials,
// tampering, human-only BAP commands, the filesystem root and policy deny. Never approval or handoff.
func refuseConnectorArguments(sessionID, client, command, credential string) *types.ExecResponse {
	if command == "" && credential == "" {
		return nil
	}
	// The probe session stops after the invariant checks, before any permit or approval.
	if resp := evaluatePluginToolCall(false, "synthetic-probe-session", client, "", command, credential); !resp.Allowed {
		return &resp
	}
	denied, err := policyDeniedEffects(sessionID, client, command)
	if err != nil {
		return &types.ExecResponse{Allowed: false, ExitCode: 1, Reason: fmt.Sprintf("BAP policy could not be read: %v", err)}
	}
	if denied != "" {
		return &types.ExecResponse{
			Allowed: false, ExitCode: 1,
			Reason:     "ZeroStandingPrivilegeViolation: BAP Policy Denied: " + denied,
			Suggestion: authz.PolicyDenialSuggestion(denied, "This connector command is"),
		}
	}
	return nil
}

func policyDeniedEffects(sessionID, client, command string) (string, error) {
	if command == "" {
		return "", nil
	}
	dir := authz.ResolveZSPDir()
	_, _, _, secret, err := authz.EnsureSessionPrincipal(dir, sessionID, normalizeClientAppID(client))
	if err != nil {
		return "", err
	}
	policy, err := authz.LoadPermissionPolicy(dir, secret)
	if err != nil {
		return "", err
	}
	wsRoot := authz.GetWorkspaceRoot()
	name, args := sandbox.ParseProgram(command)
	_, _, decision := authz.EvaluateApprovalScope(policy,
		authz.ResolveZSPCommandChecks(command, name, args, "", "", wsRoot, "auto"), wsRoot, sessionID)
	if len(decision.Denied) == 0 {
		return "", nil
	}
	return authz.FormatPairs(decision.Denied), nil
}

// Approving would mint a permit too, so it cannot get a session past its cap.
const permitCapSuggestion = "This session has used all the permits BAP allows one session, so no approval can help and none was requested. AGENT: stop and ask the developer to start a new session."

// raiseNativeHITLRequest is raiseHITLRequest for a native tool call. It names the workspace, which a
// session approval of the tool is tied to.
func raiseNativeHITLRequest(workspace, sessionID, clientType, mission, goal string, actions, resources []string, err error) *authz.PendingApproval {
	return recordHITLRequest(authz.PendingApproval{
		RequestingSessionID: sessionID,
		SessionID:           sessionID, ClientType: clientType, Mission: mission, Goal: goal, Workspace: workspace,
		Actions: actions, Resources: resources, MaxUses: 1, TTLSeconds: int((300 * time.Second).Seconds()), Reason: err.Error(),
	})
}

// forgetSessionApprovals ends approvals given "for this session" with it, even when the control plane
// cannot be told.
func forgetSessionApprovals(sessionID string) {
	if _, err := authz.ForgetSessionRules(authz.ResolveZSPDir(), sessionID); err != nil {
		fmt.Fprintf(os.Stderr, "[BAP] Session approvals could not be removed and end at their time limit: %v\n", err)
	}
}
