package authz

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Prescriptive guidance (BAP-934). When an agent reaches for a folder outside the workspace, the
// refusal must say exactly what happens next and who does it: the DEVELOPER authorizes the folder
// with `bap trust` in their own terminal. The agent is told to stop and relay the command; it is
// never told to run it (and cannot: the command and the trust files are agent-proof).

// OutOfWorkspaceTarget returns the first outside-workspace filesystem target among checks.
func OutOfWorkspaceTarget(checks []ZSPActionCheck) (target string, action string, ok bool) {
	for _, c := range checks {
		if !c.EscapesWorkspace {
			continue
		}
		res := c.CanonicalResource
		switch {
		case strings.HasPrefix(res, "file://"):
			return filepath.FromSlash(strings.TrimPrefix(res, "file://")), c.Action, true
		case strings.HasPrefix(res, "dir://"):
			return filepath.FromSlash(strings.TrimPrefix(res, "dir://")), c.Action, true
		}
	}
	return "", "", false
}

// CrossFolderAccessType returns "write" for commands that redirect output into a file (a redirect is a
// write even when the executable, such as echo, is classified as a read), else the classified type.
func CrossFolderAccessType(actionType, fullCommand string) string {
	if strings.Contains(fullCommand, ">") {
		return "write"
	}
	if actionType == "" {
		return "read"
	}
	return actionType
}

// trustFolderFor picks the folder a developer should trust for a target: the directory itself, or the
// parent directory of a file.
func trustFolderFor(target string) string {
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		return target
	}
	if filepath.Ext(target) == "" && !strings.ContainsAny(filepath.Base(target), ".") {
		// Looks like a directory that does not exist yet.
		return target
	}
	return filepath.Dir(target)
}

// FormatOutOfWorkspaceSuggestion tells the agent to stop and the developer exactly what to run.
func FormatOutOfWorkspaceSuggestion(target, action, workspaceRoot string) string {
	folder := trustFolderFor(target)
	if err := ValidateTrustTarget(folder); err != nil {
		return fmt.Sprintf(
			"BAP BOUNDARY: \"%s\" is outside the workspace (%s) and cannot be trusted: %v.\n"+
				"AGENT: stop and tell the developer, who can copy the file into the workspace or `bap trust \"<folder>\"` a narrower folder in their own terminal.",
			target, workspaceRoot, err)
	}
	access := "read access"
	if t := trustActionForZSP(action); t != "read" {
		access = t + " access (and read access)"
	}
	return fmt.Sprintf(
		"BAP BOUNDARY: \"%s\" is outside the workspace (%s) and needs %s.\n"+
			"DEVELOPER ACTION REQUIRED: in your own terminal run: bap trust \"%s\" --project   (or --session, or --global for every project)\n"+
			"AGENT: do not run `bap trust` or edit .bap/ files. Relay that command and wait.",
		target, workspaceRoot, access, folder)
}

// ZSPDenialSuggestion chooses the right remediation text for a ZSP refusal.
func ZSPDenialSuggestion(err error, principal, sessionID, goal, actions string, checks []ZSPActionCheck, workspaceRoot string) string {
	if errors.Is(err, ErrResourceNotGranted) {
		if target, action, ok := OutOfWorkspaceTarget(checks); ok {
			return FormatOutOfWorkspaceSuggestion(target, action, workspaceRoot)
		}
		return fmt.Sprintf("BAP BOUNDARY: the permit does not cover the resource of this operation: %s.\n"+
			"AGENT: stop and tell the developer; do not repeat the request or widen it yourself.", withoutAgentIDs(fmt.Sprint(err)))
	}
	return AgentRefusalSuggestion(err, principal, sessionID, goal, actions, len(checks))
}
