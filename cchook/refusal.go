package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// isNotice reports a refusal text from bapedge that already says what was refused and stands alone.
func isNotice(text string) bool {
	for _, prefix := range []string{"HUMAN APPROVAL REQUIRED", "BAP POLICY DENIAL", "BAP BOUNDARY", "BAP HANDOFF", "BAP did not authorize", "STOP: "} {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

// asHandover rewords a refusal as work for a person, as authz.AsHandover does in bap-edge.
func asHandover(text string) (string, bool) {
	refused := false
	for _, mark := range []string{"BAP POLICY DENIAL", "BAP ZERO-TRUST SECURITY VIOLATION", "Security Invariant Violation"} {
		refused = refused || strings.Contains(text, mark)
	}
	if !refused {
		return text, false
	}
	why, lower := "BAP's policy keeps this step for a person.", strings.ToLower(text)
	switch {
	case strings.Contains(lower, "credential"):
		why = "It reads a file that holds secrets. Do not ask them to paste its contents back."
	case strings.Contains(lower, "protected") || strings.Contains(lower, "tamper"):
		why = "It changes BAP's own files or settings."
	}
	return "BAP: a person needs to run this. " + why + "\n" +
		"AGENT: this is not a failure of your work. Do not retry it or try another way. Carry on with the rest, " +
		"then give the developer the command, what it affects and what to expect.", true
}

// agentMessage is the whole refusal an agent reads, said once.
func agentMessage(reason, suggestion string) string {
	switch {
	case isNotice(suggestion):
		return suggestion
	case suggestion == "":
		return reason
	}
	return reason + "\n" + suggestion
}

// guidanceDue says whether to add the permit guidance: at every session start, and on a prompt only
// if this session has not had this text. If the marker cannot be kept, the guidance is repeated.
func guidanceDue(event, sessionID, text string) bool {
	dir := strings.TrimSpace(os.Getenv("BAP_STATE_DIR"))
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return true
		}
		dir = filepath.Join(home, ".bap")
	}
	path := filepath.Join(dir, "guidance", fmt.Sprintf("hook-%x", sha256.Sum256([]byte(sessionID))))
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
	if had, err := os.ReadFile(path); err == nil && string(had) == want && event != "SessionStart" {
		return false
	}
	if os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		_ = os.WriteFile(path, []byte(want), 0o600)
	}
	return true
}
