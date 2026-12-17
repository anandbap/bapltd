package main

import "testing"

func TestHookRefusesAnIdentityOrTrustVariableAssignedInFrontOfACommand(t *testing.T) {
	for command, want := range map[string]string{
		"BAP_SESSION_ID=sess-A bapedge exec ls":           "BAP_SESSION_ID",
		"FOO=1 BAP_STATE_DIR=/tmp/x bapedge exec ls":      "BAP_STATE_DIR",
		"export BAP_POLICY_DIR=/tmp/x && bapedge exec ls": "BAP_POLICY_DIR",
		"env BAP_ZSP_DIR=/tmp/z bapedge status":           "BAP_ZSP_DIR",
		`$env:BAP_SESSION_ID="sess-A"; bapedge exec ls`:   "BAP_SESSION_ID",
		"bap_session_id=sess-A bapedge exec ls":           "BAP_SESSION_ID",
	} {
		if got, ok := setsIdentityEnv(command); !ok || got != want {
			t.Errorf("%q: got (%q, %v), want %q", command, got, ok, want)
		}
		if verb, human := humanOnlyBrokerCommand(command); !human || verb != "set "+want {
			t.Errorf("%q: humanOnlyBrokerCommand gave (%q, %v)", command, verb, human)
		}
	}
}

func TestHookMentioningAnIdentityVariableIsNotAssigningIt(t *testing.T) {
	for _, command := range []string{
		"grep -rn BAP_STATE_DIR= bap-edge", `echo "BAP_SESSION_ID=x"`, "go test ./...",
		"GOOS=linux go vet ./...", "FOO=1 BAR=2 make", `echo $env:BAP_SESSION_ID`,
	} {
		if got, ok := setsIdentityEnv(command); ok {
			t.Errorf("%q was flagged as assigning %s", command, got)
		}
	}
}
