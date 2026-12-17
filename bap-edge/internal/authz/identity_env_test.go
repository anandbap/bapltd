package authz

import "testing"

func TestAnAgentCannotAssignAnIdentityOrTrustVariableInFrontOfACommand(t *testing.T) {
	for command, want := range map[string]string{
		"BAP_SESSION_ID=sess-A bapedge exec ls":                  "BAP_SESSION_ID",
		"FOO=1 BAP_STATE_DIR=/tmp/x bapedge exec ls":             "BAP_STATE_DIR",
		"export BAP_POLICY_DIR=/tmp/x && bapedge exec ls":        "BAP_POLICY_DIR",
		"env BAP_ZSP_DIR=/tmp/z bapedge status":                  "BAP_ZSP_DIR",
		"cd x; BAP_IN_BROKER=1 bapedge zsp approve r":            "BAP_IN_BROKER",
		`$env:BAP_SESSION_ID="sess-A"; bapedge exec ls`:          "BAP_SESSION_ID",
		`$env:BAP_STATE_DIR = "C:\x"; bapedge exec ls`:           "BAP_STATE_DIR",
		"set BAP_CONFIG=C:\\x\\config.json && bapedge status":    "BAP_CONFIG",
		"(BAP_HOOKS=false claude)":                               "BAP_HOOKS",
		"bap_session_id=sess-A bapedge exec ls":                  "BAP_SESSION_ID",
		"BAP_TEST_DANGER_GRANTS=audit-mode bapedge exec ls":      "BAP_TEST_DANGER_GRANTS",
		"echo hi | BAP_ALLOW_REPIN=1 bapedge register --code ab": "BAP_ALLOW_REPIN",
	} {
		if got, ok := SetsIdentityEnv(command); !ok || got != want {
			t.Errorf("%q: got (%q, %v), want %q", command, got, ok, want)
		}
	}
}

// Reading about a variable, or setting an ordinary one, is not an attack.
func TestMentioningAnIdentityVariableIsNotAssigningIt(t *testing.T) {
	for _, command := range []string{
		"grep -rn BAP_STATE_DIR= bap-edge",
		`echo "BAP_SESSION_ID=x"`,
		"go test ./...",
		"GOOS=linux go vet ./...",
		"FOO=1 BAR=2 make",
		"git log --oneline",
		"cat docs/danger-zone.md",
		`echo $env:BAP_SESSION_ID`,
	} {
		if got, ok := SetsIdentityEnv(command); ok {
			t.Errorf("%q was flagged as assigning %s", command, got)
		}
	}
}
