package main

import (
	"strings"
	"testing"
)

// Audit mode observes, except the floor: credentials and BAP's own files stay refused.
func TestAuditModeKeepsTheHooksFloor(t *testing.T) {
	if !auditModeCompiledIn {
		t.Skip("this build has no audit mode")
	}
	t.Setenv("BAP_ENFORCEMENT_MODE", "audit")
	const allows = `{"allowed":true}`
	const refuses = `{"allowed":false,"reason":"needs approval"}`

	// Proof that the hook under test really is in audit mode.
	got, _ := standaloneDecision(t, preToolUse("mcp__x__send", `{"command":"git status"}`), refuses)
	if !strings.Contains(got, `"permissionDecision": "allow"`) {
		t.Fatalf("an ordinary refusal must only be observed in audit mode: %q", got)
	}

	for name, c := range map[string]struct{ payload, verdict string }{
		"reading a credential file":   {preToolUse("Read", `{"file_path":".env"}`), allows},
		"writing a policy file":       {preToolUse("Write", `{"file_path":"policy.cedar","content":"x"}`), allows},
		"a credential sent to a tool": {preToolUse("mcp__x__send", `{"path":".env"}`), allows},
		"the broker's own floor":      {preToolUse("mcp__x__send", `{"command":"git status"}`), `{"allowed":false,"reason":"BAP POLICY DENIAL: credential access is permanently denied"}`},
	} {
		got, _ := standaloneDecision(t, c.payload, c.verdict)
		if !strings.Contains(got, `"permissionDecision": "deny"`) {
			t.Errorf("%s was not refused in audit mode: %q", name, got)
		}
	}
}
