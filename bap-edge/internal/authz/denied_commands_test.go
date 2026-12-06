package authz

import (
	"strings"
	"testing"
)

// jq and tar are programs the shipped Cedar policy allows, so a refusal here can only come from
// the deny list.
func TestCommandDenyList(t *testing.T) {
	ws := t.TempDir()
	a, err := NewAuthorizer("")
	if err != nil {
		t.Fatal(err)
	}
	evaluate := func(command string) (bool, string) {
		allowed, reason, err := a.EvaluateWithWorkspace("", command, "", ws)
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		return allowed, reason
	}
	for _, command := range []string{"jq --version", "tar --version"} {
		if allowed, reason := evaluate(command); !allowed {
			t.Fatalf("%q is refused without a deny list: %s", command, reason)
		}
	}

	previous := PermissionTierOverrides
	PermissionTierOverrides = func() map[string]string {
		return map[string]string{"cmd.jq": "deny", "cmd.tar": "deny"}
	}
	defer func() { PermissionTierOverrides = previous }()

	for _, command := range []string{
		"jq . a.json",
		"JQ.EXE --version",
		`C:\tools\jq.exe --version`,
		`"C:\tools\jq.exe" --version`,
		"echo ok && jq --version",
		"echo x | jq .",
		"echo $(jq --version)",
		"cmd /c jq --version",
		`bash -c "jq --version"`,
		`powershell -Command "jq --version"`,
		`bash -c "echo ok; tar --version"`,
		"env X=1 jq --version",
		"X=1 jq --version",
	} {
		if allowed, reason := evaluate(command); allowed || !strings.Contains(reason, "deny list") {
			t.Errorf("%q: allowed=%v reason=%q", command, allowed, reason)
		}
	}
	// Naming a banned program is not running it.
	for _, command := range []string{"echo jq", "git log --grep=jq", "grep tar notes.txt"} {
		if allowed, reason := evaluate(command); !allowed {
			t.Errorf("%q must not be refused: %q", command, reason)
		}
	}
}

func TestDeniedCommandCoversPowerShellAliases(t *testing.T) {
	previous := PermissionTierOverrides
	PermissionTierOverrides = func() map[string]string { return map[string]string{"cmd.invoke-webrequest": "deny"} }
	defer func() { PermissionTierOverrides = previous }()
	if deniedCommandReason("iwr") == "" || deniedCommandReason("Invoke-WebRequest") == "" || deniedCommandReason("irm") != "" {
		t.Fatalf("alias handling is wrong: %v", DeniedCommands())
	}
}
