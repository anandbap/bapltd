package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHookPolicyDecision(t *testing.T) {
	for _, tc := range []struct{ decision, reason, want string }{
		{"allow", "", "allow"},
		{"deny", "ZeroStandingPrivilegeViolation: HumanApprovalRequired: fs:file:delete on workspace://current", "approval_required"},
		{"shadow_deny", "[AUDIT MODE VIOLATION] HumanApprovalRequired: fs:file:write", "approval_required"},
		{"deny", "BAP POLICY DENIAL: credential access", "deny"},
		{"deny", "HumanApprovalRequired: fs:read on .env", "deny"},
		{"shadow_deny", "HumanApprovalRequired: fs:file:write; Security Invariant Violation: path escapes workspace", "deny"},
		{"deny", "no permit policy matched", "deny"},
		{"deny", "", "deny"},
	} {
		if got := hookPolicyDecision(tc.decision, tc.reason); got != tc.want {
			t.Errorf("%s %q: got %q, want %q", tc.decision, tc.reason, got, tc.want)
		}
	}
}

// The hook runs as the user, outside any sandbox. A program the agent can write into the workspace
// must never be found before an installed one, and a distribution build must never run it at all.
func TestFindBinaryPrefersInstalledOverWorkspace(t *testing.T) {
	const name = "bap-fake-edge-for-test"
	home, work := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("BAP_EDGE_BIN", "")
	t.Setenv("PATH", t.TempDir())
	t.Chdir(work)

	write := func(path string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	planted := write(filepath.Join(work, name))
	write(filepath.Join(work, "..", name)) // the parent folder is just as writable

	original := AllowDevOverrides
	t.Cleanup(func() { AllowDevOverrides = original })

	AllowDevOverrides = "false"
	if got := findBinary(name); got != name {
		t.Fatalf("a distribution build resolved a workspace binary: %q", got)
	}

	installed := write(filepath.Join(home, ".bap", "bin", name))
	for _, mode := range []string{"false", "true"} {
		AllowDevOverrides = mode
		if got := findBinary(name); got != installed {
			t.Fatalf("AllowDevOverrides=%s: found %q, want the installed %q", mode, got, installed)
		}
	}

	if err := os.Remove(installed); err != nil {
		t.Fatal(err)
	}
	AllowDevOverrides = "true"
	if got, _ := filepath.Abs(findBinary(name)); got != planted {
		t.Logf("a developer build with nothing installed uses the repository build; got %q", got)
	}
}
