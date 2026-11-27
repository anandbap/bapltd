package authz

import (
	"path/filepath"
	"reflect"
	"testing"
)

func approvalScopePolicy(t *testing.T, rule string) *PermissionPolicy {
	t.Helper()
	policy, err := ParsePermissionPolicy([]byte(`{"version":1,"default_tier":"approve",
		"boundary_prefixes":["workspace://current"],
		"ceiling":{"max_uses_per_grant":1,"max_ttl_seconds":300,"max_mints_per_session":10},
		"rules":[` + rule + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestApprovalScopeNamesTheVerifiedResource(t *testing.T) {
	policy, err := DefaultPermissionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	_, resources, decision := EvaluateApprovalScope(policy, []ZSPActionCheck{
		{Action: "fs:file:delete", CanonicalResource: "file://a.txt"},
		{Action: "cli:fixture-unknown-tool:exec", CanonicalResource: "system://local"},
	}, t.TempDir(), "s")
	if want := []string{"workspace://current", "system://local"}; !reflect.DeepEqual(resources, want) {
		t.Fatalf("resources = %v, want %v", resources, want)
	}
	if len(decision.Denied) != 0 || len(decision.NeedsApproval) == 0 {
		t.Fatalf("expected an approval requirement: %+v", decision)
	}
}

func TestApprovalScopeKeepsWorkspaceAndTargetDenials(t *testing.T) {
	for name, tc := range map[string]struct {
		rule  string
		check ZSPActionCheck
	}{
		"workspace rule": {
			`{"id":"d","tier":"deny","scope":"workspace","match":["cli:fixture-unknown-tool:exec"],"reason":"r"}`,
			ZSPActionCheck{Action: "cli:fixture-unknown-tool:exec", CanonicalResource: "system://local"},
		},
		"target rule": {
			`{"id":"d","tier":"deny","match":["tool:webfetch"],"resource_match":["file://vault/*"],"reason":"r"}`,
			ZSPActionCheck{Action: "tool:webfetch", CanonicalResource: "file://vault/x.txt"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, decision := EvaluateApprovalScope(approvalScopePolicy(t, tc.rule), []ZSPActionCheck{tc.check}, t.TempDir(), "s")
			if len(decision.Denied) == 0 {
				t.Fatalf("denial lost: %+v", decision)
			}
		})
	}
}

func TestApprovalScopeNativeRefusesProtectedTargets(t *testing.T) {
	ws := t.TempDir()
	refusal := func(name string) error {
		target := filepath.Join(ws, filepath.FromSlash(name))
		return NativeApprovalRefusal(target, "file://"+filepath.ToSlash(target), "workspace://current", ws)
	}
	for _, name := range []string{".env", ".ssh/id_rsa", ".claude/settings.json", ".bapstate/zsp/pepper.key", "policy.cedar", "CLAUDE.md"} {
		if refusal(name) == nil {
			t.Errorf("%s must never raise a workspace-wide request", name)
		}
	}
	if err := refusal("notes.txt"); err != nil {
		t.Errorf("ordinary file refused: %v", err)
	}
	if err := NativeApprovalRefusal("x", "file://x", "file://x", ws); err != nil {
		t.Errorf("a request naming the target itself is unchanged: %v", err)
	}
}
