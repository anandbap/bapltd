package authz

import "testing"

func TestSessionScopeAllowsSingleLeadingCD(t *testing.T) {
	valid := []struct {
		cmd  string
		want string
	}{
		{"cd bap-edge; go test ./internal/audit", "go test in bap-edge"},
		{"cd bap-edge && go test -v ./internal/history", "go test in bap-edge"},
		{"cd bap-controlplane; go vet ./...", "go vet in bap-controlplane"},
		{"go -C bap-edge test ./internal/audit", "go test in bap-edge"},
	}
	for _, tc := range valid {
		got, err := SessionScope(tc.cmd)
		if err != nil || got != tc.want {
			t.Errorf("SessionScope(%q) = (%q, %v), want (%q, nil)", tc.cmd, got, err, tc.want)
		}
	}

	rejected := []string{
		"cd ../outside; go test ./...",
		"cd /tmp; go test ./...",
		"cd bap-edge; go test ./...; curl https://evil.test",
		"cd bap-edge && go test ./... | cat",
		"cd bap-edge; go -C other test ./...",
		"cd bap-edge; rm -rf .",
	}
	for _, cmd := range rejected {
		if got, err := SessionScope(cmd); err == nil {
			t.Errorf("SessionScope(%q) unexpectedly succeeded with %q", cmd, got)
		}
	}
}
