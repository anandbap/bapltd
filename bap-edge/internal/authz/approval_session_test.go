package authz

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestSessionScope(t *testing.T) {
	for command, want := range map[string]string{
		"go test ./...":                          "go test in the workspace folder",
		"go test -count=1 -run TestX ./cmd":      "go test in the workspace folder",
		"go -C bap-edge test -count 1 . ./cmd":   "go test in bap-edge",
		"go -C bap-edge/ test -timeout=9m ./...": "go test in bap-edge",
		"go -C cchook vet .":                     "go vet in cchook",
	} {
		if got, err := SessionScope(command); err != nil || got != want {
			t.Errorf("%q: scope %q err %v, want %q", command, got, err, want)
		}
	}
	for _, command := range []string{
		"", "go", "go test ./... ; rm -rf .", "go test ./... | sh", "go test $X", "go test ./... > policy.cedar",
		"go run ./evil", "go generate ./...", "go install ./...", "go env -w GOPROXY=direct", "go get example.com/x", "go mod tidy",
		"go test -exec ./evil ./...", "go test -exec=./evil ./...", "go test -toolexec ./evil ./...",
		"go test --exec=./evil ./...", "go test -o ../out ./...", "go test -overlay=x.json ./...",
		"go build ./...", "go -C cchook build .", "go build -o ../../bin/bapedge .",
		"go test ../other/...", "go test ./../other", "go test ./a/../../other", "go test example.com/remote", "go test /etc", `go test C:\other`,
		"go -C .. test ./...", "go -C ../sibling test ./...", "go -C /tmp test ./...", `go -C C:\other test`, "go -C test",
		"go test -count", "go test -count=all ./...", "go test -v=1 ./...", "go test ./... -args -exec",
		"./go test ./...", "python check.py", "git push", "npm test", "rm victim.txt",
	} {
		if scope, err := SessionScope(command); !errors.Is(err, ErrNotRememberable) {
			t.Errorf("%q must only be approvable once, got scope %q err %v", command, scope, err)
		}
	}
}

// requireApprovalForGoTests installs a signed policy under which go test and go vet need a human, as an
// organisation can choose. The default policy allows them inside the workspace; they used to need approval
// only because `go -C <dir> test` was misclassified as an unknown action (NEW-20), and a session rule is only
// worth testing where approval is actually required.
func requireApprovalForGoTests(t *testing.T, zsp string) {
	t.Helper()
	raw, err := os.ReadFile("default_permission_policy.json")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`("id":\s*"allow-build-and-test",\s*"tier":\s*)"allow"`)
	if !re.Match(raw) {
		t.Fatal("the default policy no longer has the allow-build-and-test rule this fixture tightens")
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, re.ReplaceAll(raw, []byte(`${1}"approve"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallSignedPermissionPolicy(zsp, path); err != nil {
		t.Fatal(err)
	}
}

func newSessionFixture(t *testing.T) coachFixture {
	t.Helper()
	f := coachFixture{zsp: t.TempDir(), ws: t.TempDir()}
	requireApprovalForGoTests(t, f.zsp)
	// Real folders: what a command is checked against depends on which of its paths exist.
	if err := os.MkdirAll(filepath.Join(f.ws, "sub", "pkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.write(t, filepath.Join("sub", "go.mod"), "module sub\n")
	return f.for_("go -C sub test ./...")
}

// for_ is the same fixture with another command, and the checks BAP derives for that command.
func (f coachFixture) for_(command string) coachFixture {
	f.command = command
	f.checks = ResolveZSPCommandChecks(command, "go", strings.TrimPrefix(command, "go "), "", "", f.ws, "bash")
	return f
}

func (f coachFixture) approveForSession(t *testing.T, session string, ttl time.Duration) *RememberedRule {
	t.Helper()
	req := f.ask(t, session, f.command)
	approved, _, err := DecidePendingApproval(f.zsp, req.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := ApproveForSession(f.zsp, *approved, ttl, "developer")
	if err != nil {
		t.Fatal(err)
	}
	return rule
}

func TestSessionApprovalCoversItsScopeInItsSession(t *testing.T) {
	f := newSessionFixture(t)
	if _, err := f.run("unapproved", f.command); err == nil {
		t.Fatal("the fixture command must need approval, or this test proves nothing")
	}
	rule := f.approveForSession(t, "s1", 0)
	if rule.Scope != "go test in sub" || rule.ExpiresAt.Sub(rule.CreatedAt) != DefaultSessionRuleTTL {
		t.Fatalf("unexpected rule: %+v", rule)
	}
	if matchRule(f.zsp, "s1", "go -C sub test -count=1 ./pkg", f.ws, "bash") == nil {
		t.Fatal("other arguments within the scope must be covered")
	}
	for name, got := range map[string]*RememberedRule{
		"another session":                   matchRule(f.zsp, "s2", f.command, f.ws, "bash"),
		"no session":                        matchRule(f.zsp, "", f.command, f.ws, "bash"),
		"another workspace":                 matchRule(f.zsp, "s1", f.command, t.TempDir(), "bash"),
		"another shell":                     matchRule(f.zsp, "s1", f.command, f.ws, "cmd"),
		"another folder":                    matchRule(f.zsp, "s1", "go -C other test ./...", f.ws, "bash"),
		"another subcommand":                matchRule(f.zsp, "s1", "go -C sub run .", f.ws, "bash"),
		"a dangerous flag":                  matchRule(f.zsp, "s1", "go -C sub test -exec ./evil ./...", f.ws, "bash"),
		"an exact-text match from anywhere": MatchRememberedRule(f.zsp, f.command, f.ws, "bash"),
	} {
		if got != nil {
			t.Errorf("%s must not be covered by %s", name, got.ID)
		}
	}

	// And through the real authorization path: the retry spends the ordinary one-time permit the
	// approval issued, and every run after that gets a single-use permit minted from the rule.
	if id, err := f.run("s1", f.command); err != nil || id != "" {
		t.Fatalf("retry of the approved request: rule %q, err %v", id, err)
	}
	for i := 0; i < 2; i++ {
		if id, err := f.run("s1", f.command); err != nil || id != rule.ID {
			t.Fatalf("approved session, run %d: rule %q, err %v", i, id, err)
		}
	}
	for _, command := range []string{"go -C sub test ./pkg", "go -C sub test -count=1 .", "go -C sub test -run TestX ./pkg/..."} {
		if id, err := f.for_(command).run("s1", command); err != nil || id != rule.ID {
			t.Fatalf("%q with its own checks: rule %q, err %v", command, id, err)
		}
	}
	if _, err := f.run("s2", f.command); err == nil {
		t.Fatal("another session must still be asked")
	}

	f.write(t, "go.cmd", "@echo planted\n")
	if matchRule(f.zsp, "s1", f.command, f.ws, "bash") != nil {
		t.Fatal("a planted go.cmd must stop the rule")
	}
}

func TestSessionApprovalEnds(t *testing.T) {
	f := newSessionFixture(t)
	rule := f.approveForSession(t, "s1", 48*time.Hour)
	if rule.ExpiresAt.Sub(rule.CreatedAt) != MaxSessionRuleTTL {
		t.Fatalf("the lifetime must be capped: %v", rule.ExpiresAt.Sub(rule.CreatedAt))
	}
	if n, err := ForgetCommand(f.zsp, "go -C sub test -v ./pkg", f.ws); err != nil || n != 1 {
		t.Fatalf("denying a command in the scope must end the rule: removed %d, err %v", n, err)
	}
	if matchRule(f.zsp, "s1", f.command, f.ws, "bash") != nil {
		t.Fatal("a removed rule must not match")
	}

	rule = f.approveForSession(t, "s1b", 0)
	secret, err := loadOrCreatePEPSecret(f.zsp)
	if err != nil {
		t.Fatal(err)
	}
	rule.CreatedAt = time.Now().Add(-5 * time.Hour)
	rule.ExpiresAt = time.Now().Add(-time.Hour)
	f.rewriteRule(t, *rule, secret)
	if matchRule(f.zsp, "s1b", f.command, f.ws, "bash") != nil {
		t.Fatal("an expired rule must not match")
	}
}

func (f coachFixture) rewriteRule(t *testing.T, rule RememberedRule, secret string) {
	t.Helper()
	rule.Signature = ""
	if secret != "" {
		rule.Signature = ruleSignature(secret, rule)
	}
	data, err := json.MarshalIndent(rule, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulePath(f.zsp, rule.ID), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSessionApprovalCannotBeRetargeted(t *testing.T) {
	f := newSessionFixture(t)
	rule := f.approveForSession(t, "s1", 0)
	path := rulePath(f.zsp, rule.ID)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(original), `"s1"`, `"s2"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if matchRule(f.zsp, "s2", f.command, f.ws, "bash") != nil {
		t.Fatal("editing the session id in the rule file must invalidate it")
	}
}

func TestSessionApprovalNeedsAnIdentifiedSession(t *testing.T) {
	f := newSessionFixture(t)
	p := f.ask(t, "s1", f.command)
	for name, mutate := range map[string]func(*PendingApproval){
		"no session":      func(p *PendingApproval) { p.SessionID = "" },
		"shared session":  func(p *PendingApproval) { p.SessionID = "default" },
		"linked sessions": func(p *PendingApproval) { p.RequestingSessionID = "someone-else" },
		"push":            func(p *PendingApproval) { p.Command = "git push" },
		"delete effect":   func(p *PendingApproval) { p.Actions = []string{"fs:file:delete"} },
	} {
		q := p
		mutate(&q)
		if _, err := CheckSessionApprovable(f.zsp, q); !errors.Is(err, ErrNotRememberable) {
			t.Errorf("%s: want ErrNotRememberable, got %v", name, err)
		}
	}
	if _, err := ApproveForSession(f.zsp, p, 0, "developer"); !errors.Is(err, ErrNotRememberable) {
		t.Errorf("a request nobody approved must not become a session rule, got %v", err)
	}
}
