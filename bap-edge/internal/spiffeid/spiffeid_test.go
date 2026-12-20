package spiffeid

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The exact strings BAP issues. Receipts, policy rules and stored sessions name identities by them,
// so a change here changes every record that follows.
func TestEveryBuilderProducesTheShapeBAPAlreadyIssues(t *testing.T) {
	cases := []struct {
		got, want string
		kind      Kind
		segs      []string
	}{
		{CA("bap.internal"), "spiffe://bap.internal/ca", KindCA, nil},
		{Workstation("bap.internal", "wkstn-4f9938cd-User"), "spiffe://bap.internal/workstation/wkstn-4f9938cd-User", KindWorkstation, []string{"wkstn-4f9938cd-User"}},
		{WorkstationSession("bap.internal", "w1", "s-9"), "spiffe://bap.internal/workstation/w1/session/s-9", KindWorkstationSession, []string{"w1", "s-9"}},
		{WorkstationPrincipal("bap.internal", "w1", "agent-claude-code-f9c71da5"), "spiffe://bap.internal/workstation/w1/principal/agent-claude-code-f9c71da5", KindWorkstationPrincipal, []string{"w1", "agent-claude-code-f9c71da5"}},
		{Principal("bap.internal", "p-1"), "spiffe://bap.internal/principal/p-1", KindPrincipal, []string{"p-1"}},
		{AgentClient("bap.internal", "claude-code"), "spiffe://bap.internal/agent/claude-code", KindAgentClient, []string{"claude-code"}},
		{AppInstance("bap.internal", "fleet-service", "inst-001"), "spiffe://bap.internal/app/fleet-service/instance/inst-001", KindAppInstance, []string{"fleet-service", "inst-001"}},
		{RoleSession("bap.internal", "claude-code", []byte{0xde, 0xad, 0xbe, 0xef}), "spiffe://bap.internal/role/claude-code/session/deadbeef", KindRoleSession, []string{"claude-code", "deadbeef"}},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %q want %q", c.kind, c.got, c.want)
		}
		p, err := Parse(c.got)
		if err != nil {
			t.Errorf("%s: %v", c.kind, err)
			continue
		}
		if p.Kind != c.kind || p.TrustDomain != "bap.internal" || strings.Join(p.Segments, "|") != strings.Join(c.segs, "|") {
			t.Errorf("%s: parsed as %+v", c.kind, p)
		}
	}
}

// A value must not be able to add a path segment or change what an ID names.
func TestAValueCannotChangeTheShapeOfAnID(t *testing.T) {
	id := Workstation("bap.internal", "evil/principal/admin")
	p, err := Parse(id)
	if err != nil || p.Kind != KindWorkstation || len(p.Segments) != 1 || !strings.HasPrefix(p.Segments[0], "evil-principal-admin..h") {
		t.Fatalf("%q parsed as %+v, %v", id, p, err)
	}
	if strings.ContainsAny(strings.TrimPrefix(id, "spiffe://bap.internal/workstation/"), "/%") {
		t.Fatalf("a slash or an encoding survived: %q", id)
	}
}

// A value the standard does not allow is rewritten, and nothing else can take the rewritten form.
func TestARewrittenValueCannotBeClaimed(t *testing.T) {
	colon := Principal("bap.internal", "a:b")
	p, err := Parse(colon)
	if err != nil || colon == Principal("bap.internal", "a-b") || Principal("bap.internal", p.Segments[0]) == colon {
		t.Fatalf("a:b became %q, which another value can claim: %v", colon, err)
	}
}

func TestParseRefusesWhatBAPDoesNotIssue(t *testing.T) {
	for _, bad := range []string{
		"", "https://bap.internal/workstation/w", "spiffe://", "spiffe://bap.internal", "spiffe://bap.internal/",
		"spiffe://bap.internal/workstation", "spiffe://bap.internal/workstation/", "spiffe://bap.internal/workstation//session/s",
		"spiffe://bap.internal/workstation/w/unknown/x", "spiffe://bap.internal/workstation/w/session/s/extra",
		"spiffe://bap.internal/role/r", "spiffe://bap.internal/role/r/session/", "spiffe://bap.internal/role/a%2Fb/session/s", "spiffe://bap.internal/role/../session/s", "spiffe://bap.internal/ca/x",
	} {
		if p, err := Parse(bad); err == nil {
			t.Errorf("%q must be refused, parsed as %+v", bad, p)
		}
	}
}

func readNormalised(t *testing.T, path string) (string, bool) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n"), true
}

// bap-edge and bap-controlplane are separate modules, so each has its own copy. They must stay the same.
func TestTheControlPlaneCopyIsIdentical(t *testing.T) {
	mine, ok := readNormalised(t, "spiffeid.go")
	if !ok {
		t.Fatal("cannot read spiffeid.go")
	}
	theirs, ok := readNormalised(t, filepath.Join("..", "..", "..", "bap-controlplane", "internal", "spiffeid", "spiffeid.go"))
	if !ok {
		t.Skip("the control plane is not checked out beside bap-edge")
	}
	if mine != theirs {
		t.Fatal("bap-edge and bap-controlplane have different copies of internal/spiffeid/spiffeid.go: change both")
	}
}

// Production code must not build an ID by hand: that is how three shapes appeared.
func TestNoProductionCodeBuildsAnIDWithoutThisPackage(t *testing.T) {
	builds := regexp.MustCompile(`spiffe://(%s|"\s*\+)|"spiffe://"\s*\+`)
	skip := regexp.MustCompile(`log\.Printf|HasPrefix|^\s*//`)
	for _, root := range []string{filepath.Join("..", ".."), filepath.Join("..", "..", "..", "bap-controlplane")} {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			if strings.Contains(filepath.ToSlash(path), "/internal/spiffeid/") {
				return nil
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			for i, line := range strings.Split(string(raw), "\n") {
				if builds.MatchString(line) && !skip.MatchString(line) {
					t.Errorf("%s:%d builds a SPIFFE ID by hand; use internal/spiffeid: %s", filepath.ToSlash(path), i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
	}
}
