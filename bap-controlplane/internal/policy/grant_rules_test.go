package policy

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestGrantRulesAllows(t *testing.T) {
	g := GrantRules{Enforce: true, Rules: []GrantRule{
		{AgentType: "finance-agent", Action: "read", Resource: "/records/*"},
		{AgentType: "*", Action: "ping", Resource: "/health"},
	}}
	for _, c := range []struct {
		agent, action, resource string
		want                    bool
	}{
		{"finance-agent", "read", "/records/7", true},
		{"finance-agent", "READ", "/records/team/*", true},
		{"other-agent", "ping", "/health", true},
		{"other-agent", "read", "/records/7", false},
		{"finance-agent", "write", "/records/7", false},
		{"finance-agent", "read", "/records/../secrets", false},
		{"finance-agent", "read", "*", false},
		{"finance-agent", "*", "/records/7", false},
		{"finance-agent", "read", "", false},
		{"finance-agent", "", "/records/7", false},
	} {
		if got := g.Allows(c.agent, c.action, c.resource); got != c.want {
			t.Errorf("Allows(%q, %q, %q) = %v, want %v", c.agent, c.action, c.resource, got, c.want)
		}
	}
	if !(GrantRules{}).Allows("anyone", "", "") {
		t.Error("rules that are not enforced must change nothing")
	}
}

func TestGrantRulesNarrowed(t *testing.T) {
	a := GrantRule{AgentType: "a", Action: "x", Resource: "/1"}
	b := GrantRule{AgentType: "b", Action: "x", Resource: "/1"}
	off := GrantRules{Rules: []GrantRule{a}}
	on := GrantRules{Enforce: true, Rules: []GrantRule{a, b}}
	if got := off.Narrowed(on); len(got) != 1 || got[0] != "*" {
		t.Errorf("turning enforcement on narrows everyone: %v", got)
	}
	if got := on.Narrowed(GrantRules{Enforce: true, Rules: []GrantRule{a}}); len(got) != 1 || got[0] != "b" {
		t.Errorf("removing b's rule narrows b only: %v", got)
	}
	if got := on.Narrowed(off); len(got) != 0 {
		t.Errorf("turning enforcement off narrows nobody: %v", got)
	}
}

func TestGrantRulesPersistAndValidate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s := NewStore("", "")
	if err := s.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetGrantRules(GrantRules{Enforce: true, Rules: []GrantRule{{AgentType: "a b", Action: "x", Resource: "/1"}}}); !errors.Is(err, ErrGrantRule) {
		t.Fatalf("a rule with a space must be refused: %v", err)
	}
	if _, err := s.SetGrantRules(GrantRules{Enforce: true, Rules: []GrantRule{{AgentType: " Finance-Agent ", Action: "x", Resource: "/1"}}}); err != nil {
		t.Fatal(err)
	}
	again := NewStore("", "")
	if err := again.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	got := again.Settings().GrantRules
	if !got.Enforce || len(got.Rules) != 1 || got.Rules[0].AgentType != "finance-agent" {
		t.Fatalf("rules did not survive a restart: %+v", got)
	}
}
