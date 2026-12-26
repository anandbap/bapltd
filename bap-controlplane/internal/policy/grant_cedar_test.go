package policy

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func cedarText(s string) *string { return &s }

func TestGrantCedarDecisions(t *testing.T) {
	rules := GrantRules{Enforce: true, Rules: []GrantRule{{AgentType: "finance", Action: "HTTP:GET", Resource: "/orders/*", Until: later}},
		Cedar: cedarText(`
forbid(principal, action, resource) when { context.resource like "/orders/private/*" };
forbid(principal, action, resource) when { context.subagent && context.depth > 2 };
permit(principal, action, resource) when { context.agent_type == "support" && context.action == "http:get" && context.resource == "/tickets" };
`)}
	d, err := rules.Compile()
	if err != nil {
		t.Fatal(err)
	}
	finance := GrantSubject{AgentType: "finance"}
	cases := []struct {
		name             string
		sub              GrantSubject
		action, resource string
		allow            bool
	}{
		{"rule permits", finance, "HTTP:GET", "/orders/7", true},
		{"action is case insensitive", finance, "http:get", "/orders/7", true},
		{"other action", finance, "HTTP:DELETE", "/orders/7", false},
		{"other type", GrantSubject{AgentType: "intern"}, "HTTP:GET", "/orders/7", false},
		{"forbid beats permit", finance, "HTTP:GET", "/orders/private/7", false},
		{"dot dot does not reach around a forbid", finance, "HTTP:GET", "/orders/x/../private/7", false},
		{"deep subagent", GrantSubject{AgentType: "finance", Subagent: true, Depth: 3}, "HTTP:GET", "/orders/7", false},
		{"shallow subagent", GrantSubject{AgentType: "finance", Subagent: true, Depth: 1}, "HTTP:GET", "/orders/7", true},
		{"admin permit", GrantSubject{AgentType: "support"}, "HTTP:GET", "/tickets", true},
		{"no action", finance, "", "/orders/7", false},
		{"no resource", finance, "HTTP:GET", "", false},
	}
	for _, c := range cases {
		if got := d.Refusal(c.sub, c.action, c.resource); (got == "") != c.allow {
			t.Errorf("%s: allow=%t, refusal %q", c.name, c.allow, got)
		}
	}
}

func TestGrantCedarRuleTextIsNotPolicy(t *testing.T) {
	// A rule value full of Cedar syntax must stay a literal.
	g := GrantRules{Enforce: true, Rules: []GrantRule{{AgentType: "a", Action: `x"||true||"`, Resource: `/a\"*b*`, Until: later}}}
	d, err := g.Compile()
	if err != nil {
		t.Fatal(err)
	}
	if d.Refusal(GrantSubject{AgentType: "a"}, "anything", "/elsewhere") == "" {
		t.Fatal("a quote in a rule escaped into the policy")
	}
	if got := d.Refusal(GrantSubject{AgentType: "a"}, `x"||true||"`, `/a\"*b/c`); got != "" {
		t.Fatalf("the literal rule must still match itself: %s", got)
	}
	if d.Refusal(GrantSubject{AgentType: "a"}, `x"||true||"`, `/a\"Zb/c`) == "" {
		t.Fatal("an inner * in a rule acted as a wildcard")
	}
}

func TestGrantCedarEvaluationErrorRefuses(t *testing.T) {
	d, err := GrantRules{Enforce: true, Rules: []GrantRule{{AgentType: "*", Action: "*", Resource: "*", Until: later}},
		Cedar: cedarText(`forbid(principal, action, resource) when { context.no_such_attribute == "x" };`)}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	if d.Refusal(GrantSubject{AgentType: "a"}, "HTTP:GET", "/orders/7") == "" {
		t.Fatal("a forbid that fails to evaluate must not turn into an allow")
	}
}

var later = time.Now().Add(time.Hour)

func TestGrantCedarStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s := NewStore("", "")
	if err := s.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if s.GrantDecider().Enforced() {
		t.Fatal("rules must be off until an admin turns them on")
	}
	all := []GrantRule{{AgentType: "*", Action: "*", Resource: "*", Months: 1}}
	if _, err := s.SetGrantRules(GrantRules{Enforce: true, Rules: all, Cedar: cedarText(`forbid(`)}); !errors.Is(err, ErrGrantRule) {
		t.Fatalf("policies that do not parse must be refused when saved: %v", err)
	}
	deny := `forbid(principal, action, resource) when { context.resource == "/payroll" };`
	if _, err := s.SetGrantRules(GrantRules{Enforce: true, Rules: all, Cedar: &deny}); err != nil {
		t.Fatal(err)
	}
	sub := GrantSubject{AgentType: "a"}
	if s.GrantDecider().Refusal(sub, "HTTP:GET", "/payroll") == "" {
		t.Fatal("saved forbid not applied")
	}

	// A client that only edits the rule list does not know about Cedar.
	if _, err := s.SetGrantRules(GrantRules{Enforce: true, Rules: all}); err != nil {
		t.Fatal(err)
	}
	again := NewStore("", "")
	if err := again.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if again.GrantDecider().Refusal(sub, "HTTP:GET", "/payroll") == "" {
		t.Fatal("a rules-only update or a restart dropped the forbid")
	}

	before, err := s.SetGrantRules(GrantRules{Enforce: true, Rules: all, Cedar: cedarText("")})
	if err != nil {
		t.Fatal(err)
	}
	if got := before.Narrowed(s.GrantRules()); len(got) != 1 || got[0] != "*" {
		t.Fatalf("a Cedar change must reissue every grant, got %v", got)
	}
	if got := s.GrantDecider().Refusal(sub, "HTTP:GET", "/payroll"); got != "" {
		t.Fatalf("cleared forbid still applies: %s", got)
	}
}
