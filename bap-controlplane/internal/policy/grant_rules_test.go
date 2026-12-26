package policy

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestGrantRulesAllows(t *testing.T) {
	g := GrantRules{Enforce: true, Rules: []GrantRule{
		{AgentType: "finance-agent", Action: "read", Resource: "/records/*", Until: time.Now().Add(time.Hour)},
		{AgentType: "*", Action: "ping", Resource: "/health", Until: time.Now().Add(time.Hour)},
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
	if _, err := s.SetGrantRules(GrantRules{Enforce: true, Rules: []GrantRule{{AgentType: " Finance-Agent ", Action: "x", Resource: "/1", Months: 1}}}); err != nil {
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
	if reason := again.GrantDecider().Refusal(GrantSubject{AgentType: "finance-agent"}, "x", "/1"); reason != "" {
		t.Fatalf("the rule lost its expiry on restart: %s", reason)
	}
}

func TestGrantRulesExpire(t *testing.T) {
	s := NewStore("", "")
	save := func(r GrantRule) (GrantRules, error) {
		if _, err := s.SetGrantRules(GrantRules{Enforce: true, Rules: []GrantRule{r}}); err != nil {
			return GrantRules{}, err
		}
		return s.GrantRules(), nil
	}
	rule := GrantRule{AgentType: "a", Action: "x", Resource: "/1"}
	if _, err := save(rule); !errors.Is(err, ErrGrantRule) {
		t.Fatalf("a new rule that does not say how long must be refused: %v", err)
	}
	month := rule
	month.Months = 1
	first, err := save(month)
	if err != nil {
		t.Fatal(err)
	}
	again, err := save(rule) // as a client saving the list for some other reason
	if err != nil || !again.Rules[0].Until.Equal(first.Rules[0].Until) {
		t.Fatalf("saving without months must not move the expiry: %v %v", again.Rules, err)
	}
	year := rule
	year.Months = 12
	renewed, err := save(year)
	if err != nil || !renewed.Rules[0].Until.After(first.Rules[0].Until) {
		t.Fatalf("months must renew: %v %v", renewed.Rules, err)
	}
	if got := first.Narrowed(renewed); len(got) != 0 {
		t.Fatalf("renewing takes nothing away, got %v", got)
	}
	// The compiled rules are kept between changes, so a lapse must show without one.
	soon := rule
	soon.Until = time.Now().Add(2 * time.Second)
	d, err := GrantRules{Enforce: true, Rules: []GrantRule{soon}}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Refusal(GrantSubject{AgentType: "a"}, "x", "/1"); got != "" {
		t.Fatal(got)
	}
	time.Sleep(3 * time.Second)
	if d.Refusal(GrantSubject{AgentType: "a"}, "x", "/1") == "" {
		t.Fatal("an expired rule still allowed")
	}
}
