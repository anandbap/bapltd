package instances

import "testing"

func TestAnInstanceWithNoTierIsLocal(t *testing.T) {
	in, err := New().Register(Request{Host: "h", Definition: "agent", JKT: "k", PublicKey: "p"})
	if err != nil || in.Tier != TierLocal {
		t.Fatalf("%v %v", in, err)
	}
}

func TestOnlyAnExactEnterpriseTierIsEnterprise(t *testing.T) {
	r := New()
	a, _ := r.Register(Request{Host: "h", Definition: "agent", JKT: "k1", PublicKey: "p1", Tier: "Enterprise"})
	b, _ := r.Register(Request{Host: "h", Definition: "agent", JKT: "k2", PublicKey: "p2", Tier: TierEnterprise})
	if a.Tier != TierLocal || b.Tier != TierEnterprise {
		t.Fatalf("%q %q", a.Tier, b.Tier)
	}
}

func TestAChildOfALocalInstanceIsLocal(t *testing.T) {
	r := New()
	p, _ := r.Register(Request{Host: "h", Definition: "agent", JKT: "k1", PublicKey: "p1"})
	c, err := r.Register(Request{Host: "h", Definition: "tool", Parent: p.ID, JKT: "k2", PublicKey: "p2", Tier: TierEnterprise})
	if err != nil || c.Tier != TierLocal {
		t.Fatalf("%v %v", c, err)
	}
}
