package spiffeid

import "testing"

const principalName = "urn:bap:principal:agent:claude-code-1a2b3c4d"

// A principal is named beneath its workstation whenever the workstation is known.
func TestAPrincipalIsNamedBeneathItsWorkstation(t *testing.T) {
	got := ForPrincipal("bap.internal", "w1", principalName)
	if got != WorkstationPrincipal("bap.internal", "w1", principalName) {
		t.Fatalf("not the canonical shape: %q", got)
	}
	p, err := Parse(got)
	if err != nil || p.Kind != KindWorkstationPrincipal {
		t.Fatalf("%q parsed as %+v, %v", got, p, err)
	}
	// With no workstation there is nothing to put it beneath.
	if got := ForPrincipal("bap.internal", "", principalName); got != Principal("bap.internal", principalName) {
		t.Fatalf("no workstation must give the short form: %q", got)
	}
}

// Records written before the merge hold the short form; they must still match the same principal.
func TestSamePrincipalIgnoresWhichShapeAnIDIsIn(t *testing.T) {
	long := ForPrincipal("bap.internal", "w1", principalName)
	short := Principal("bap.internal", principalName)
	other := ForPrincipal("bap.internal", "w1", "urn:bap:principal:agent:claude-code-ffffffff")

	cases := []struct {
		name string
		a, b string
		want bool
	}{
		{"same long", long, long, true},
		{"short and long", short, long, true},
		{"long and short", long, short, true},
		{"two short", short, short, true},
		{"different principal", long, other, false},
		{"same name, different workstation", long, ForPrincipal("bap.internal", "w2", principalName), false},
		{"different trust domain", long, ForPrincipal("other.example", "w1", principalName), false},
		{"not a principal", long, Workstation("bap.internal", "w1"), false},
		{"two non-principals", Workstation("bap.internal", "w1"), Workstation("bap.internal", "w1"), false},
		{"garbage", long, "not-an-id", false},
		{"empty", "", "", false},
	}
	for _, c := range cases {
		if got := SamePrincipal(c.a, c.b); got != c.want {
			t.Errorf("%s: SamePrincipal(%q, %q) = %v, want %v", c.name, c.a, c.b, got, c.want)
		}
	}
}
