package discovery

import (
	"testing"
	"time"
)

func found(name, signature string) Asset {
	return Asset{ID: name, Owner: "dev@corp.test", State: "present", FirstSeen: time.Now(),
		Observation: Observation{Kind: "mcp_config", Name: name, Signature: signature}}
}

var approvedRegistry = []Approved{{Name: "github", Kind: "mcp_config", Signature: "sig-1"}}

func TestUnknownAgentIsListedAsUnknown(t *testing.T) {
	// The approved name on something else is still unknown.
	got := Compare([]Asset{found("github", "sig-other")}, approvedRegistry, time.Hour, time.Now())
	if len(got.Unknown) != 1 || len(got.Known) != 0 || got.Unknown[0].Owner == "" || got.Unknown[0].DecideBy.IsZero() {
		t.Fatalf("%+v", got)
	}
}

func TestRenamedAgentIsStillFound(t *testing.T) {
	got := Compare([]Asset{found("totally-different", "sig-1")}, approvedRegistry, time.Hour, time.Now())
	if len(got.Known) != 1 || len(got.Unknown) != 0 || len(got.ApprovedNotSeen) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestApprovedAgentNotSeenIsListed(t *testing.T) {
	got := Compare(nil, approvedRegistry, time.Hour, time.Now())
	if len(got.ApprovedNotSeen) != 1 || got.ApprovedNotSeen[0].Name != "github" {
		t.Fatalf("%+v", got)
	}
}
