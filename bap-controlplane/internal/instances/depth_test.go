package instances

import (
	"fmt"
	"strings"
	"testing"
)

// R13: authority is delegated at most three times from the agent a person or schedule started.
func TestDelegationStopsAtThreeHops(t *testing.T) {
	r := New()
	register := func(n int, parent string) (*Instance, error) {
		key := fmt.Sprintf("key-%d", n)
		return r.Register(Request{Host: "h", Definition: "agent", Parent: parent, JKT: key, PublicKey: key, Claim: AssuranceProcess})
	}
	parent := ""
	for depth := 0; depth <= 3; depth++ {
		in, err := register(depth, parent)
		if err != nil || in.Depth != depth {
			t.Fatalf("depth %d: %+v %v", depth, in, err)
		}
		parent = in.ID
	}
	if _, err := register(4, parent); err == nil || !strings.Contains(err.Error(), "too deep") {
		t.Fatalf("a fourth subagent registered: %v", err)
	}
}
