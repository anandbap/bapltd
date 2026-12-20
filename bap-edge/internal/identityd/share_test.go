package identityd

import (
	"os"
	"testing"
)

// An agent's children must not be able to act as the agent.
func TestOnlyTheAgentAndItsOwnBapedgeMayAsk(t *testing.T) {
	if !Supported {
		t.Skip("no process attribution on this platform")
	}
	old := isBAPClient
	defer func() { isBAPClient = old }()

	self, parent := os.Getpid(), os.Getppid()
	grandparent, err := ParentOf(parent)
	if err != nil {
		t.Skip("no grandparent to test with")
	}
	for name, c := range map[string]struct {
		root   int
		client bool
		ok     bool
	}{
		"the agent process itself":      {self, false, true},
		"bapedge started by the agent":  {parent, true, true},
		"a script started by the agent": {parent, false, false},
		"bapedge started by that child": {grandparent, true, false},
	} {
		isBAPClient = func(int) bool { return c.client }
		if err := mayAsk(&Instance{RootPID: c.root}, self); (err == nil) != c.ok {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
