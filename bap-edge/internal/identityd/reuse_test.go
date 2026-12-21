package identityd

import (
	"context"
	"net/http"
	"os"
	"testing"
)

// A later process given the same number is not the agent that had it.
func TestAReusedProcessNumberIsNotTheSameAgent(t *testing.T) {
	old := procStart
	defer func() { procStart = old }()
	started := "first"
	procStart = func(int) (string, error) { return started, nil }

	self := os.Getpid()
	inst := &Instance{ID: "agent", RootPID: self, started: started}
	s := &Service{byRoot: map[int]*Instance{self: inst}}
	ctx := withPeer(context.Background(), self)
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil)

	if got, err := s.attribute(self); err != nil || got != inst {
		t.Fatalf("the agent itself: %v %v", got, err)
	}
	if _, err := callerPID(r); err != nil {
		t.Fatalf("the connected caller: %v", err)
	}

	started = "second"
	if _, err := s.attribute(self); err != errNotAgent {
		t.Errorf("a reused number was attributed to the agent: %v", err)
	}
	if len(s.byRoot) != 0 {
		t.Error("the ended instance was kept")
	}
	if _, err := callerPID(r); err == nil {
		t.Error("a connection outlived its process and was served")
	}
}
