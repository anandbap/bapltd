package cmd

import "testing"

func TestClaimedSessionWithoutOwnerRefused(t *testing.T) {
	if refused, why := sessionBindingConflict([]string{t.TempDir()}, "sess-A", []int{42}, true); !refused || why == "" {
		t.Fatal("agent B could claim agent A's orphaned session")
	}
}

func TestClaimedSessionRefusedWhenProcessListUnreadable(t *testing.T) {
	if refused, why := sessionBindingConflict([]string{t.TempDir()}, "sess-A", nil, false); !refused || why == "" {
		t.Fatal("accepted a claimed session without a process list")
	}
}

func TestPlainTerminalWithoutSessionStillWorks(t *testing.T) {
	dir := t.TempDir()
	if refused, why := sessionBindingConflict([]string{dir}, "", nil, false); refused {
		t.Fatal(why)
	}
	if refused, _ := sessionBindingConflict([]string{dir}, "sess-A", nil, false); !refused {
		t.Fatal("terminal exemption also covered an explicit session")
	}
}
