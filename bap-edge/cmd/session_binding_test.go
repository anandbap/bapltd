package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mark writes a session marker for pid, as BAP does when it registers an agent session.
func mark(t *testing.T, dir, session, app string, pid int, birth string) {
	t.Helper()
	data, _ := json.Marshal(sessionRecord{SessionID: session, PID: pid, AppID: app, Birth: birth})
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("pid-%d.json", pid)), data, 0600); err != nil {
		t.Fatal(err)
	}
}

// The process these tests register as agent A's. It is alive and its start time is real.
func agentA() (int, string) { return os.Getpid(), processBirth(os.Getpid()) }

func TestSessionBindingAnotherAgentCannotNameASessionTheOSSaysIsNotItsOwn(t *testing.T) {
	dir := t.TempDir()
	pid, birth := agentA()
	if birth == "" {
		t.Skip("this platform does not report a process start time")
	}
	mark(t, dir, "sess-A", "claude", pid, birth)

	// Agent B is a different process tree: A's process is not among its ancestors.
	if conflict, why := sessionBindingConflict([]string{dir}, "sess-A", []int{pid + 100000, 1}, true); !conflict {
		t.Fatal("agent B used agent A's session id and was believed")
	} else if !strings.Contains(why, "sess-A") {
		t.Fatalf("the refusal must name the session: %q", why)
	}
}

func TestSessionBindingTheOwnerIsNeverRefused(t *testing.T) {
	dir := t.TempDir()
	pid, birth := agentA()
	if birth == "" {
		t.Skip("no process start time")
	}
	mark(t, dir, "sess-A", "claude", pid, birth)
	if conflict, why := sessionBindingConflict([]string{dir}, "sess-A", []int{4242, pid, 1}, true); conflict {
		t.Fatalf("a process inside the session was refused: %s", why)
	}
}

func TestSessionBindingOnlyPositiveEvidenceRefuses(t *testing.T) {
	dir := t.TempDir()
	pid, birth := agentA()
	if birth == "" {
		t.Skip("no process start time")
	}
	other := []int{pid + 100000}

	// Nobody owns the claimed session: left as it is today.
	if c, _ := sessionBindingConflict([]string{dir}, "sess-new", other, true); c {
		t.Fatal("a session no live process owns was refused")
	}
	// An owner that has gone (the start time no longer matches): the id may have been reused.
	mark(t, dir, "sess-old", "claude", pid, birth+"-stale")
	if c, _ := sessionBindingConflict([]string{dir}, "sess-old", other, true); c {
		t.Fatal("a session whose owner has exited was refused")
	}
	// The process table could not be read: the caller's ancestry is unknown.
	mark(t, dir, "sess-A", "claude", pid, birth)
	if c, _ := sessionBindingConflict([]string{dir}, "sess-A", other, false); c {
		t.Fatal("refused without knowing the caller's ancestry")
	}
	// No claim at all.
	if c, _ := sessionBindingConflict([]string{dir}, "  ", other, true); c {
		t.Fatal("an empty claim was refused")
	}
}

// The check authz asks applies to a session id the caller named (a flag or the environment) and to
// nothing else, so a plain terminal that names no session never starts failing.
func TestSessionBindingHookAppliesOnlyToClaimedSessions(t *testing.T) {
	dir := t.TempDir()
	pid, birth := agentA()
	if birth == "" {
		t.Skip("no process start time")
	}
	mark(t, dir, "sess-hook-claim", "claude", pid, birth) // owned by this test process, which is not its own ancestor
	prev := ownershipDirs
	ownershipDirs = func() []string { return []string{dir} }
	t.Cleanup(func() { ownershipDirs = prev })
	t.Setenv("BAP_SESSION_ID", "")
	t.Setenv("LTD_SESSION_ID", "")

	if err := checkSessionOwnership("sess-hook-claim"); err != nil {
		t.Fatalf("a session id nobody claimed was refused: %v", err)
	}
	t.Setenv("BAP_SESSION_ID", "sess-hook-claim")
	if err := checkSessionOwnership("sess-hook-claim"); err == nil {
		t.Fatal("a session named through the environment, owned by another live process, was believed")
	}
	t.Setenv("BAP_SESSION_ID", "")
	noteClaimedSession("sess-hook-claim") // named through a flag
	if err := checkSessionOwnership("sess-hook-claim"); err == nil {
		t.Fatal("a session named through a flag, owned by another live process, was believed")
	}
}

// The process that started this test is an ancestor of it: a session it owns is ours to use.
func TestSessionBindingHookAllowsTheOwnersOwnTree(t *testing.T) {
	dir := t.TempDir()
	ppid := os.Getppid()
	birth := processBirth(ppid)
	if birth == "" {
		t.Skip("no process start time")
	}
	mark(t, dir, "sess-mine", "claude", ppid, birth)
	prev := ownershipDirs
	ownershipDirs = func() []string { return []string{dir} }
	t.Cleanup(func() { ownershipDirs = prev })
	noteClaimedSession("sess-mine")
	if err := checkSessionOwnership("sess-mine"); err != nil {
		t.Fatalf("the owner's own process tree was refused: %v", err)
	}
}

// A shared terminal window is not an agent: registering it must not make every tab "its" session.
func TestSessionBindingASharedTerminalDoesNotOwnASession(t *testing.T) {
	dir := t.TempDir()
	pid, birth := agentA()
	if birth == "" {
		t.Skip("no process start time")
	}
	mark(t, dir, "sess-tab", "WindowsTerminal", pid, birth)
	if c, _ := sessionBindingConflict([]string{dir}, "sess-tab", []int{pid + 100000}, true); c {
		t.Fatal("a terminal host was treated as an agent")
	}
}
