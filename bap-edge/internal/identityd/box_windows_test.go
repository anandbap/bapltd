//go:build windows

package identityd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestBoxHelper is not a test. It is the agent in TestDetachedProcessKeepsItsInstance: told to, it
// starts a second copy of itself, prints that copy's PID and exits, leaving the copy orphaned.
func TestBoxHelper(t *testing.T) {
	switch os.Getenv("BAP_BOX_HELPER") {
	case "root":
		// No waiting: the first thing this agent does is orphan a child.
		child := exec.Command(os.Args[0], "-test.run=TestBoxHelper$")
		child.Env = append(os.Environ(), "BAP_BOX_HELPER=orphan")
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		fmt.Printf("orphan %d\n", child.Process.Pid)
		os.Exit(0)
	case "orphan":
		time.Sleep(2 * time.Minute)
		os.Exit(0)
	}
}

func TestDetachedProcessKeepsItsInstance(t *testing.T) {
	root := exec.Command(os.Args[0], "-test.run=TestBoxHelper$")
	root.Env = append(os.Environ(), "BAP_BOX_HELPER=root")
	stdout, err := root.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := StartHeld(root); err != nil {
		t.Fatal(err)
	}
	defer root.Process.Kill()

	b, err := newBox(root.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	inst := &Instance{ID: "agent", RootPID: root.Process.Pid, box: b}
	s := &Service{byRoot: map[int]*Instance{root.Process.Pid: inst}}
	if got, err := s.attribute(root.Process.Pid); err != nil || got != inst {
		t.Fatalf("root process: %v %v", got, err)
	}
	if _, err := s.attribute(os.Getpid()); !errors.Is(err, errNotAgent) {
		t.Fatalf("a process outside the job was attributed: %v", err)
	}

	if err := Release(root.Process.Pid); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "orphan ")))
	if err != nil {
		t.Fatalf("helper said %q", line)
	}
	p, err := os.FindProcess(orphan)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Kill()
	_ = root.Wait()

	if !b.Contains(orphan) {
		t.Fatal("the orphaned process left the job")
	}
	if isDescendant(orphan, os.Getpid()) {
		t.Fatal("the helper did not orphan its child, so this test proves nothing")
	}
	// Without the job this is errNotAgent, which is what lets a caller start a fresh root instance.
	if _, err := s.attribute(orphan); !errors.Is(err, errEnded) {
		t.Fatalf("orphan of an ended instance: want errEnded, got %v", err)
	}

	_ = p.Kill()
	for deadline := time.Now().Add(10 * time.Second); b.Active(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("job still reports processes after they all exited")
		}
	}
}
