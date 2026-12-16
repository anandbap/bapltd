package capability

import (
	"runtime"
	"strings"
	"testing"
)

func TestAgentBoxMountsBapshOverTheShells(t *testing.T) {
	ws := "/work/project"
	if runtime.GOOS == "windows" {
		ws = `C:\work\project`
	}
	b := AgentBox{Profile: New(ws), Self: "/opt/bapedge", IdentitySocket: "/run/id.sock",
		ShellSocket: "/tmp/run/shell.sock", ShellPaths: []string{"/usr/bin/bash", "/bin/dash"}}
	args, err := b.BwrapArgs([]string{"agent"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	usr := strings.Index(joined, "--ro-bind /usr /usr")
	for _, want := range []string{"--ro-bind /opt/bapedge /usr/bin/bash", "--ro-bind /opt/bapedge /bin/dash"} {
		if at := strings.Index(joined, want); at < 0 || at < usr {
			t.Fatalf("%q must be mounted after /usr: %s", want, joined)
		}
	}
	if !strings.Contains(joined, "--bind /tmp/run/shell.sock "+BoxShellSocket) {
		t.Fatalf("the decision socket is not mounted: %s", joined)
	}

	b.ShellPaths = nil
	if _, err := b.BwrapArgs([]string{"agent"}); err == nil {
		t.Fatal("a box that asks for bapsh but has no shell to replace must not start")
	}

	b.ShellSocket = ""
	args, err = b.BwrapArgs([]string{"agent"})
	if err != nil || strings.Contains(strings.Join(args, " "), BoxShellSocket) {
		t.Fatalf("without bapsh nothing should change: %v %v", err, args)
	}
}
