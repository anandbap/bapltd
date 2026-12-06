package identityd

import (
	"encoding/base64"
	"net"
	"os"
	"testing"
)

// The caller of a loopback connection must be found from the operating system's table, not from
// anything the caller says. Here the caller is this test process.
func TestCallerPIDOfLoopbackConnection(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		done <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-done
	defer server.Close()
	pid, err := CallerPID(client.LocalAddr().(*net.TCPAddr), ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	if pid != os.Getpid() {
		t.Fatalf("caller pid = %d, want %d", pid, os.Getpid())
	}
}

func TestProcessTreeHelpers(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	if !Alive(os.Getpid()) {
		t.Fatal("this process should be alive")
	}
	parent, err := ParentOf(os.Getpid())
	if err != nil || parent <= 0 {
		t.Fatalf("parent of this process: %d, %v", parent, err)
	}
	if !isDescendant(os.Getpid(), parent) {
		t.Fatal("a process is a descendant of its parent")
	}
	if isDescendant(parent, os.Getpid()) {
		t.Fatal("a parent is not a descendant of its child")
	}
}

func TestGrantKeyBinding(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"cnf":{"jkt":"abc"}}`))
	if got := grantKeyBinding("h." + payload + ".s"); got != "abc" {
		t.Fatalf("binding = %q, want abc", got)
	}
	for _, bad := range []string{"", "x", "a.b", "a.!!!.c"} {
		if got := grantKeyBinding(bad); got != "" {
			t.Fatalf("binding of %q = %q, want empty", bad, got)
		}
	}
}
