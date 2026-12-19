//go:build darwin

package identityd

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestListenBoxedResolvesPeerPIDOnDarwin(t *testing.T) {
	// macOS sockaddr_un.sun_path is limited to 104 bytes; t.TempDir() + test name can exceed it.
	dir, err := os.MkdirTemp("/tmp", "bap-peer-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "peer.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	pidCh := make(chan int, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			pidCh <- 0
			return
		}
		defer conn.Close()
		pidCh <- peerPID(conn)
	}()

	client, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer client.Close()

	got := <-pidCh
	if got != os.Getpid() {
		t.Fatalf("expected peerPID=%d, got %d", os.Getpid(), got)
	}
}

func TestParseLsofCallerPID(t *testing.T) {
	want := "127.0.0.1:54321->127.0.0.1:8080"
	// Same process owns both ends (e.g. TestCallerPIDOfLoopbackConnection).
	sameProc := "p4242\nn127.0.0.1:8080->127.0.0.1:54321\nn127.0.0.1:54321->127.0.0.1:8080\n"
	if pid, err := parseLsofCallerPID(sameProc, want); err != nil || pid != 4242 {
		t.Fatalf("same-process lookup = (%d, %v), want (4242, nil)", pid, err)
	}
	// Separate server and client processes: must pick the client end, not the server end.
	twoProcs := "p100\nn127.0.0.1:8080->127.0.0.1:54321\np200\nn127.0.0.1:54321->127.0.0.1:8080\n"
	if pid, err := parseLsofCallerPID(twoProcs, want); err != nil || pid != 200 {
		t.Fatalf("two-process lookup = (%d, %v), want (200, nil)", pid, err)
	}
	if _, err := parseLsofCallerPID("p100\nn127.0.0.1:8080->127.0.0.1:54321\n", want); err == nil {
		t.Fatal("expected error when client endpoint is absent")
	}
}
