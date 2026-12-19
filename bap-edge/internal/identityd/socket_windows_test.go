//go:build windows

package identityd

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestListenBoxedResolvesPeerPIDOnWindows(t *testing.T) {
	dir := t.TempDir()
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
