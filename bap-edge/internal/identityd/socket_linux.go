//go:build linux

package identityd

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// ListenBoxed opens the unix socket that boxed agents reach the service on. A boxed agent has its own
// network namespace, so it cannot use the loopback port. The kernel reports the connecting process's ID
// translated into this process's PID namespace, so a caller is attributed to its instance by the same
// parent walk as on the TCP listener. It returns a stop function.
func (s *Service) ListenBoxed() (func(), error) {
	dir, err := os.MkdirTemp("", "bap-identity-") // 0700
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "identity.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	srv := &http.Server{
		Handler:           s.boxedHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, peerKey{}, peerPID(c))
		},
	}
	go func() { _ = srv.Serve(ln) }()
	s.mu.Lock()
	s.socket = path
	s.mu.Unlock()
	return func() { _ = srv.Close(); _ = os.RemoveAll(dir) }, nil
}

// peerPID returns the connecting process, or 0 when it is unknown or runs as another user.
func peerPID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0
	}
	var cred *syscall.Ucred
	if raw.Control(func(fd uintptr) {
		cred, err = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}) != nil || err != nil || cred == nil || int(cred.Uid) != os.Geteuid() {
		return 0
	}
	return int(cred.Pid)
}
