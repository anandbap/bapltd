//go:build windows

package identityd

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

// sioAFUnixGetPeerPID is SIO_AF_UNIX_GETPEERPID (_WSAIOR(IOC_VENDOR, 256)) from <afunix.h>.
const sioAFUnixGetPeerPID = 0x58000100

// ListenBoxed opens the AF_UNIX socket that boxed (AppContainer) agents reach the identity service on.
// Windows reports the connecting process's PID via SIO_AF_UNIX_GETPEERPID, and sameUser verifies the
// caller runs under the same Windows user SID.
func (s *Service) ListenBoxed() (func(), error) {
	dir, err := os.MkdirTemp("", "bap-identity-")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "identity.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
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

// peerPID returns the connecting process ID via SIO_AF_UNIX_GETPEERPID, or 0 when unknown or another user.
func peerPID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0
	}
	var pid uint32
	var bytesReturned uint32
	var ctlErr error
	if err := raw.Control(func(fd uintptr) {
		ctlErr = syscall.WSAIoctl(
			syscall.Handle(fd),
			sioAFUnixGetPeerPID,
			nil, 0,
			(*byte)(unsafe.Pointer(&pid)),
			uint32(unsafe.Sizeof(pid)),
			&bytesReturned,
			nil, 0,
		)
	}); err != nil || ctlErr != nil || pid == 0 {
		return 0
	}
	if same, err := sameUser(int(pid)); err != nil || !same {
		return 0
	}
	return int(pid)
}
