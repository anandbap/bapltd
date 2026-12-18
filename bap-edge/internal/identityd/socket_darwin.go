//go:build darwin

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

const (
	solLocal     = 0x0
	localPeerPID = 0x002 // LOCAL_PEERPID from <sys/un.h> on macOS
)

// ListenBoxed opens the Unix domain socket that Seatbelt-boxed agents reach the identity service on.
// macOS reports the peer PID via getsockopt(SOL_LOCAL, LOCAL_PEERPID), and sameUser verifies the UID.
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

func peerPID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0
	}
	var pid int32
	pidLen := uint32(unsafe.Sizeof(pid))
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			solLocal,
			localPeerPID,
			uintptr(unsafe.Pointer(&pid)),
			uintptr(unsafe.Pointer(&pidLen)),
			0,
		)
	}); err != nil || errno != 0 || pid <= 0 {
		return 0
	}
	if same, err := sameUser(int(pid)); err != nil || !same {
		return 0
	}
	return int(pid)
}
