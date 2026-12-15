//go:build windows

package attest

import (
	"errors"
	"net"
)

// InspectPeer is not available on Windows: AF_UNIX sockets there carry no peer credentials. It
// refuses rather than describing some other process as the caller. The identity service
// (internal/identityd) identifies Windows callers from the loopback connection instead.
func InspectPeer(conn net.Conn) (*PeerInfo, error) {
	return nil, errors.New("peer attestation over a unix socket is not supported on Windows")
}
