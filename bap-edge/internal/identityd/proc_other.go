//go:build !windows && !linux && !darwin

package identityd

import (
	"errors"
	"net"
)

var errUnsupported = errors.New("binding a caller to a process is not implemented on this platform")

// CallerPID is not available here, so the service refuses every caller.
func CallerPID(client, server *net.TCPAddr) (int, error) { return 0, errUnsupported }

// ParentOf is not available here.
func ParentOf(pid int) (int, error) { return 0, errUnsupported }

func processStart(pid int) (string, error) { return "", errUnsupported }

// Alive is not available here.
func Alive(pid int) bool { return false }

func sameUser(pid int) (bool, error) { return false, errUnsupported }

// Supported says whether this platform can bind a caller to a process.
const Supported = false
