//go:build windows

package identityd

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

var (
	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	tcpTableOwnerPIDAll = 5
	afINET              = 2
	errInsufficient     = 122
	stillActive         = 259
)

// netPort converts a port stored in network byte order in the low 16 bits of a table field.
func netPort(v uint32) int { return int(uint16(v&0xff)<<8 | uint16(v>>8&0xff)) }

// CallerPID returns the process that owns the client end of a loopback TCP connection, read from the
// operating system's connection table. The client cannot choose or forge it.
func CallerPID(client, server *net.TCPAddr) (int, error) {
	if client == nil || server == nil {
		return 0, errors.New("no connection addresses")
	}
	var buf []byte
	var size uint32
	for attempt := 0; attempt < 4; attempt++ {
		var p uintptr
		if len(buf) > 0 {
			p = uintptr(unsafe.Pointer(&buf[0]))
		}
		r, _, _ := procGetExtendedTCPTable.Call(p, uintptr(unsafe.Pointer(&size)), 0, afINET, tcpTableOwnerPIDAll, 0)
		if r == errInsufficient {
			buf = make([]byte, size+4096)
			continue
		}
		if r != 0 {
			return 0, fmt.Errorf("GetExtendedTcpTable failed: %d", r)
		}
		n := int(binary.LittleEndian.Uint32(buf[:4]))
		for i := 0; i < n; i++ {
			off := 4 + i*24
			if off+24 > len(buf) {
				break
			}
			localPort := netPort(binary.LittleEndian.Uint32(buf[off+8:]))
			remotePort := netPort(binary.LittleEndian.Uint32(buf[off+16:]))
			if localPort == client.Port && remotePort == server.Port {
				return int(binary.LittleEndian.Uint32(buf[off+20:])), nil
			}
		}
		return 0, errors.New("connection not found in the process table")
	}
	return 0, errors.New("process table kept changing")
}

// parents returns the parent of every process, from one snapshot.
func parents() (map[int]int, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(snap)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	out := map[int]int{}
	if err := syscall.Process32First(snap, &e); err != nil {
		return nil, err
	}
	for {
		out[int(e.ProcessID)] = int(e.ParentProcessID)
		if err := syscall.Process32Next(snap, &e); err != nil {
			break
		}
	}
	return out, nil
}

// ParentOf returns the parent process ID, or an error if the process is gone. Windows keeps naming
// a parent that has exited, so a process started after its "child" only reuses the parent's number.
func ParentOf(pid int) (int, error) {
	m, err := parents()
	if err != nil {
		return 0, err
	}
	p, ok := m[pid]
	if !ok {
		return 0, errors.New("no such process")
	}
	child, errChild := createdAt(pid)
	parent, errParent := createdAt(p)
	if errChild == nil && errParent == nil && parent > child {
		return 0, errors.New("the parent has exited and its number was reused")
	}
	return p, nil
}

// createdAt is when pid's process started. A variable so tests can stand in.
var createdAt = func(pid int) (int64, error) {
	h, err := syscall.OpenProcess(0x1000, false, uint32(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(h)
	var created, exited, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, err
	}
	return created.Nanoseconds(), nil
}

func processStart(pid int) (string, error) {
	t, err := createdAt(pid)
	if err != nil {
		return "", err
	}
	return fmt.Sprint(t), nil
}

// Alive reports whether the process is still running.
func Alive(pid int) bool {
	h, err := syscall.OpenProcess(0x1000, false, uint32(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}

func userSID(t syscall.Token) (string, error) {
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}

// sameUser reports whether pid runs as the same Windows account as this process.
func sameUser(pid int) (bool, error) {
	h, err := syscall.OpenProcess(0x1000, false, uint32(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return false, err
	}
	defer syscall.CloseHandle(h)
	var theirs syscall.Token
	if err := syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &theirs); err != nil {
		return false, err
	}
	defer theirs.Close()
	mine, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false, err
	}
	defer mine.Close()
	a, err := userSID(theirs)
	if err != nil {
		return false, err
	}
	b, err := userSID(mine)
	if err != nil {
		return false, err
	}
	return a == b, nil
}

// Supported says whether this platform can bind a caller to a process.
const Supported = true
