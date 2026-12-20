//go:build linux

package identityd

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// CallerPID returns the process that owns the client end of a loopback TCP connection. It finds the
// socket in /proc/net/tcp and then the process holding that socket. This is the process-level
// binding only: it is not qualified as isolation, because processes of one user can read each
// other's /proc entries.
func CallerPID(client, server *net.TCPAddr) (int, error) {
	if client == nil || server == nil {
		return 0, errors.New("no connection addresses")
	}
	inode, err := socketInode(client.Port, server.Port)
	if err != nil {
		return 0, err
	}
	want := "socket:[" + inode + "]"
	dirs, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	holder := 0
	for _, fd := range dirs {
		if target, err := os.Readlink(fd); err == nil && target == want {
			parts := strings.Split(fd, "/")
			if pid, err := strconv.Atoi(parts[2]); err == nil {
				// An inherited socket has several holders, and any of them may be the one writing.
				if holder != 0 && holder != pid {
					return 0, errors.New("more than one process holds the connection")
				}
				holder = pid
			}
		}
	}
	if holder == 0 {
		return 0, errors.New("no process holds the connection")
	}
	return holder, nil
}

func socketInode(clientPort, serverPort int) (string, error) {
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		if hexPort(fields[1]) == clientPort && hexPort(fields[2]) == serverPort {
			return fields[9], nil
		}
	}
	return "", errors.New("connection not found")
}

func hexPort(addr string) int {
	i := strings.LastIndexByte(addr, ':')
	if i < 0 {
		return -1
	}
	v, err := strconv.ParseInt(addr[i+1:], 16, 32)
	if err != nil {
		return -1
	}
	return int(v)
}

// ParentOf returns the parent process ID.
func ParentOf(pid int) (int, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	s := string(raw)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, errors.New("unreadable stat")
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0, errors.New("unreadable stat")
	}
	return strconv.Atoi(f[1])
}

func processStart(pid int) (string, error) { return startTime(pid) }

// Alive reports whether the process is still running.
func Alive(pid int) bool {
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

// sameUser reports whether pid runs as the same user as this process.
func sameUser(pid int) (bool, error) {
	info, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return false, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, errors.New("cannot read the process owner")
	}
	return int(st.Uid) == os.Geteuid(), nil
}

// Supported says whether this platform can bind a caller to a process.
const Supported = true
