//go:build darwin

package identityd

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// Supported reports whether process attribution works on this operating system.
const Supported = true

// CallerPID resolves the local PID owning the client side of a loopback TCP connection on macOS.
func CallerPID(client, server *net.TCPAddr) (int, error) {
	if client == nil || server == nil || !client.IP.IsLoopback() || !server.IP.IsLoopback() {
		return 0, errors.New("only loopback connections are supported")
	}
	clientAddr := net.JoinHostPort(client.IP.String(), strconv.Itoa(client.Port))
	serverAddr := net.JoinHostPort(server.IP.String(), strconv.Itoa(server.Port))
	out, err := exec.Command("lsof", "-nP", "-F", "pn", "-iTCP@"+clientAddr, "-sTCP:ESTABLISHED").Output()
	if err != nil {
		return 0, fmt.Errorf("cannot resolve loopback peer pid: %w", err)
	}
	return parseLsofCallerPID(string(out), clientAddr+"->"+serverAddr)
}

func parseLsofCallerPID(out, wantConn string) (int, error) {
	currentPID := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "p") {
			pid, err := strconv.Atoi(line[1:])
			if err == nil && pid > 0 {
				currentPID = pid
			} else {
				currentPID = 0
			}
			continue
		}
		if strings.HasPrefix(line, "n") && currentPID > 0 && line[1:] == wantConn {
			return currentPID, nil
		}
	}
	return 0, errors.New("cannot find owning process for loopback connection")
}

// ParentOf returns the parent PID of pid on macOS.
func ParentOf(pid int) (int, error) {
	if pid <= 0 {
		return 0, errors.New("invalid pid")
	}
	out, err := exec.Command("ps", "-o", "ppid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, err
	}
	ppid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || ppid <= 0 {
		return 0, fmt.Errorf("invalid parent pid for %d", pid)
	}
	return ppid, nil
}

// shortcut: ps reports whole seconds, so a number reused within a second of its owner starting is
// not told apart; read kp_proc.p_starttime through sysctl if that matters.
func processStart(pid int) (string, error) {
	out, err := exec.Command("ps", "-o", "lstart=", "-p", strconv.Itoa(pid)).Output()
	if started := strings.TrimSpace(string(out)); err == nil && started != "" {
		return started, nil
	}
	return "", errors.New("no such process")
}

// Alive reports whether pid is still running.
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func sameUser(pid int) (bool, error) {
	if pid <= 0 {
		return false, errors.New("invalid pid")
	}
	out, err := exec.Command("ps", "-o", "uid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return false, err
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return false, err
	}
	return uid == os.Geteuid(), nil
}
