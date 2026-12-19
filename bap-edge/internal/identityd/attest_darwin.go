//go:build darwin

package identityd

import (
	"errors"
	"os/exec"
	"strconv"
	"strings"
)

func attestProcessOS(pid int) (executable string, containerID string, err error) {
	if pid <= 0 {
		return "", "", errors.New("invalid pid")
	}
	out, err := exec.Command("lsof", "-a", "-p", strconv.Itoa(pid), "-d", "txt", "-Fn").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "n/") {
				return strings.TrimSpace(line[1:]), "", nil
			}
		}
	}
	psOut, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", "", err
	}
	p := strings.TrimSpace(string(psOut))
	if p == "" {
		return "", "", errors.New("cannot resolve executable path")
	}
	return p, "", nil
}
