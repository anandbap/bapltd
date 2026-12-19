//go:build linux

package identityd

import (
	"fmt"
	"os"
	"strings"
)

// attestProcessOS resolves the executable path and optional container ID of pid from /proc.
func attestProcessOS(pid int) (executable string, containerID string, err error) {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", "", err
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	if raw, cerr := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); cerr == nil {
		containerID = parseContainerID(string(raw))
	}
	return exe, containerID, nil
}

func parseContainerID(cgroup string) string {
	for _, line := range strings.Split(cgroup, "\n") {
		for _, seg := range strings.Split(line, "/") {
			seg = strings.TrimSpace(seg)
			// Match 64-hex container IDs from Docker, containerd, or CRI-O scopes.
			for _, prefix := range []string{"docker-", "cri-containerd-", "crio-"} {
				if strings.HasPrefix(seg, prefix) {
					seg = strings.TrimPrefix(seg, prefix)
					seg = strings.TrimSuffix(seg, ".scope")
				}
			}
			if len(seg) == 64 && isHex(seg) {
				return seg
			}
		}
	}
	return ""
}

func isHex(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return s != ""
}
