//go:build linux

package identityd

import (
	"fmt"
	"os"
	"strings"
)

// environment reads the variables a process was started with.
func environment(pid int) ([]string, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00"), nil
}
