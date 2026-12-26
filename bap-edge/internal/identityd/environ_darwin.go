//go:build darwin

package identityd

import "golang.org/x/sys/unix"

// environment reads the variables a process was started with.
func environment(pid int) ([]string, error) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, err
	}
	return parseProcEnv(raw)
}
