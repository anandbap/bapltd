//go:build darwin

package identityd

import "golang.org/x/sys/unix"

func commandLine(pid int) ([]string, error) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, err
	}
	return parseProcArgs(raw)
}
