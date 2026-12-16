//go:build linux

package cmd

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"bap-edge/internal/capability"
)

// RunConfine implements `bapedge __confine -- COMMAND [ARGS...]`, which runs inside an agent's sandbox.
// It restricts itself with Landlock and then becomes COMMAND. On success it does not return. If the
// restriction cannot be applied, COMMAND is not run.
func RunConfine(args []string) error {
	_, argv := splitDashDash(args)
	if len(argv) == 0 {
		return errors.New("usage: bapedge __confine -- COMMAND [ARGS...]")
	}
	if abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION); errno != 0 || abi < 1 {
		return fmt.Errorf("--confine needs Landlock, which this kernel does not offer (%v). Nothing was run", errno)
	}
	program, runnable, err := confinedRuntime(argv[0])
	if err != nil {
		return err
	}
	readable, err := confinedReadRoots(func(dir string) ([]string, error) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		var names []string
		for _, e := range entries {
			if e.Type()&os.ModeSymlink == 0 {
				names = append(names, e.Name())
			}
		}
		return names, nil
	})
	if err != nil {
		return err
	}

	// no_new_privs and Landlock apply to the calling thread, and exec keeps that thread's restrictions.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	const execute, read = uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE), uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE)
	attr := unix.LandlockRulesetAttr{Access_fs: execute | read}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("create the Landlock ruleset: %w", errno)
	}
	ruleset := int(fd)
	allow := func(path string, access uint64) error {
		f, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open %s: %w", path, err)
		}
		defer unix.Close(f)
		rule := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(f)}
		if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset),
			unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
			return fmt.Errorf("allow %s: %w", path, errno)
		}
		return nil
	}
	for _, p := range readable {
		if err := allow(p, read); err != nil {
			return err
		}
	}
	for _, p := range runnable {
		if err := allow(p, execute|read); err != nil {
			return err
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(ruleset), 0, 0); errno != 0 {
		return fmt.Errorf("apply the Landlock ruleset: %w", errno)
	}
	_ = unix.Close(ruleset)
	return syscall.Exec(program, argv, os.Environ())
}

// confinedRuntime resolves the agent's program, and lists what has to stay executable for it to run:
// the program, the loader named in its ELF header, and bapedge.
func confinedRuntime(name string) (string, []string, error) {
	found, err := exec.LookPath(name)
	if err != nil {
		return "", nil, err
	}
	real, err := filepath.EvalSymlinks(found)
	if err != nil {
		return "", nil, err
	}
	f, err := elf.Open(real)
	if err != nil {
		return "", nil, fmt.Errorf("--confine needs the program that runs the agent, such as `python3 agent.py`: %s is not a binary", name)
	}
	defer f.Close()
	runnable := []string{real, capability.BoxEdge}
	for _, seg := range f.Progs {
		if seg.Type != elf.PT_INTERP {
			continue
		}
		raw := make([]byte, seg.Filesz)
		if _, err := seg.ReadAt(raw, 0); err != nil {
			return "", nil, fmt.Errorf("read the loader path of %s: %w", real, err)
		}
		loader, err := filepath.EvalSymlinks(strings.TrimRight(string(raw), "\x00"))
		if err != nil {
			return "", nil, err
		}
		runnable = append(runnable, loader)
	}
	return found, runnable, nil
}
