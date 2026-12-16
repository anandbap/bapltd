//go:build linux

package cmd

import (
	"debug/elf"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"bap-edge/internal/capability"
)

// RunConfine implements `bapedge __confine -- COMMAND [ARGS...]`, which runs inside an agent's sandbox.
// It restricts itself with Landlock and then becomes COMMAND. On success it does not return. If the
// restriction cannot be applied, COMMAND is not run.
func RunConfine(args []string) error {
	own, argv := splitDashDash(args)
	if len(argv) == 0 {
		return errors.New("usage: bapedge __confine [--ask] -- COMMAND [ARGS...]")
	}
	ask := len(own) == 1 && own[0] == "--ask"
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
	if ask {
		// Before the restriction below, so the helper can start the programs that are allowed.
		if err := startHelper(); err != nil {
			return fmt.Errorf("start the helper that runs approved programs: %w. Nothing was run", err)
		}
	}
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

// startHelper starts `bapedge __helper` and waits until it is listening.
func startHelper() error {
	helper := exec.Command(capability.BoxEdge, "__helper")
	helper.Stderr = os.Stderr
	// Tied to this thread, which goes on to become the agent: when the agent ends, so does the helper.
	helper.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := helper.Start(); err != nil {
		return err
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if conn, err := net.Dial("unix", capability.BoxHelperSocket); err == nil {
			_ = conn.Close()
			return nil
		}
	}
	_ = helper.Process.Kill()
	return errors.New("it did not come up within 10s")
}

// confinedRuntime resolves the agent's program, and lists what has to stay executable for it to run:
// the program, the loader named in its ELF header, and bapedge.
func confinedRuntime(name string) (string, []string, error) {
	found, err := lookPathOutsideProgramLinks(name)
	if err != nil {
		return "", nil, err
	}
	real, err := filepath.EvalSymlinks(found)
	if err != nil {
		return "", nil, err
	}
	needs, err := filesToRun(real, 0)
	if err != nil {
		return "", nil, err
	}
	return found, append(needs, capability.BoxEdge), nil
}

// filesToRun lists what has to be executable for the file at real to run: the file itself and, for a
// binary, its loader or, for a script, its interpreter and whatever that needs.
func filesToRun(real string, depth int) ([]string, error) {
	if depth > 4 {
		return nil, fmt.Errorf("%s: too many levels of interpreters", real)
	}
	if f, err := elf.Open(real); err == nil {
		defer f.Close()
		out := []string{real}
		for _, seg := range f.Progs {
			if seg.Type != elf.PT_INTERP {
				continue
			}
			raw := make([]byte, seg.Filesz)
			if _, err := seg.ReadAt(raw, 0); err != nil {
				return nil, fmt.Errorf("read the loader path of %s: %w", real, err)
			}
			loader, err := filepath.EvalSymlinks(strings.TrimRight(string(raw), "\x00"))
			if err != nil {
				return nil, err
			}
			out = append(out, loader)
		}
		return out, nil
	}
	head := make([]byte, 256)
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	n, _ := f.Read(head)
	_ = f.Close()
	line, _, _ := strings.Cut(string(head[:n]), "\n")
	fields := strings.Fields(strings.TrimPrefix(line, "#!"))
	if !strings.HasPrefix(line, "#!") || len(fields) == 0 {
		return nil, fmt.Errorf("--confine cannot run %s: it is neither a binary nor a script with a #! line", real)
	}
	interpreters := fields[:1]
	if filepath.Base(fields[0]) == "env" && len(fields) > 1 {
		program, err := lookPathOutsideProgramLinks(fields[1])
		if err != nil {
			return nil, err
		}
		interpreters = []string{fields[0], program}
	}
	out := []string{real}
	for _, interpreter := range interpreters {
		path, err := filepath.EvalSymlinks(interpreter)
		if err != nil {
			return nil, err
		}
		more, err := filesToRun(path, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

// lookPathOutsideProgramLinks is exec.LookPath without the links to bapedge that are first on a
// confined agent's PATH: the program to confine is the real one.
func lookPathOutsideProgramLinks(name string) (string, error) {
	if strings.Contains(name, "/") {
		return exec.LookPath(name)
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" || dir == capability.BoxProgramDir {
			continue
		}
		if found, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
			return found, nil
		}
	}
	return "", fmt.Errorf("%s: command not found", name)
}
