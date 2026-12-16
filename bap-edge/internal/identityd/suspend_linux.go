//go:build linux

package identityd

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

// Linux has no way to create a process suspended, so a held agent starts as this same executable,
// which waits for the word to go and then execs the agent. The process ID does not change, so the
// PID that was registered is the agent's.
const heldEnv = "BAP_IDENTITY_HELD"

func init() {
	if v := os.Getenv(heldEnv); v == "1" || v == heldBox {
		runHeld()
	}
}

// heldBox marks a held process that will exec the sandbox. A PID namespace already keeps the agent
// from signalling BAP's processes, so no Landlock domain is put around the sandbox program.
const heldBox = "box"

// runHeld never returns. Without a release it exits, and the agent has executed nothing.
func runHeld() {
	// Landlock restricts the calling thread, and exec keeps the restrictions of the thread that calls it.
	runtime.LockOSThread()
	gate := os.NewFile(3, "bap-release")
	var b [1]byte
	if n, _ := gate.Read(b[:]); n != 1 || b[0] != 'g' || len(os.Args) < 3 {
		os.Exit(126)
	}
	_ = gate.Close()
	boxed := os.Getenv(heldEnv) == heldBox
	_ = os.Unsetenv(heldEnv)
	if !boxed {
		if err := denySignalsToOutside(); err != nil {
			fmt.Fprintf(os.Stderr, "bap: this kernel cannot stop the agent from signalling BAP's own processes (%v)\n", err)
		}
	}
	err := syscall.Exec(os.Args[1], os.Args[2:], os.Environ())
	fmt.Fprintf(os.Stderr, "bap: start %s: %v\n", os.Args[1], err)
	os.Exit(127)
}

// denySignalsToOutside puts this process, and everything it will start, in a Landlock domain that
// cannot signal processes outside it. The process that tracks the agent's descendants is outside, so
// the agent cannot kill it to get loose. Needs Landlock ABI 6 (Linux 6.12) and no privilege.
func denySignalsToOutside() error {
	const (
		sysCreateRuleset   = 444
		sysRestrictSelf    = 446
		createVersion      = 1
		scopeSignal        = 1 << 1
		prSetNoNewPrivs    = 38
	)
	abi, _, errno := syscall.RawSyscall(sysCreateRuleset, 0, 0, createVersion)
	if errno != 0 {
		return fmt.Errorf("Landlock is not available: %w", errno)
	}
	if abi < 6 {
		return fmt.Errorf("Landlock ABI %d, need 6", abi)
	}
	attr := struct{ fs, net, scoped uint64 }{scoped: scopeSignal}
	fd, _, errno := syscall.RawSyscall(sysCreateRuleset, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("create ruleset: %w", errno)
	}
	defer syscall.Close(int(fd))
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("no_new_privs: %w", errno)
	}
	if _, _, errno := syscall.RawSyscall(sysRestrictSelf, fd, 0, 0); errno != 0 {
		return fmt.Errorf("restrict: %w", errno)
	}
	return nil
}

// Held is an agent process that has been created and has not run yet.
type Held struct {
	c    *exec.Cmd
	gate *os.File
	// Children this process had before the agent, such as an identity service it started. They are
	// not the agent's and are left alone.
	before map[int]bool
}

// StartHeld starts c without letting it run the command. Call Release once the instance is
// registered, or Abort. This process becomes the "child subreaper": a descendant that orphans itself
// is re-parented here and not to init, so it is still recognized as part of the agent.
func StartHeld(c *exec.Cmd) (*Held, error) { return startHeld(c, "1") }

// StartHeldBox is StartHeld for a command that is itself the sandbox the agent will run in.
func StartHeldBox(c *exec.Cmd) (*Held, error) { return startHeld(c, heldBox) }

// Kill ends the agent's root process. Wait then stops whatever it left behind.
func (h *Held) Kill() { _ = h.c.Process.Kill() }

func startHeld(c *exec.Cmd, mode string) (*Held, error) {
	if c.Err != nil {
		return nil, c.Err
	}
	const prSetChildSubreaper = 36
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0); errno != 0 {
		return nil, fmt.Errorf("the agent's processes cannot be tracked: child subreaper: %w", errno)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	before := map[int]bool{}
	for _, p := range childrenOf(os.Getpid()) {
		before[p] = true
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	c.Args = append([]string{exe, c.Path}, c.Args...)
	c.Path = exe
	if c.Env == nil {
		c.Env = os.Environ()
	}
	c.Env = append(c.Env, heldEnv+"="+mode)
	c.ExtraFiles = []*os.File{r}
	if err := c.Start(); err != nil {
		_ = w.Close()
		return nil, err
	}
	return &Held{c: c, gate: w, before: before}, nil
}

// Release lets the agent run.
func (h *Held) Release() error {
	defer h.gate.Close()
	_, err := h.gate.Write([]byte{'g'})
	return err
}

// Abort ends a process that was never released.
func (h *Held) Abort() {
	_ = h.gate.Close()
	_ = h.c.Process.Kill()
	_, _ = h.c.Process.Wait()
}

// Wait waits for the agent to end, then stops whatever it left running: once this process exits,
// nothing would tie those processes to the agent.
func (h *Held) Wait() error {
	root := h.c.Process.Pid
	// Ctrl+C reaches the agent directly. This process must outlive it, so it does not act on it.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, os.Interrupt, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case s := <-sigs:
				if s == syscall.SIGTERM || s == syscall.SIGHUP {
					_ = h.c.Process.Signal(s)
				}
			case <-tick.C:
				// Orphans that were re-parented here and have exited.
				for _, p := range childrenOf(os.Getpid()) {
					if p != root && !h.before[p] {
						var ws syscall.WaitStatus
						_, _ = syscall.Wait4(p, &ws, syscall.WNOHANG, nil)
					}
				}
			}
		}
	}()
	err := h.c.Wait()
	close(done)
	<-stopped
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		left := 0
		for _, p := range childrenOf(os.Getpid()) {
			if h.before[p] {
				continue
			}
			left++
			// Its own children are re-parented here when it dies, and are found on the next pass.
			_ = syscall.Kill(p, syscall.SIGKILL)
			var ws syscall.WaitStatus
			_, _ = syscall.Wait4(p, &ws, syscall.WNOHANG, nil)
		}
		if left == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return err
}

func childrenOf(parent int) []int {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	var out []int
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil {
			continue
		}
		if p, err := ParentOf(pid); err == nil && p == parent {
			out = append(out, pid)
		}
	}
	return out
}
