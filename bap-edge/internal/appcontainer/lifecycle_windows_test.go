//go:build windows

package appcontainer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// lifecycleHelper runs inside the AppContainer; TestMain dispatches to it.
//
//	-bap-sleep <duration>      sleep, then exit 0
//	-bap-child <ws>            report ready, then stay alive
//	-bap-spawn <ws> exit|stay  start a child, wait until it is ready, then exit or stay alive
func lifecycleHelper(args []string) (int, bool) {
	switch {
	case len(args) == 2 && args[0] == "-bap-sleep":
		d, err := time.ParseDuration(args[1])
		if err != nil {
			return 4, true
		}
		time.Sleep(d)
		return 0, true
	case len(args) == 2 && args[0] == "-bap-child":
		if err := os.WriteFile(filepath.Join(args[1], "child.ready"), []byte("ready"), 0o600); err != nil {
			return 4, true
		}
		time.Sleep(2 * time.Minute)
		return 0, true
	case len(args) == 3 && args[0] == "-bap-spawn":
		ws := args[1]
		fail := func(err error) (int, bool) {
			_ = os.WriteFile(filepath.Join(ws, "spawn.err"), []byte(err.Error()), 0o600)
			return 3, true
		}
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		// A file in the workspace, because the container may not open NUL.
		out, err := os.Create(filepath.Join(ws, "child.out"))
		if err != nil {
			return fail(err)
		}
		child := exec.Command(self, "-bap-child", ws)
		child.Stdin, child.Stdout, child.Stderr = out, out, out
		if err := child.Start(); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(filepath.Join(ws, "child.pid"), []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
			return fail(err)
		}
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(ws, "child.ready")); err == nil {
				break
			} else if time.Now().After(deadline) {
				return fail(err)
			}
		}
		if args[2] == "stay" {
			time.Sleep(2 * time.Minute)
		}
		return 0, true
	}
	return 0, false
}

func contained(t *testing.T, timeout time.Duration, args ...string) (ws string, code int, err error) {
	t.Helper()
	ws = t.TempDir()
	exe, xerr := os.Executable()
	if xerr != nil {
		t.Fatal(xerr)
	}
	argv := []string{exe}
	for _, arg := range args {
		argv = append(argv, strings.ReplaceAll(arg, "$WS", ws))
	}
	code, err = Run(Options{Name: "bap.test.boundary", Argv: argv, Dir: ws, Timeout: timeout,
		Env:      []string{"SystemRoot=" + os.Getenv("SystemRoot"), "TEMP=" + ws, "TMP=" + ws},
		Writable: []string{ws}, Readable: []string{exe}})
	// Skip only when no container can be created at all; any other failure is a real one.
	if err != nil && (strings.Contains(err.Error(), "CreateAppContainerProfile") || strings.Contains(err.Error(), "DeriveAppContainerSid")) {
		t.Skipf("appcontainer unsupported in this environment: %v", err)
	}
	return ws, code, err
}

// assertChildGone checks that the contained child started and is no longer running.
func assertChildGone(t *testing.T, ws string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(ws, "child.ready")); err != nil {
		detail, _ := os.ReadFile(filepath.Join(ws, "spawn.err"))
		t.Fatalf("child never became ready, so nothing is proven: %v %s", err, detail)
	}
	raw, err := os.ReadFile(filepath.Join(ws, "child.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	const synchronize = 0x00100000
	handle, err := syscall.OpenProcess(synchronize, false, uint32(pid))
	if err != nil {
		return // the process no longer exists
	}
	defer syscall.CloseHandle(handle)
	if event, err := syscall.WaitForSingleObject(handle, 5000); event != waitSignaled {
		if process, ferr := os.FindProcess(pid); ferr == nil {
			_ = process.Kill()
		}
		t.Fatalf("child %d outlived the contained run (wait=%d err=%v)", pid, event, err)
	}
}

func TestRunHasNoImplicitTimeLimit(t *testing.T) {
	start := time.Now()
	_, code, err := contained(t, 0, "-bap-sleep", "32s")
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v after %s", code, err, time.Since(start))
	}
}

func TestTimeoutKillsTheWholeProcessTree(t *testing.T) {
	ws, _, err := contained(t, 15*time.Second, "-bap-spawn", "$WS", "stay")
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v, want a timeout", err)
	}
	assertChildGone(t, ws)
}

func TestExitKillsLeftoverChildren(t *testing.T) {
	ws, code, err := contained(t, time.Minute, "-bap-spawn", "$WS", "exit")
	if err != nil || code != 0 {
		detail, _ := os.ReadFile(filepath.Join(ws, "spawn.err"))
		t.Fatalf("code=%d err=%v %s", code, err, detail)
	}
	assertChildGone(t, ws)
}
