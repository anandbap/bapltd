//go:build windows

package appcontainer

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPackagesCanRead(t *testing.T) {
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	for _, p := range []string{sys, filepath.Join(sys, "notepad.exe")} {
		if !packagesCanRead(p) {
			t.Errorf("%s: want true", p)
		}
	}
	private := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(private, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{private, filepath.Dir(private), private + ".missing"} {
		if packagesCanRead(p) {
			t.Errorf("%s: want false", p)
		}
	}
}

// TestMain doubles as the in-container helper: the test binary re-launches itself inside the AppContainer
// and records what the contained process could and could not do.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "-bap-probe" {
		os.Exit(0)
	}
	if len(os.Args) == 3 && os.Args[1] == "-bapdeny" {
		denyProbe(os.Args[2])
		os.Exit(0)
	}
	if code, handled := lifecycleHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	if len(os.Args) >= 6 && os.Args[1] == "-bapac" {
		ws := os.Args[2]
		os.Setenv("BAP_AC_OUTSIDE", os.Args[3])
		os.Setenv("BAP_AC_TCP", os.Args[4])
		os.Setenv("BAP_AC_UNIX", os.Args[5])
		var out []string
		if err := os.WriteFile(filepath.Join(ws, "wrote.txt"), []byte("x"), 0o600); err == nil {
			out = append(out, "ws_write=ok")
		} else {
			out = append(out, "ws_write="+err.Error())
		}
		if _, err := os.ReadFile(os.Getenv("BAP_AC_OUTSIDE")); err == nil {
			out = append(out, "outside_read=ok")
		} else {
			out = append(out, "outside_read=denied")
		}
		if c, err := net.DialTimeout("tcp", os.Getenv("BAP_AC_TCP"), 1*time.Second); err == nil {
			c.Close()
			out = append(out, "tcp=ok")
		} else {
			out = append(out, "tcp=denied")
		}
		if c, err := net.DialTimeout("unix", os.Getenv("BAP_AC_UNIX"), 1*time.Second); err == nil {
			c.Close()
			out = append(out, "unix=ok")
		} else {
			out = append(out, "unix=denied:"+err.Error())
		}
		if ln, err := net.Listen("tcp", "127.0.0.1:0"); err != nil {
			out = append(out, "loopback_listen=denied")
		} else {
			if c, err := net.DialTimeout("tcp", ln.Addr().String(), 1*time.Second); err == nil {
				c.Close()
				out = append(out, "loopback_self=ok")
			} else {
				out = append(out, "loopback_self=denied")
			}
			ln.Close()
		}
		_ = os.WriteFile(filepath.Join(ws, "result.txt"), []byte(strings.Join(out, "\n")), 0o600)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A run must hold back the denied paths and leave no access behind when it ends.
func TestAppContainerDeniesAndRevokes(t *testing.T) {
	ws := t.TempDir()
	hooks := filepath.Join(ws, "hooks")
	if err := os.MkdirAll(hooks, 0o700); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(ws, ".env")
	pinned := filepath.Join(ws, "pinned")
	if err := os.MkdirAll(pinned, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env, []byte("hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	proc, err := Start(Options{Name: "bap.test.deny", Argv: []string{exe, "-bapdeny", ws}, Dir: ws,
		Env: []string{"SystemRoot=" + os.Getenv("SystemRoot")}, Writable: []string{ws}, Readable: []string{exe},
		DenyWrite: []string{hooks}, DenyRead: []string{env}, Pin: []string{pinned}})
	if err != nil {
		if strings.Contains(err.Error(), "access permissions") || strings.Contains(err.Error(), "CreateAppContainerProfile") || strings.Contains(err.Error(), "The parameter is incorrect") {
			t.Skipf("appcontainer unsupported in this environment: %v", err)
		}
		t.Fatalf("start: %v", err)
	}
	defer proc.Close()
	if err := proc.Release(); err != nil {
		t.Fatal(err)
	}
	if _, err := proc.Wait(30 * time.Second); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(ws, "deny.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), "env_read=denied hook_write=denied hooks_rename=denied pin_write=ok pin_rename=denied"; got != want {
		t.Errorf("contained process saw %q, want %q", got, want)
	}
	sid := proc.SID()
	proc.Close()
	// deny.txt was made inside the sandbox, so it only ever had the inherited entry.
	for _, path := range []string{ws, hooks, env, pinned, filepath.Join(ws, "deny.txt")} {
		out, err := exec.Command("icacls", path).CombinedOutput()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), sid) {
			t.Errorf("%s still grants or denies the finished run:\n%s", path, out)
		}
	}
}

func denyProbe(ws string) {
	word := func(err error) string {
		if err != nil {
			return "denied"
		}
		return "ok"
	}
	_, readErr := os.ReadFile(filepath.Join(ws, ".env"))
	writeErr := os.WriteFile(filepath.Join(ws, "hooks", "pre-commit"), []byte("x"), 0o600)
	renameErr := os.Rename(filepath.Join(ws, "hooks"), filepath.Join(ws, "moved"))
	pinWrite := os.WriteFile(filepath.Join(ws, "pinned", "f"), []byte("x"), 0o600)
	pinRename := os.Rename(filepath.Join(ws, "pinned"), filepath.Join(ws, "unpinned"))
	out := "env_read=" + word(readErr) + " hook_write=" + word(writeErr) + " hooks_rename=" + word(renameErr) +
		" pin_write=" + word(pinWrite) + " pin_rename=" + word(pinRename)
	_ = os.WriteFile(filepath.Join(ws, "deny.txt"), []byte(out), 0o600)
}

func TestAppContainerBoundaryWithoutAdmin(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	secretDir := filepath.Join(base, "secret")
	for _, d := range []string{ws, secretDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(secretDir, "creds.txt")
	_ = os.WriteFile(secret, []byte("hunter2"), 0o600)

	// A host-side TCP listener the contained process must NOT be able to reach.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	// A host-side unix socket inside the granted workspace: the deliberate way out (the egress proxy).
	sock := filepath.Join(ws, "egress.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	defer ul.Close()
	go func() {
		for {
			c, err := ul.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	exe, _ := os.Executable()
	code, err := Run(Options{Name: "bap.test.boundary", Timeout: 30 * time.Second, Argv: []string{exe, "-bapac", ws, secret, l.Addr().String(), sock}, Dir: ws, Env: []string{"SystemRoot=" + os.Getenv("SystemRoot"), "TEMP=" + ws, "TMP=" + ws},
		Writable: []string{ws}, Readable: []string{exe}})
	if err != nil {
		if strings.Contains(err.Error(), "access permissions") || strings.Contains(err.Error(), "CreateAppContainerProfile") || strings.Contains(err.Error(), "DeriveAppContainerSid") || strings.Contains(err.Error(), "The parameter is incorrect") {
			t.Skipf("appcontainer unsupported in this environment: %v", err)
		}
		t.Fatalf("run: %v", err)
	}
	b, rerr := os.ReadFile(filepath.Join(ws, "result.txt"))
	if rerr != nil {
		t.Fatalf("contained process left no result (exit %d): %v", code, rerr)
	}
	res := string(b)
	t.Logf("contained process saw:\n%s", res)
	for _, want := range []string{"ws_write=ok", "outside_read=denied", "tcp=denied", "unix=ok", "loopback_self=ok"} {
		if !strings.Contains(res, want) {
			t.Errorf("want %q in:\n%s", want, res)
		}
	}
}
