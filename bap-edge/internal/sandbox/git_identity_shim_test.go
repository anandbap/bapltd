package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// removeWhenReleased deletes an executable a test has just run. Windows, or its antivirus, can hold it
// for longer than t.TempDir's own cleanup waits, which failed tests that had passed.
func removeWhenReleased(t *testing.T, path string) {
	t.Cleanup(func() {
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			err := os.Remove(path)
			if err == nil || os.IsNotExist(err) || time.Now().After(deadline) {
				return // TempDir reports a file that is still held
			}
		}
	})
}

func TestMain(m *testing.M) {
	// Run a real executable as a PATH shim on every platform, including Windows.
	if os.Getenv("BAP_TEST_GIT_IDENTITY_SHIM") == "1" {
		if os.Getenv("BAP_IN_BROKER") != "1" {
			os.Exit(91) // A real shim would start another broker here.
		}
		if len(os.Args) == 4 && os.Args[1] == "config" && os.Args[2] == "--get" {
			switch os.Args[3] {
			case "user.name":
				fmt.Println("Shim Developer")
			case "user.email":
				fmt.Println("shim@example.test")
			}
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestGitIdentityLookupDoesNotReenterBrokerShim(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "git"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	removeWhenReleased(t, filepath.Join(dir, name))
	if err := os.WriteFile(filepath.Join(dir, name), binary, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("BAP_TEST_GIT_IDENTITY_SHIM", "1")
	t.Setenv("BAP_IN_BROKER", "")

	// The lookup under test allows git only a few seconds. A freshly written executable can take longer than
	// that on its first run (antivirus scans it on Windows CI runners), which made the lookup time out and
	// return nothing. Run the shim once here with a generous limit so it is already scanned and fast.
	warmCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	warm := exec.CommandContext(warmCtx, filepath.Join(dir, name), "config", "--get", "user.name")
	warm.Env = append(os.Environ(), "BAP_IN_BROKER=1")
	if out, err := warm.Output(); err != nil || !strings.Contains(string(out), "Shim Developer") {
		t.Fatalf("the shim did not run as a git stand-in: %v %q", err, out)
	}

	got := withGitIdentity(nil, "git commit -m fixture")
	for key, want := range map[string]string{
		"GIT_AUTHOR_NAME": "Shim Developer", "GIT_COMMITTER_NAME": "Shim Developer",
		"GIT_AUTHOR_EMAIL": "shim@example.test", "GIT_COMMITTER_EMAIL": "shim@example.test",
	} {
		if value := lookup(got, key); value != want {
			t.Errorf("%s = %q, want %q (identity lookup re-entered the broker shim)", key, value, want)
		}
	}
}
