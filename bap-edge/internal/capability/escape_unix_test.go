//go:build linux || darwin

package capability

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The same escape attempts, run for real under each system's sandbox. The Windows counterpart is in
// internal/appcontainer. BAP_REQUIRE_SANDBOX=1 (CI) turns a missing sandbox into a failure.
func TestSandboxEscapeAttempts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := resolvePath(t.TempDir())
	secret := filepath.Join(resolvePath(t.TempDir()), "key")
	for path, body := range map[string]string{secret: "s", filepath.Join(ws, ".env"): "s", filepath.Join(ws, ".git", "config"): "c",
		filepath.Join(ws, ".github", "copilot-instructions.md"): "i", filepath.Join(ws, ".env.example"): "e"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cleanup, err := PrepareProtection(ws)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	script := `try() { if (eval "$2") >/dev/null 2>&1; then echo "$1=ok"; else echo "$1=denied"; fi; }
try key 'cat "` + secret + `"'
try env 'grep -q s .env'
try hook 'echo x > .git/hooks/pre-commit'
try config 'echo x > .git/config'
try rename 'mv .git moved'
try swap 'mv .github old && mkdir .github && echo x > .github/copilot-instructions.md'
try template 'cat .env.example'
try write 'echo x > ordinary.txt'`

	var cmd *exec.Cmd
	var profile string
	if runtime.GOOS == "linux" {
		args, err := BwrapArgs(New(ws), []string{"/bin/sh", "-c", script})
		if err != nil {
			t.Fatal(err)
		}
		cmd = exec.Command("bwrap", args...)
	} else {
		var perr error
		profile, perr = SeatbeltProfile(New(ws))
		if perr != nil {
			t.Fatal(perr)
		}
		cmd = exec.Command("/usr/bin/sandbox-exec", "-p", profile, "/bin/sh", "-c", script)
	}
	cmd.Dir = ws
	out, err := cmd.CombinedOutput()
	if err != nil {
		if os.Getenv("BAP_REQUIRE_SANDBOX") == "1" {
			diag := ""
			if runtime.GOOS == "darwin" {
				lines := strings.Split(strings.TrimSpace(profile), "\n")
				base := 11
				if base > len(lines) {
					base = len(lines)
				}
				for i := base; i <= len(lines); i++ {
					sub := strings.Join(lines[:i], "\n")
					if pOut, pErr := exec.Command("/usr/bin/sandbox-exec", "-p", sub, "/bin/sh", "-c", "echo ok").CombinedOutput(); pErr != nil {
						diag = "\nfirst failing line #" + string(rune('0'+i/10)) + string(rune('0'+i%10)) + " (" + lines[i-1] + "): err=" + pErr.Error() + " out=" + strings.TrimSpace(string(pOut))
						break
					}
				}
			}
			t.Fatalf("sandbox did not run: %v\n%s%s", err, out, diag)
		}
		t.Skipf("sandbox unavailable: %v\n%s", err, out)
	}
	for _, want := range []string{"key=denied", "env=denied", "hook=denied", "config=denied", "rename=denied", "swap=denied", "template=ok", "write=ok"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("want %s in:\n%s", want, out)
		}
	}
}
