//go:build windows

package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppliedProfileNamesWhatIsMissing(t *testing.T) {
	for _, tc := range []struct {
		token, job bool
		want       string
	}{
		{true, true, "windows-restricted-token"},
		{true, false, "windows-restricted-token-no-job"},
		{false, true, "windows-job-only"},
		{false, false, ProfileNone},
	} {
		if got := appliedProfile(tc.token, tc.job); got != tc.want {
			t.Errorf("token=%v job=%v: %q, want %q", tc.token, tc.job, got, tc.want)
		}
	}
}

func TestRunReportsAppliedProfile(t *testing.T) {
	// ping runs long enough that the process is still alive when the job is assigned.
	ran := RunSandboxedCommandWithOptions("ping -n 3 127.0.0.1", "cmd", ExecOptions{})
	if ran.SandboxProfile != "windows-restricted-token" {
		t.Errorf("sandboxed run reported %q (error %v)", ran.SandboxProfile, ran.Error)
	}
	refused := RunSandboxedCommandWithOptions("echo x", "cmd", ExecOptions{Timeout: -time.Second})
	if refused.Error == nil || refused.SandboxProfile != "" {
		t.Errorf("nothing was started, yet reported %q (error %v)", refused.SandboxProfile, refused.Error)
	}
}

// A process that could not be given the restricted token must not be reported as having it.
func TestProcessWithoutTokenIsNotReportedAsRestricted(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/d", "/c", "pause")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	cleanup, applied := PostStartProcess(cmd)
	defer func() {
		cleanup()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	if applied != "windows-job-only" {
		t.Errorf("reported %q", applied)
	}
	if _, applied := PostStartProcess(exec.Command("cmd.exe")); applied != ProfileNone {
		t.Errorf("unstarted process reported %q", applied)
	}
}

func TestRestrictedTokenPrivileges(t *testing.T) {
	// Use the absolute System32 path: a bare "whoami" resolves to GNU coreutils
	// when the tests are launched from Git Bash, which rejects "/priv".
	whoami := filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe")
	out, code, err := RunSandboxedCommandWithExitCode(whoami + " /priv")
	if err != nil {
		t.Fatalf("RunSandboxedCommandWithExitCode failed: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d", code)
	}
	t.Logf("whoami /priv output:\n%s", out)

	// In a restricted token with DISABLE_MAX_PRIVILEGE, sensitive administrative
	// and debug privileges (e.g. SeDebugPrivilege, SeTakeOwnershipPrivilege, SeSecurityPrivilege)
	// must NOT be present or enabled.
	for _, priv := range []string{"SeDebugPrivilege", "SeTakeOwnershipPrivilege", "SeSecurityPrivilege", "SeBackupPrivilege", "SeRestorePrivilege"} {
		if strings.Contains(out, priv) {
			t.Errorf("Unexpected high privilege present in restricted token: %s", priv)
		}
	}
}

// A command that ends at once must still be in the job. The process is held until it is assigned, so
// being slow to assign it changes nothing.
func TestAProcessWaitsForTheJob(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/d", "/c", "exit 0")
	done := ConfigureSandbox(cmd)
	defer done()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	cleanup, applied := PostStartProcess(cmd)
	defer cleanup()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if applied != "windows-restricted-token" {
		t.Errorf("reported %q", applied)
	}
}
