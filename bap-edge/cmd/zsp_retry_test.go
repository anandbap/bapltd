package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/sandbox"
	"bap-edge/pkg/types"
	"bap-edge/pkg/version"
)

// Regression suite for approvals that do not satisfy the retry: a developer approves a
// pending request, the agent retries the identical invocation, and BAP raises a new request.
// Every scenario runs against temporary BAP state with developer overrides disabled, so a
// live override on the workstation cannot make it pass.

type retryFixture struct {
	root, zsp, server string
}

func newRetryFixture(t *testing.T) retryFixture {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(server.Close)
	root := t.TempDir()
	for _, name := range []string{"policy.cedar", "schema.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	f := retryFixture{root: root, zsp: filepath.Join(root, "zsp"), server: server.URL}
	for key, value := range map[string]string{
		"BAP_ENVIRONMENT": "production", "BAP_WORKSPACE_ROOT": root,
		"HOME": root, "USERPROFILE": root, "BAP_ZSP": "enforce", "BAP_MODE": "enforce",
		"BAP_ZSP_DIR": f.zsp, "BAP_STATE_DIR": filepath.Join(root, "state"),
		"BAP_TEST_OVERRIDE_STATE_DIR": filepath.Join(root, "state"),
		"BAP_SERVER_URL":              server.URL, "BAP_CONTROLPLANE_URL": server.URL,
		"BAP_DEV_OVERRIDE": "", "BAP_DEV_MODE": "", "BAP_NON_INTERACTIVE": "1",
		"BAP_IN_BROKER": "", "BAP_SESSION_ID": "", "LTD_SESSION_ID": "", "LTD_SOURCE": "",
		"BAP_SHELL": "", "LTD_SHELL": "", "BAP_SHELL_HINT": "",
	} {
		t.Setenv(key, value)
	}
	originalBuildFlag := version.AllowDevOverrides
	version.AllowDevOverrides = "false"
	t.Cleanup(func() { version.AllowDevOverrides = originalBuildFlag })
	return f
}

func registerBrokerTestOwner(t *testing.T, root, session, client string) {
	t.Helper()
	// The test process owns the session and launches the broker as its child.
	// Use the child's isolated state directory, not the parent's cached state path.
	if session != "" {
		dir := filepath.Join(root, "state", "sessions")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		pid, birth := agentA()
		if birth == "" {
			t.Fatal("cannot establish the broker test parent's process start time")
		}
		mark(t, dir, session, client, pid, birth)
	}
}

// broker runs the real `bapedge exec` entry point in a child process.
func (f retryFixture) broker(t *testing.T, session string, args ...string) types.ExecResponse {
	t.Helper()
	registerBrokerTestOwner(t, f.root, session, "claude-code")
	return f.runBroker(t, session, args...)
}

// runBroker leaves caller registration to the child process.
func (f retryFixture) runBroker(t *testing.T, session string, args ...string) types.ExecResponse {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	base := []string{"-test.run=^TestDevOverrideExecHelper$", "--", "--json", "--mode", "enforce",
		"--server", f.server, "--source", "claude-code", "--session-id", session}
	child := exec.CommandContext(ctx, self, append(base, args...)...)
	child.Dir = f.root
	child.WaitDelay = time.Second
	child.Env = append(os.Environ(), "BAP_TEST_OVERRIDE_EXEC_HELPER=1", "BAP_TEST_OVERRIDE_BUILD_FLAG=false")
	var stderr strings.Builder
	child.Stderr = &stderr
	output, runErr := child.Output()
	var resp types.ExecResponse
	if err := json.Unmarshal(output, &resp); err != nil {
		t.Fatalf("broker response: %v, output=%s stderr=%s run=%v", err, output, stderr.String(), runErr)
	}
	return resp
}

// approveOnlyRequest approves the single pending request, as a developer would in a terminal.
func (f retryFixture) approveOnlyRequest(t *testing.T, resp types.ExecResponse) {
	t.Helper()
	if resp.Allowed {
		t.Fatal("first attempt must need human approval")
	}
	list, err := authz.ListPendingApprovals(f.zsp)
	if err != nil || len(list) != 1 || list[0].Status != "pending" {
		t.Fatalf("want exactly one pending request, got %+v err=%v (reason=%q suggestion=%q)", list, err, resp.Reason, resp.Suggestion)
	}
	t.Logf("approving %s actions=%v resources=%v", list[0].ID, list[0].Actions, list[0].Resources)
	if _, _, err := authz.DecidePendingApproval(f.zsp, list[0].ID, true); err != nil {
		t.Fatalf("approve: %v", err)
	}
}

func (f retryFixture) assertRetryAccepted(t *testing.T, resp types.ExecResponse) {
	t.Helper()
	list, err := authz.ListPendingApprovals(f.zsp)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Allowed || len(list) != 1 {
		for _, p := range list {
			t.Logf("request %s status=%s actions=%v resources=%v why=%s", p.ID, p.Status, p.Actions, p.Resources, p.Reason)
		}
		t.Fatalf("approved retry of the identical invocation must be allowed without a new request: allowed=%v requests=%d reason=%q",
			resp.Allowed, len(list), resp.Reason)
	}
}

// Cause 1, plugin hook path: an unrecognized executable is verified against system://local
// but the request the developer approves says workspace://current.
func TestRetryAfterApproval_PluginHookUnrecognizedExecutable(t *testing.T) {
	f := newRetryFixture(t)
	const session, command = "sess-retry-plugin", "fixture-unknown-tool --check"
	first := evaluateWithBapedgeTool(session, "claude-code", "PowerShell", command, "")
	if !strings.Contains(first.Reason, "current permits refused this call") {
		t.Errorf("refusal must keep the grant error, got %q", first.Reason)
	}
	f.approveOnlyRequest(t, first)
	f.assertRetryAccepted(t, evaluateWithBapedgeTool(session, "claude-code", "PowerShell", command, ""))
}

// Cause 1, broker path. Decision-only so nothing is executed.
func TestRetryAfterApproval_ExecUnrecognizedExecutable(t *testing.T) {
	f := newRetryFixture(t)
	const session, command = "sess-retry-exec", "fixture-unknown-tool --check"
	f.approveOnlyRequest(t, f.broker(t, session, "--decision-only", command))
	f.assertRetryAccepted(t, f.broker(t, session, "--decision-only", command))
}

// A variable in front of a command used to turn it into a harmless read that needed no grant.
// Decision-only so nothing is executed.
func TestExecAssignmentPrefixStillNeedsApproval(t *testing.T) {
	for _, command := range []string{
		"GOOS=linux go vet ./x", "X=1 git push origin main", "X=1 python script.py", "X=1 rm victim.txt",
		`"python" script.py`, "'rm' victim.txt", `"git" push origin main`,
		"CMD=rm; $CMD victim.txt", "`which rm` victim.txt",
	} {
		f := newRetryFixture(t)
		resp := f.broker(t, "sess-prefix", "--shell", "bash", "--decision-only", command)
		list, err := authz.ListPendingApprovals(f.zsp)
		if err != nil || resp.Allowed {
			t.Errorf("%q: allowed=%v requests=%+v reason=%q err=%v", command, resp.Allowed, list, resp.Reason, err)
		}
	}
}

// PowerShell runs the command on the right of an assignment. Decision-only so nothing is executed.
func TestExecAssignedPowerShellCommandNeedsApproval(t *testing.T) {
	for _, command := range []string{
		"$x = Remove-Item victim.txt", "$r = git push origin main", "$x = (python script.py)",
	} {
		f := newRetryFixture(t)
		if resp := f.broker(t, "sess-assigned", "--shell", "pwsh", "--decision-only", command); resp.Allowed {
			t.Errorf("%q: allowed without approval: %+v", command, resp)
		}
	}
}

// Same defect in the opposite direction on the broker's native-tool path: the request
// names file://<target> while verification asks for workspace://current.
func TestRetryAfterApproval_ExecNativeToolInsideWorkspace(t *testing.T) {
	f := newRetryFixture(t)
	const session = "sess-retry-native"
	args := []string{"--tool", "WebFetch", "--target", filepath.Join(f.root, "notes.txt"), "--consume"}
	f.approveOnlyRequest(t, f.broker(t, session, args...))
	f.assertRetryAccepted(t, f.broker(t, session, args...))
}

// A workspace grant is not tied to the file named in a native request, so a protected
// target must not raise one.
func TestRetryAfterApproval_ExecNativeProtectedTargetRaisesNoRequest(t *testing.T) {
	f := newRetryFixture(t)
	for _, name := range []string{".env", filepath.Join(".claude", "settings.json")} {
		resp := f.broker(t, "sess-retry-protected", "--tool", "WebFetch", "--target", filepath.Join(f.root, name), "--consume")
		list, err := authz.ListPendingApprovals(f.zsp)
		if err != nil || resp.Allowed || len(list) != 0 {
			t.Fatalf("%s: allowed=%v requests=%+v err=%v", name, resp.Allowed, list, err)
		}
	}
}

// One approval covers one execution of a script, and only one.
func TestRetryAfterApproval_ExecBapshUseCoversOneExecution(t *testing.T) {
	f := newRetryFixture(t)
	const session = "sess-retry-bapsh-script"
	victims := []string{filepath.Join(f.root, "a.txt"), filepath.Join(f.root, "b.txt")}
	create := func() {
		for _, victim := range victims {
			if err := os.WriteFile(victim, []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	create()
	args := []string{"--shell", "bapsh", "--shell-hint", "bash", "rm a.txt; rm b.txt"}
	f.approveOnlyRequest(t, f.broker(t, session, args...))
	f.assertRetryAccepted(t, f.broker(t, session, args...))
	for _, victim := range victims {
		if _, err := os.Stat(victim); !os.IsNotExist(err) {
			t.Fatalf("approved script did not delete %s: %v", victim, err)
		}
	}
	create()
	if resp := f.broker(t, session, args...); resp.Allowed {
		t.Fatalf("the single use is spent; a second run must be refused: %+v", resp)
	}
	for _, victim := range victims {
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("refused run touched %s: %v", victim, err)
		}
	}
}

// A PowerShell change bapsh cannot verify goes to the developer; no approval request is raised.
func TestExecBapshUnverifiablePowerShellAsksDeveloperToRun(t *testing.T) {
	f := newRetryFixture(t)
	resp := f.broker(t, "sess-manual-run", "--shell", "bapsh", "--shell-hint", "pwsh", "$f = 'victim.txt'; Remove-Item $f")
	list, err := authz.ListPendingApprovals(f.zsp)
	if err != nil || len(list) != 0 || resp.Allowed || !strings.Contains(resp.Reason, "MANUAL RUN REQUIRED") {
		t.Fatalf("allowed=%v requests=%+v reason=%q err=%v", resp.Allowed, list, resp.Reason, err)
	}
	if resp.Receipt == nil || resp.Receipt.Result != "MANUAL_RUN_REQUIRED" {
		t.Fatalf("receipt must record the handoff: %+v", resp.Receipt)
	}
}

// The same checks apply when the broker runs PowerShell itself, including through auto detection.
func TestExecPowerShellShellsGetTheSameChecks(t *testing.T) {
	f := newRetryFixture(t)
	victim := filepath.Join(f.root, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	shells := []string{"pwsh", "powershell"}
	if runtime.GOOS == "windows" {
		shells = append(shells, "auto")
	}
	for _, shell := range shells {
		resp := f.broker(t, "sess-ps-"+shell, "--shell", shell, "$f = 'victim.txt'; Remove-Item $f")
		if resp.Allowed || resp.Receipt == nil || resp.Receipt.Result != "MANUAL_RUN_REQUIRED" {
			t.Fatalf("%s: want a manual run request, got allowed=%v reason=%q", shell, resp.Allowed, resp.Reason)
		}
		resp = f.broker(t, "sess-ps-protected-"+shell, "--shell", shell, "Set-Content CLAUDE.md changed")
		if resp.Allowed || !strings.Contains(resp.Reason, "protected asset") {
			t.Fatalf("%s: want a protected asset refusal, got allowed=%v reason=%q", shell, resp.Allowed, resp.Reason)
		}
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("a handed-off script must not run: %v", err)
	}
	if list, err := authz.ListPendingApprovals(f.zsp); err != nil || len(list) != 0 {
		t.Fatalf("neither outcome raises an approval request: %+v err=%v", list, err)
	}
	// A literal change still follows the normal approval flow.
	resp := f.broker(t, "sess-ps-literal", "--shell", "pwsh", "--decision-only", "Remove-Item victim.txt")
	if strings.Contains(resp.Reason, "MANUAL RUN REQUIRED") || strings.Contains(resp.Reason, "protected asset") {
		t.Fatalf("literal change was not left to the approval flow: %q", resp.Reason)
	}
}

// An approved test run must not come back as "already burned": one approval covers the one run.
func TestRetryAfterApproval_ExecBapshGoTestSpendsOneUse(t *testing.T) {
	// The fixture moves HOME, so read where Go keeps its caches first.
	caches := map[string]string{}
	for _, key := range []string{"GOCACHE", "GOPATH"} {
		out, err := exec.Command("go", "env", key).Output()
		if err != nil {
			t.Skipf("go is not available: %v", err)
		}
		caches[key] = strings.TrimSpace(string(out))
	}
	f := newRetryFixture(t)
	for key, value := range caches {
		t.Setenv(key, value)
	}
	for name, body := range map[string]string{
		"go.mod":    "module fixture\n\ngo 1.22\n",
		"a_test.go": "package fixture\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
	} {
		path := filepath.Join(f.root, "sub", name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const session = "sess-retry-go-test"
	// The shape that failed in a live session: a cd, then the test run.
	args := []string{"--shell", "bapsh", "--shell-hint", "bash", "cd sub && go test ./..."}
	f.approveOnlyRequest(t, f.broker(t, session, args...))
	f.assertRetryAccepted(t, f.broker(t, session, args...))
}

// Cause 2: `--shell bapsh` consumes the grant in the broker and again inside bapsh, so one
// single-use approval cannot run one command. Deleting a fixture file needs approval and
// resolves to workspace://current, which isolates this from the resource mismatch.
func TestRetryAfterApproval_ExecBapshSpendsOneUse(t *testing.T) {
	f := newRetryFixture(t)
	const session = "sess-retry-bapsh"
	victim := filepath.Join(f.root, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--shell", "bapsh", "--shell-hint", "bash", "rm victim.txt"}
	refused := f.broker(t, session, args...)
	f.approveOnlyRequest(t, refused)
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("file must survive the unapproved attempt: %v", err)
	}
	ran := f.broker(t, session, args...)
	f.assertRetryAccepted(t, ran)
	if _, err := os.Stat(victim); !os.IsNotExist(err) {
		t.Fatalf("approved command did not run: %v", err)
	}
	// A refused command ran nothing, and bapsh applies no operating system restriction.
	if refused.Receipt == nil || refused.Receipt.SandboxProfile != sandbox.ProfileNotExecuted {
		t.Errorf("refused command receipt: %+v", refused.Receipt)
	}
	if ran.Receipt == nil || ran.Receipt.SandboxProfile != sandbox.ProfileNone {
		t.Errorf("bapsh command receipt: %+v", ran.Receipt)
	}
}
