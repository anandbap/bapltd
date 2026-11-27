package cmd

import (
	"encoding/base64"
	"testing"
)

// The accept and reject tables mirror cchook/broker_exec_test.go: both hooks must read a command the same way.
func TestPluginDirectBrokerExecUnwrapsInnerCommandAndShell(t *testing.T) {
	for _, tc := range []struct {
		command, inner, shell, hint string
	}{
		{`bapedge exec "git status"`, "git status", "", ""},
		{`bapedge exec git status`, "git status", "", ""},
		{`ltd-agent exec "git status"`, "git status", "", ""},
		{`C:\exec\bapedge.exe exec "git status"`, "git status", "", ""},

		// bash, sh, zsh
		{`bapedge.exe exec --shell bash "git status"`, "git status", "bash", ""},
		{`bapedge.exe exec --shell=bash "git status"`, "git status", "bash", ""},
		{`bapedge exec -shell bash 'git status'`, "git status", "bash", ""},
		{`bapedge exec --shell sh "ls -al"`, "ls -al", "sh", ""},
		{`bapedge exec --shell zsh "git log -n 5"`, "git log -n 5", "zsh", ""},
		{`bapedge exec --shell bash "git status && ls -al"`, "git status && ls -al", "bash", ""},
		{`bapedge exec --shell bash 'echo $HOME; cat "a b"'`, `echo $HOME; cat "a b"`, "bash", ""},
		{`bapedge exec --shell bash "grep 'foo$' main.go"`, "grep 'foo$' main.go", "bash", ""},
		{`bapedge exec --shell bash "git log --format=%h"`, "git log --format=%h", "bash", ""},
		{`bapedge exec --shell bash git commit -m "fix: a; b"`, `git commit -m "fix: a; b"`, "bash", ""},

		// PowerShell
		{`bapedge exec --shell "pwsh" "Get-ChildItem -Recurse | Select-Object Name"`, "Get-ChildItem -Recurse | Select-Object Name", "pwsh", ""},
		{`bapedge exec --shell=PowerShell 'Get-ChildItem'`, "Get-ChildItem", "powershell", ""},
		{`& "C:\Program Files\BAP\bapedge.exe" exec --shell pwsh "Copy-Item src.txt dst.txt"`, "Copy-Item src.txt dst.txt", "pwsh", ""},

		// cmd
		{`bapedge exec --shell cmd "dir /b"`, "dir /b", "cmd", ""},
		{`bapedge exec --shell=cmd "git status && git log"`, "git status && git log", "cmd", ""},

		// bapsh
		{`bapedge exec --shell bapsh "git status"`, "git status", "bapsh", ""},
		{`bapedge exec --shell bapsh --shell-hint pwsh "Get-ChildItem"`, "Get-ChildItem", "bapsh", "pwsh"},
		{`bapedge exec --shell-hint=bash --shell=bapsh "ls -al | grep go"`, "ls -al | grep go", "bapsh", "bash"},

		// explicit auto
		{`bapedge exec --shell auto "git status"`, "git status", "auto", ""},
	} {
		got, err := unwrapPluginBrokerCommand(tc.command, "sess-1")
		if err != nil {
			t.Errorf("%q: unexpected error: %v", tc.command, err)
			continue
		}
		if got.Command != tc.inner || got.Shell != tc.shell || got.ShellHint != tc.hint {
			t.Errorf("%q: got %+v, want command=%q shell=%q hint=%q", tc.command, got, tc.inner, tc.shell, tc.hint)
		}
	}
}

func TestPluginDirectBrokerExecRejectsBypassAttempts(t *testing.T) {
	for _, command := range []string{
		// text after the quoted command
		`bapedge exec --shell bash "git status" && rm -rf x`,
		`bapedge exec "git status"; whoami`,
		`bapedge exec "git status" | tee out.txt`,
		`bapedge exec "git status" > out.txt`,
		`bapedge exec "git status" 2>&1`,
		`bapedge exec "git status" & calc`,
		`bapedge exec "git status""; rm x"`,
		`bapedge exec "git status" "rm x"`,
		`bapedge exec "git status" --mode audit`,
		`bapedge exec 'git status''; rm x'`,
		// operators and expansion outside quotes
		`bapedge exec git status && rm x`,
		`bapedge exec git status; whoami`,
		`bapedge exec git status | cat`,
		`bapedge exec git status > x`,
		`bapedge exec git status (Remove-Item x)`,
		`bapedge exec cat $HOME/x`,
		`bapedge exec echo %USERPROFILE%`,
		`bapedge exec git status # rm x`,
		// unbalanced quotes
		`bapedge exec "git status`,
		`bapedge exec 'git status`,
		`bapedge exec "git status && rm x`,
		`bapedge exec git commit -m "x`,
		`bapedge exec git status"`,
		// unknown or dangerous flags
		`bapedge exec --mode audit "git status"`,
		`bapedge exec --mode=audit "git status"`,
		`bapedge exec --stepup-decision approve "rm x"`,
		`bapedge exec --policy other.cedar "git status"`,
		`bapedge exec --audit-log off "git status"`,
		`bapedge exec --source cli "git status"`,
		`bapedge exec --decision-only "git status"`,
		`bapedge exec --json "git status"`,
		`bapedge exec --timeout 1h "go test ./..."`,
		`bapedge exec --Shell bash "git status"`,
		`bapedge exec ---shell bash "git status"`,
		`bapedge exec -- git status`,
		`bapedge exec --shell bash --mode audit "git status"`,
		// missing, bad or repeated values
		`bapedge exec`,
		`bapedge exec --shell`,
		`bapedge exec --shell= "git status"`,
		`bapedge exec --shell "git status"`,
		`bapedge exec --shell bash`,
		`bapedge exec --shell fish "git status"`,
		`bapedge exec --shell=bash;whoami "git status"`,
		`bapedge exec --shell bash --shell cmd "git status"`,
		`bapedge exec --shell bapsh --shell-hint "git status"`,
		`bapedge exec --shell bash --shell-hint pwsh "git status"`,
		`bapedge exec --shell-hint bash "git status"`,
		`bapedge exec ""`,
		`bapedge exec "   "`,
		`bapedge exec "--mode=audit git status"`,
		// text an outer shell would rewrite before bapedge receives it
		`bapedge exec "echo $(cat x)"`,
		`bapedge exec "echo ${HOME}"`,
		`bapedge exec "echo $env:SECRET"`,
		"bapedge exec \"echo `whoami`\"",
		`bapedge exec "type %USERPROFILE%\x"`,
		`bapedge exec "echo a\\;whoami"`,
		`bapedge exec "dir C:\"`,
		`bapedge exec "echo \"; rm x; \""`,
		"bapedge exec \"git status\nrm x\"",
		"bapedge exec \"git status\u201d; rm x; \u201c\"",
		// cmd.exe quoting differs from the policy parser
		`bapedge exec --shell cmd "git status '& del x'"`,
		`bapedge exec --shell cmd "git status ^& del x"`,
		`bapedge exec --shell cmd 'type %SECRET_PATH%'`,
		`bapedge exec --shell auto "git status '& del x'"`,
		`bapedge exec 'git status ^"&calc^"'`,
		// nested broker invocations hide their own flags
		`bapedge exec "bapedge exec --mode audit 'rm x'"`,
		`bapedge exec "git status && bapedge.exe exec rm x"`,
		`bapedge exec "bapedge check rm x"`,
		`bapedge exec "ltd-agent bapsh -c whoami"`,
		// shell text smuggled in front of the broker
		`whoami;./bapedge exec "git status"`,
		`$(whoami)/bapedge exec "git status"`,
		// the wrapper marker does not get the direct form
		`bapedge exec "echo --cmd-b64"`,
		// the standalone bapsh subcommand is not a recognized hook form
		`bapedge bapsh -c "git status" --shell-hint bash`,
	} {
		if got, err := unwrapPluginBrokerCommand(command, "sess-1"); err == nil || got.Command != "" {
			t.Errorf("expected rejection of %q, got %+v err=%v", command, got, err)
		}
	}
}

func TestPluginBrokerWrapperShellFlags(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte("git status"))
	base := ` --source claude-code --session-id sess-1 --cmd-b64 ` + payload

	for flags, want := range map[string][2]string{
		``:                                 {"", ""},
		` --shell bash`:                    {"bash", ""},
		` --shell=pwsh`:                    {"pwsh", ""},
		` --shell bapsh --shell-hint bash`: {"bapsh", "bash"},
	} {
		got, err := unwrapPluginBrokerCommand(`bapedge exec`+flags+base, "sess-1")
		if err != nil || got.Command != "git status" || got.Shell != want[0] || got.ShellHint != want[1] {
			t.Errorf("flags %q: got %+v err=%v", flags, got, err)
		}
	}
	for _, flags := range []string{` --shell fish`, ` --shell=`, ` --shell bash --shell cmd`, ` --mode audit`} {
		if _, err := unwrapPluginBrokerCommand(`bapedge exec`+flags+base, "sess-1"); err == nil {
			t.Errorf("flags %q: expected rejection", flags)
		}
	}
}

func strictPluginEnv(t *testing.T, autoGrants string) {
	t.Helper()
	t.Setenv("BAP_ZSP_DIR", t.TempDir())
	t.Setenv("BAP_ZSP", "enforce")
	t.Setenv("BAP_MODE", "enforce")
	t.Setenv("BAP_ZSP_STRICT_READS", "")
	t.Setenv("BAP_ZSP_AUTO_GRANTS", autoGrants)
}

// The exec form must earn exactly what its inner command earns on its own: no more, no less.
func TestPluginDirectBrokerExecEarnsOnlyWhatTheInnerCommandEarns(t *testing.T) {
	strictPluginEnv(t, "0")

	for i, tc := range []struct {
		inner   string
		allowed bool
	}{
		{"git status", true},
		{"git push origin main", false},
		{"git status && git push origin main", false},
		{"rm -rf build", false},
		{"cat .env", false},
		{"rm -f policy.cedar", false},
		{"bapedge zsp approve req-1", false},
		{"bapedge dev-override on", false},
	} {
		session := "sess-earns-" + string(rune('a'+i))
		direct := evaluateWithBapedgeTool(session+"-direct", "claude-code", "Bash", tc.inner, "")
		wrapped := evaluateWithBapedgeTool(session+"-wrapped", "claude-code", "Bash", `bapedge exec --shell bash "`+tc.inner+`"`, "")
		if direct.Allowed != tc.allowed || wrapped.Allowed != tc.allowed {
			t.Errorf("%q: want allowed=%v, direct=%v (%s) wrapped=%v (%s)", tc.inner, tc.allowed, direct.Allowed, direct.Reason, wrapped.Allowed, wrapped.Reason)
		}
	}
}

// `2>/dev/null` is automatically grantable only under a POSIX shell, so the outcome shows which
// shell the classifier was given.
func TestPluginClassifiesWithDeclaredShell(t *testing.T) {
	strictPluginEnv(t, "1")

	command := `git status 2>/dev/null`
	if resp := evaluateWithBapedgeTool("sess-shell-bash", "claude-code", "PowerShell", `bapedge exec --shell bash "`+command+`"`, ""); !resp.Allowed {
		t.Fatalf("declared bash must be used for classification, got reason=%q", resp.Reason)
	}
	if resp := evaluateWithBapedgeTool("sess-shell-pwsh", "claude-code", "Bash", `bapedge exec --shell pwsh "`+command+`"`, ""); resp.Allowed {
		t.Fatal("declared pwsh must be used for classification, but the POSIX-only redirection was auto-granted")
	}
}
