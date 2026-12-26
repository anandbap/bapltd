package identityd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFingerprintNamesTheScriptNotTheInterpreter(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	python, tool, script := write("python3.12.exe", "py"), write("tool.exe", "py"), write("a.py", "one")

	one, _ := fingerprintOf(python, []string{python, script})
	write("a.py", "two")
	two, _ := fingerprintOf(python, []string{python, script})
	if one == "" || two == "" || one == two {
		t.Fatalf("an edited script must change the fingerprint: %q %q", one, two)
	}
	for _, args := range [][]string{{python}, {python, "-c", "print()"}, {python, "a.py"}, {python, dir}} {
		if fp, _ := fingerprintOf(python, args); fp != "" {
			t.Errorf("%v: no script is named, got %q", args, fp)
		}
	}
	if fp, _ := fingerprintOf(tool, []string{tool}); fp == "" {
		t.Error("an ordinary program is identified by itself")
	}
}

func TestCommandLineOfThisProcess(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("not implemented")
	}
	args, err := commandLine(os.Getpid())
	if err != nil || len(args) != len(os.Args) {
		t.Fatalf("got %v %v, want %v", args, err, os.Args)
	}
}

func TestOnlyPowerShellWithFileNamesAShellScript(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(name), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	script := write("agent.ps1")
	for _, name := range []string{"powershell.exe", "pwsh"} {
		shell := write(name)
		for _, args := range [][]string{
			{shell, "-File", script},
			{shell, "-file", script, ";", "extra"},
			{shell, "-NoProfile", "-NonInteractive", "-NoLogo", "-ExecutionPolicy", "Bypass", "-File", script},
		} {
			if fp, program := fingerprintOf(shell, args); fp == "" || program != script {
				t.Errorf("%v: refused", args)
			}
		}
		for _, args := range [][]string{
			{shell}, {shell, script}, {shell, script, ";", "extra"}, {shell, "-NoExit", "-File", script},
			{shell, "-Command", script}, {shell, "-File"}, {shell, "-File", "-"}, {shell, "-File", "agent.ps1"},
			{shell, "-File", filepath.Join(dir, "missing.ps1")},
		} {
			if fp, _ := fingerprintOf(shell, args); fp != "" {
				t.Errorf("%v: was identified", args)
			}
		}
	}
	for _, name := range []string{"cmd.exe", "bash", "rbash", "sh", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish",
		"busybox", "wsl.exe", "pwsh-preview", "powershell_ise.exe"} {
		shell := write(name)
		for _, args := range [][]string{{shell}, {shell, script}, {shell, "/c", script}, {shell, "-File", script}} {
			if fp, _ := fingerprintOf(shell, args); fp != "" {
				t.Errorf("%v: a shell was identified", args)
			}
		}
		if !IsInterpreter(shell) {
			t.Errorf("%s must stay barred from workload rules", name)
		}
	}
}

func TestALinkToAShellIsStillAShell(t *testing.T) {
	dir := t.TempDir()
	shell, link := filepath.Join(dir, "bash"), filepath.Join(dir, "agent")
	if err := os.WriteFile(shell, []byte("sh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shell, link); err != nil {
		t.Skip("cannot create symlinks here: ", err)
	}
	if fp, _ := fingerprintOf(link, []string{link}); fp != "" {
		t.Error("a linked shell was identified")
	}
}

func TestARenamedCopyOfAShellIsStillAShell(t *testing.T) {
	dir := t.TempDir()
	name := "bash"
	if runtime.GOOS == "windows" {
		name = "bash.exe"
	}
	write := func(n, body string) string {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	shell, copied, hard := write(name, "a shell"), write("agent.exe", "a shell"), filepath.Join(dir, "linked.exe")
	if err := os.Link(shell, hard); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for _, p := range []string{copied, hard} {
		if fp, _ := fingerprintOf(p, []string{p}); fp != "" {
			t.Errorf("%s: a renamed shell was identified", filepath.Base(p))
		}
	}
	if other := write("tool.exe", "another"); func() string { fp, _ := fingerprintOf(other, []string{other}); return fp }() == "" {
		t.Error("an ordinary program is identified by itself")
	}
}
