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
	python, tool, script := write("python3.12.exe", "py"), write("tool.exe", "MZ tool"), write("a.py", "one")

	one, _ := fingerprintOf(python, []string{python, "-I", script})
	write("a.py", "two")
	two, _ := fingerprintOf(python, []string{python, "-I", script})
	if one == "" || two == "" || one == two {
		t.Fatalf("an edited script must change the fingerprint: %q %q", one, two)
	}
	for _, args := range [][]string{{python}, {python, script}, {python, "-c", "print()"}, {python, "-I", "a.py"}, {python, "-I", dir}} {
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

func TestOnlyTheAcceptedFormsNameAScript(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(name), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ps1, py, js := write("agent.ps1"), write("agent.py"), write("agent.js")
	ps, pwsh, python, node := write("powershell.exe"), write("pwsh"), write("python"), write("node")
	for _, args := range [][]string{
		{ps, "-NoProfile", "-File", ps1},
		{pwsh, "-noprofile", "-file", ps1, ";", "extra"},
		{ps, "-NonInteractive", "-NoProfile", "-NoLogo", "-ExecutionPolicy", "Bypass", "-File", ps1},
		{python, "-I", py, "--flag"},
		{node, js, "--flag"},
	} {
		if fp, _ := fingerprintOf(args[0], args); fp == "" {
			t.Errorf("%v: refused", args)
		}
	}
	for _, args := range [][]string{
		{ps}, {ps, ps1}, {ps, "-File", ps1}, {ps, "-NoProfile", ps1}, {ps, "-NoProfile", "-NoExit", "-File", ps1},
		{ps, "-NoProfile", "-Command", ps1}, {ps, "-NoProfile", "-File"}, {ps, "-NoProfile", "-File", "-"},
		{ps, "-NoProfile", "-File", "agent.ps1"}, {ps, "-NoProfile", "-File", filepath.Join(dir, "missing.ps1")},
		{python, py}, {python, "-c", "print()"}, {python, "-I", ps1}, {node, "-e", "1"}, {node, "--require", js, js},
	} {
		if fp, _ := fingerprintOf(args[0], args); fp != "" {
			t.Errorf("%v: was identified", args)
		}
	}
	for _, name := range []string{"cmd.exe", "bash", "rbash", "sh", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish",
		"busybox", "wsl.exe", "pwsh-preview", "powershell_ise.exe", "ruby", "perl", "java", "javaw", "deno", "bun",
		"env", "conhost.exe", "sudo", "nohup", "timeout.exe", "xargs"} {
		other := write(name)
		for _, args := range [][]string{{other}, {other, py}, {other, "/c", ps1}, {other, "-NoProfile", "-File", ps1}} {
			if fp, _ := fingerprintOf(other, args); fp != "" {
				t.Errorf("%v: was identified", args)
			}
		}
		if !IsInterpreter(other) {
			t.Errorf("%s must stay barred from workload rules", name)
		}
	}
	batch := write("launch.cmd")
	if fp, _ := fingerprintOf(batch, []string{batch}); fp != "" {
		t.Error("a batch file was identified as a program")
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
	shell, copied, hard := write(name, "MZ a shell"), write("agent.exe", "MZ a shell"), filepath.Join(dir, "linked.exe")
	if err := os.Link(shell, hard); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for _, p := range []string{copied, hard} {
		if fp, _ := fingerprintOf(p, []string{p}); fp != "" {
			t.Errorf("%s: a renamed shell was identified", filepath.Base(p))
		}
	}
	if other := write("tool.exe", "MZ another"); func() string { fp, _ := fingerprintOf(other, []string{other}); return fp }() == "" {
		t.Error("an ordinary program is identified by itself")
	}
}
