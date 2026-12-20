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
