package identityd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanListsScriptsProgramsAndLaunchers(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"agent.py": "print()", "start.bat": "python agent.py",
		"tool.exe": "MZ tool", "notes.txt": "x", filepath.Join("node_modules", "dep.js"): "x"} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	found, truncated, err := Scan([]string{dir})
	if err != nil || truncated {
		t.Fatal(truncated, err)
	}
	kinds := map[string]string{}
	for _, f := range found {
		kinds[filepath.Base(f.Program)] = f.Kind
		if (f.Fingerprint == "") != (f.Kind == KindLauncher) {
			t.Errorf("%+v", f)
		}
	}
	if len(kinds) != 3 || kinds["agent.py"] != KindScript || kinds["start.bat"] != KindLauncher || kinds["tool.exe"] != KindProgram {
		t.Fatalf("%v", kinds)
	}
}
