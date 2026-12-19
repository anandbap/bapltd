package cmd

import (
	"path/filepath"
	"testing"
)

func TestAgentHomeIsPerDefinitionAndWorkspace(t *testing.T) {
	base := t.TempDir()
	t.Setenv("LOCALAPPDATA", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	t.Setenv("HOME", base)
	home := func(definition, workspace string) string {
		dir, err := persistentAgentHome(definition, workspace, base)
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}
	a := home("claude", "/w/a")
	if a != home("claude", "/w/a") {
		t.Error("a login must persist across runs")
	}
	for _, other := range []string{home("claude", "/w/b"), home("codex", "/w/a")} {
		if other == a {
			t.Errorf("homes must be separate: %s", other)
		}
	}
	if filepath.Base(home("../x", "/w/a")) == ".." {
		t.Error("a definition name must not climb out of the homes folder")
	}
}
