package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoMirrorWithoutAURL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mirrors")
	env, err := mirrorEnv("", dir)
	if err != nil || env != nil {
		t.Fatalf("got %v, %v", env, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("wrote %s without a mirror", dir)
	}
}

func TestMirrorEnv(t *testing.T) {
	dir := t.TempDir()
	env, err := mirrorEnv("https://nexus.example/", dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := "NPM_CONFIG_REGISTRY=https://nexus.example/repository/npm-group/"; !strings.Contains(strings.Join(env, "\n"), want) {
		t.Fatalf("env %v lacks %q", env, want)
	}
	for name, want := range map[string]string{
		"settings.xml": "<url>https://nexus.example/repository/maven-public/</url>",
		".npmrc":       "registry=https://nexus.example/repository/npm-group/",
		"pip.ini":      "index-url = https://nexus.example/repository/pypi-group/simple",
	} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !strings.Contains(string(got), want) {
			t.Errorf("%s: %q (%v)", name, got, err)
		}
	}
}
