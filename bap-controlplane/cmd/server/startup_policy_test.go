package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProductionRefusesMissingPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("policy.cedar", []byte("permit(principal, action, resource);"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "missing.cedar", dir} {
		if _, err := loadStartupPolicy(path, true); err == nil {
			t.Errorf("production accepted absent or unreadable policy %q", path)
		}
	}
}

func TestProductionRefusesEmptyPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blank.cedar")
	for _, body := range []string{"", " \n\t"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadStartupPolicy(path, true); err == nil {
			t.Errorf("production accepted blank policy %q", body)
		}
	}
}

func TestDevelopmentMissingPolicyDeniesAll(t *testing.T) {
	body, err := loadStartupPolicy(filepath.Join(t.TempDir(), "missing.cedar"), false)
	if err != nil || strings.TrimSpace(string(body)) != "forbid(principal, action, resource);" {
		t.Fatalf("expected deny-all policy, got %q, %v", body, err)
	}
}
