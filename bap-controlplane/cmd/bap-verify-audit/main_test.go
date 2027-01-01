package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
)

func exportFile(t *testing.T, change func(string) string) string {
	t.Helper()
	s := audit.NewStore()
	if _, err := s.Ingest([]audit.Event{{Source: "claude-code", FullCommand: "git status", Decision: "allow"}}); err != nil {
		t.Fatal(err)
	}
	events, first, err := s.Export(0)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := audit.WriteExport(&out, events, first, time.Now()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(change(out.String())), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunVerifies(t *testing.T) {
	var out bytes.Buffer
	code := run([]string{exportFile(t, func(s string) string { return s })}, &out)
	for _, want := range []string{"1 events", "sequences 1-1", "head ", "consistent with itself"} {
		if code != 0 || !strings.Contains(out.String(), want) {
			t.Fatalf("%d %s", code, out.String())
		}
	}
}

func TestRunRejectsATamperedFile(t *testing.T) {
	var out bytes.Buffer
	path := exportFile(t, func(s string) string { return strings.Replace(s, "git status", "git push", 1) })
	if code := run([]string{path}, &out); code != 1 {
		t.Fatalf("%d %s", code, out.String())
	}
}

func TestRunUsage(t *testing.T) {
	var out bytes.Buffer
	if code := run(nil, &out); code != 2 {
		t.Fatalf("%d %s", code, out.String())
	}
}
