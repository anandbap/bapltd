package policy

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Golden vector shared with bap-edge/internal/policystore.
func TestEncodeProgramExceptionsGolden(t *testing.T) {
	got := EncodeProgramExceptions([]ProgramException{{ID: "a", Program: "t.exe", SHA256: "ab", Args: []string{"x"}, Owner: "o", Reason: "r<&>", ExpiresAt: "2027-01-01T00:00:00Z"}})
	want := `[{"id":"a","program":"t.exe","sha256":"ab","args":["x"],"owner":"o","reason":"r\u003c\u0026\u003e","expires_at":"2027-01-01T00:00:00Z"}]`
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestProgramExceptionsAreValidatedSignedAndKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	st := NewStore("permit(principal, action, resource);", "")
	if err := st.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	good := ProgramException{ID: "acme", Program: "acme-tool.exe", SHA256: strings.Repeat("a", 64), Owner: "ops", Reason: "release",
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	for name, change := range map[string]func(*ProgramException){
		"interpreter":    func(e *ProgramException) { e.Program = "python3.12.exe" },
		"folder":         func(e *ProgramException) { e.Program = "bin/tool" },
		"short hash":     func(e *ProgramException) { e.SHA256 = "abc" },
		"no owner":       func(e *ProgramException) { e.Owner = "" },
		"already over":   func(e *ProgramException) { e.ExpiresAt = time.Now().Add(-time.Hour).Format(time.RFC3339) },
		"too long-lived": func(e *ProgramException) { e.ExpiresAt = time.Now().AddDate(2, 0, 0).Format(time.RFC3339) },
	} {
		e := good
		change(&e)
		if err := st.AddProgramException(e); !errors.Is(err, ErrProgramException) {
			t.Errorf("%s must be refused, got %v", name, err)
		}
	}
	before := st.GetBundle().Version
	if err := st.AddProgramException(good); err != nil {
		t.Fatal(err)
	}
	if st.GetBundle().Version <= before || !strings.Contains(string(CanonicalBundlePayload(st.GetBundle(), "a")), "program_exceptions=[{") {
		t.Fatal("an exception must advance the version and be part of the signed bytes")
	}
	// A policy deploy and a restart must both keep it.
	st.Update("forbid(principal, action, resource);", "", false)
	again := NewStore("", "")
	if err := again.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if got := again.Settings().ProgramExceptions; len(got) != 1 || got[0].ID != "acme" {
		t.Fatalf("exception lost: %+v", got)
	}
	if err := again.RemoveProgramException("acme"); err != nil || len(again.Settings().ProgramExceptions) != 0 {
		t.Fatalf("remove: %v", err)
	}
}
