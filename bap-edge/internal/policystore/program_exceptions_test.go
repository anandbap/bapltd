package policystore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAddingAProgramExceptionLocallyFailsClosed(t *testing.T) {
	s := newManagedStore(t, newFakeCP(t), "asset-A")
	forged, _ := s.LoadState()
	forged.ProgramExceptions = []ProgramException{{ID: "mine", Program: "t.exe"}}
	data, _ := json.Marshal(forged)
	if err := os.WriteFile(filepath.Join(s.Directory(), "policy-signed.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Current(); !errors.Is(err, ErrPolicyTampered) {
		t.Fatalf("a locally added exception must be reported as tampering, got %v", err)
	}
}

// Golden vector shared with bap-controlplane/internal/policy.
func TestEncodeProgramExceptionsGolden(t *testing.T) {
	if got := encodeProgramExceptions(nil); got != "" {
		t.Fatalf("no exceptions must add nothing to the payload, got %q", got)
	}
	got := encodeProgramExceptions([]ProgramException{{ID: "a", Program: "t.exe", SHA256: "ab", Args: []string{"x"}, Owner: "o", Reason: "r<&>", ExpiresAt: "2027-01-01T00:00:00Z"}})
	want := `[{"id":"a","program":"t.exe","sha256":"ab","args":["x"],"owner":"o","reason":"r\u003c\u0026\u003e","expires_at":"2027-01-01T00:00:00Z"}]`
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}
