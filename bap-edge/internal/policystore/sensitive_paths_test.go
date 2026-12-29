package policystore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Golden vector shared with bap-controlplane/internal/policy.
func TestEncodeSensitivePathsGolden(t *testing.T) {
	if got := encodeSensitivePaths(nil); got != "" {
		t.Fatalf("an empty list must add nothing to the payload, got %q", got)
	}
	if got, want := encodeSensitivePaths([]string{"c/", "a/b.py"}), `["a/b.py","c/"]`; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestLocalSensitivePathEditFailsClosed(t *testing.T) {
	s := newManagedStore(t, newFakeCP(t), "asset-A")
	forged, _ := s.LoadState()
	forged.SensitivePaths = []string{"mine"}
	data, _ := json.Marshal(forged)
	if err := os.WriteFile(filepath.Join(s.Directory(), "policy-signed.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Current(); !errors.Is(err, ErrPolicyTampered) {
		t.Fatalf("a locally edited list must be reported as tampering, got %v", err)
	}
}
