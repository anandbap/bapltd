package policystore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Golden vector shared with bap-controlplane/internal/policy: toggles are one sorted line.
func TestEncodePermissionTiersGolden(t *testing.T) {
	if got := encodePermissionTiers(nil); got != "" {
		t.Fatalf("no toggles must add nothing to the payload, got %q", got)
	}
	got := encodePermissionTiers(map[string]string{"interpreters": "allow", "git-push": "allow"})
	if want := "git-push:allow,interpreters:allow"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestPermissionTiersAreStoredAndVerified(t *testing.T) {
	cp := newFakeCP(t)
	cp.permTiers = map[string]string{"git-push": "allow", "interpreters": "allow"}
	s := newManagedStore(t, cp, "asset-A")
	_, _, st, err := s.Current()
	if err != nil {
		t.Fatalf("signed state with toggles must verify: %v", err)
	}
	if st.PermissionTiers["git-push"] != "allow" || len(st.PermissionTiers) != 2 {
		t.Fatalf("toggles must be kept from the signed bundle: %v", st.PermissionTiers)
	}
	cp.permTiers = map[string]string{"git-push": "approve", "git-local": "deny"}
	cp.version++
	if _, _, err := s.SyncWithServer(cp.srv.URL, "", 2e9); err != nil {
		t.Fatal(err)
	}
	if _, _, st, err = s.Current(); err != nil || st.PermissionTiers["git-local"] != "deny" {
		t.Fatalf("a changed toggle must flow in on sync: %v %v", st.PermissionTiers, err)
	}
}

func TestEditingPermissionTiersLocallyFailsClosed(t *testing.T) {
	cp := newFakeCP(t)
	cp.permTiers = map[string]string{"git-local": "approve"}
	s := newManagedStore(t, cp, "asset-A")
	st, _ := s.LoadState()
	for name, edit := range map[string]map[string]string{
		"stripped": nil,
		"loosened": {"git-local": "allow"},
		"added":    {"git-local": "approve", "git-push": "allow"},
	} {
		forged := st
		forged.PermissionTiers = edit
		data, _ := json.Marshal(forged)
		if err := os.WriteFile(filepath.Join(s.Directory(), "policy-signed.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := s.Current(); !errors.Is(err, ErrPolicyTampered) {
			t.Errorf("%s toggles must be reported as tampering, got %v", name, err)
		}
	}
}
