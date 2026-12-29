package policy

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestSensitivePathRules(t *testing.T) {
	st := NewStore("permit(principal, action, resource);", "")
	for _, bad := range []string{"", "/etc/x", "C:/x", "../x", "a/../b", "a/*", "a//b", "./a"} {
		if err := st.AddSensitivePath(bad); !errors.Is(err, ErrSensitivePath) {
			t.Errorf("%q must be refused, got %v", bad, err)
		}
	}
	for i := 0; i < maxSensitivePaths; i++ {
		if err := st.AddSensitivePath(fmt.Sprintf("d/%02d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddSensitivePath("one-more"); !errors.Is(err, ErrSensitivePath) {
		t.Fatalf("the 51st entry must be refused, got %v", err)
	}
}

// Golden vector shared with bap-edge/internal/policystore.
func TestEncodeSensitivePathsGolden(t *testing.T) {
	if got := EncodeSensitivePaths(nil); got != "" {
		t.Fatalf("an empty list must add nothing, got %q", got)
	}
	if got, want := EncodeSensitivePaths([]string{"c/", "a/b.py"}), `["a/b.py","c/"]`; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestSensitivePathsAreSignedAndKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	st := NewStore("permit(principal, action, resource);", "")
	if err := st.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	before := st.GetBundle().Version
	if err := st.AddSensitivePath(`deploy\prod.yml`); err != nil {
		t.Fatal(err)
	}
	if st.GetBundle().Version <= before || !strings.Contains(string(CanonicalBundlePayload(st.GetBundle(), "a")), `sensitive_paths=["deploy/prod.yml"]`) {
		t.Fatal("an entry must advance the version and be part of the signed bytes")
	}
	st.Update("forbid(principal, action, resource);", "", false)
	again := NewStore("", "")
	if err := again.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if got := again.Settings().SensitivePaths; len(got) != 1 || got[0] != "deploy/prod.yml" {
		t.Fatalf("entry lost: %v", got)
	}
	if err := again.RemoveSensitivePath("deploy/prod.yml"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(CanonicalBundlePayload(again.GetBundle(), "a")), "sensitive_paths") {
		t.Fatal("an empty list must leave the payload as before")
	}
}
