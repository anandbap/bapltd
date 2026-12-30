package layers

import (
	"slices"
	"testing"
	"time"
)

func settingsStack(expires time.Time) Stack {
	realm := Baseline("r")
	realm.Version, realm.ExpiresAt = 1, expires
	realm.SensitivePaths, realm.PromptCapture = []string{"secrets/", "ci/"}, "off"
	enclave := Layer{Node: "e", Kind: KindEnclave, Parent: "r", Version: 1, ExpiresAt: expires, SensitivePaths: []string{"ledger/", "ci/"}}
	return Stack{Chain: []Slot{{Layer: &realm}, {Layer: &enclave}}}
}

// An Enclave adds sensitive paths and cannot take the Realm's away.
func TestSensitivePathsAreTheUnionOfEveryLevel(t *testing.T) {
	got, err := settingsStack(time.Now().Add(time.Hour)).SensitivePaths(time.Now())
	if err != nil || !slices.Equal(got, []string{"ci/", "ledger/", "secrets/"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestPromptCaptureComesFromTheRealm(t *testing.T) {
	if got := settingsStack(time.Now().Add(time.Hour)).PromptCapture(time.Now()); got != "off" {
		t.Fatalf("%q", got)
	}
}

// Settings from a layer that cannot be trusted are not used: the paths are unknown, not empty.
func TestAnUnprovenStackHasNoSettings(t *testing.T) {
	for name, st := range map[string]Stack{
		"expired": settingsStack(time.Now().Add(-time.Minute)),
		"missing": {Chain: []Slot{{Problem: "missing"}}},
		"empty":   {},
	} {
		if paths, err := st.SensitivePaths(time.Now()); err == nil {
			t.Errorf("%s: %v with no error", name, paths)
		}
		if got := st.PromptCapture(time.Now()); got != "" {
			t.Errorf("%s: prompt capture %q", name, got)
		}
	}
}
