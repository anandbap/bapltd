package cmd

import (
	"slices"
	"testing"
	"time"

	"bap-layers"
)

// Sensitive paths and prompt capture come from the Realm and Enclave layers.
func TestLayerSettingsDecide(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	realm := layers.Baseline("r")
	realm.Version, realm.ExpiresAt = 1, expires
	realm.SensitivePaths, realm.PromptCapture = []string{"ci/"}, PromptCaptureOff
	enclave := layers.Layer{Node: "e", Kind: layers.KindEnclave, Parent: "r", Version: 1, ExpiresAt: expires, SensitivePaths: []string{"ledger/"}}
	st := layers.Stack{Chain: []layers.Slot{{Layer: &realm}, {Layer: &enclave}}}

	paths, err := sensitivePathsFrom(st)
	if err != nil || !slices.Equal(paths, []string{"ci/", "ledger/"}) {
		t.Errorf("paths: %v %v", paths, err)
	}
	if got := promptCaptureFrom(st); got != PromptCaptureOff {
		t.Errorf("prompt capture: %q", got)
	}
	broken := layers.Stack{Chain: []layers.Slot{{Problem: "unsigned"}}}
	if _, err := sensitivePathsFrom(broken); err == nil {
		t.Error("unproven layers must leave the sensitive paths unknown")
	}
	if got := promptCaptureFrom(broken); got != PromptCaptureRequired {
		t.Errorf("unproven layers must keep capture required, got %q", got)
	}
}
