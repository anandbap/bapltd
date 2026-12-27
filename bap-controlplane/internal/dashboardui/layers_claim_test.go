package dashboardui

import (
	"io/fs"
	"strings"
	"testing"
)

// The dashboard must not credit a layer from the words in a command, or add layers nobody reported.
func TestV3CreditsOnlyReportedLayers(t *testing.T) {
	page, err := fs.ReadFile(AssetsFS(), "v3.html")
	if err != nil {
		t.Fatal(err)
	}
	v3 := string(page)
	if !strings.Contains(v3, "function resolveDefenseLayer(layerStr) {") {
		t.Error("resolveDefenseLayer must take only the reported layer")
	}
	for _, claim := range []string{"corrobSet['L", "[ACTIVE]", "reporting_layer || 'hook'", "reportingLayer || 'broker'"} {
		if strings.Contains(v3, claim) {
			t.Errorf("v3 assumes a layer: %s", claim)
		}
	}
}
