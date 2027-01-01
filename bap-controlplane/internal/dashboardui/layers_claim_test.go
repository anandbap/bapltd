package dashboardui

import (
	"io/fs"
	"strings"
	"testing"
)

// The console must not credit a layer from the words in a command, or add layers nobody reported.
func TestTheConsoleCreditsOnlyReportedLayers(t *testing.T) {
	for _, name := range []string{"v4.html", "sessions.js", "defense-live.js"} {
		page, err := fs.ReadFile(AssetsFS(), name)
		if err != nil {
			t.Fatal(err)
		}
		for _, claim := range []string{"corrobSet['L", "[ACTIVE]", "reporting_layer || 'hook'", "reportingLayer || 'broker'"} {
			if strings.Contains(string(page), claim) {
				t.Errorf("%s assumes a layer: %s", name, claim)
			}
		}
	}
}
