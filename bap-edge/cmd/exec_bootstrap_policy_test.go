package cmd

import (
	"testing"

	"bap-edge/internal/config"
)

func TestOfflineEnrolledMachineKeepsSignedRules(t *testing.T) {
	online := config.BootstrapResult{PolicyPath: "p", PolicyDigest: "d"}
	offline := config.BootstrapResult{PolicyPath: "p", PolicyDigest: "d", DegradedMode: true}
	override := config.BootstrapResult{PolicyPath: "p", DegradedMode: true}
	for name, c := range map[string]struct {
		boot    config.BootstrapResult
		managed bool
		want    bool
	}{
		"online":             {online, true, true},
		"offline enrolled":   {offline, true, true},
		"offline unenrolled": {offline, false, false},
		"developer override": {override, true, false},
		"no policy":          {config.BootstrapResult{}, true, false},
	} {
		if got := useBootstrapPolicy(c.boot, c.managed); got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}
