package authz

import (
	"slices"
	"testing"

	"bap-layers"
)

// The three groups policy.cedar used to forbid are controls now, detected from the command itself so
// that the layers decide them.
func TestRestrictedToolsFallUnderTheirControls(t *testing.T) {
	ws := t.TempDir()
	p := mustDefault(t)
	controlsOf := func(command string) (got []string) {
		for _, c := range ResolveZSPCommandChecks(command, "", "", "", "", ws, "bash") {
			if d := decideWith(p, c.Action, c.CanonicalResource); d.Tier == TierDeny {
				got = append(got, d.Layer.Control)
			}
		}
		return got
	}
	for command, control := range map[string]string{
		"curl https://example.com":                                    layers.ControlExfilTools,
		"git status && wget http://x/y":                               layers.ControlExfilTools,
		"ssh user@host ls":                                            layers.ControlExfilTools,
		"cmd /c certutil -urlcache -f http://x/a.exe a.exe":           layers.ControlExfilTools,
		`python -c "import urllib.request"`:                           layers.ControlExfilTools,
		"Invoke-WebRequest https://example.com":                       layers.ControlExfilTools,
		"msiexec /i tool.msi":                                         layers.ControlInstallers,
		"./vendor/setup.exe /S":                                       layers.ControlInstallers,
		"winget install jq":                                           layers.ControlInstallers,
		"choco install jq":                                            layers.ControlInstallers,
		"npm install --registry https://registry.npmjs.org left-pad":  layers.ControlPublicRegistry,
		"pip install --index-url http://pypi.org/simple requests":     layers.ControlPublicRegistry,
		"mvn -Dmaven.repo.remote=https://repo1.maven.org/maven2 test": layers.ControlPublicRegistry,
	} {
		if got := controlsOf(command); !slices.Contains(got, control) {
			t.Errorf("%q: denied by %v, want %s", command, got, control)
		}
	}
	for _, command := range []string{
		"git status", "go test ./...", "cat install.md", "grep curl README.md",
		"npm install --registry https://nexus.corp.example/npm left-pad",
		"Invoke-RestMethod http://localhost:11434/api/tags",
	} {
		for _, control := range controlsOf(command) {
			if control == layers.ControlExfilTools || control == layers.ControlInstallers || control == layers.ControlPublicRegistry {
				t.Errorf("%q must not fall under %s", command, control)
			}
		}
	}
}
