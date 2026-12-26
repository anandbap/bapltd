package identityd

import (
	"slices"
	"strings"
	"testing"
)

func TestAnAgentInheritsOnlyTheListAndTheNamesAskedFor(t *testing.T) {
	environ := []string{"PATH=/bin", "LC_ALL=C", "NODE_OPTIONS=--require x", "API_KEY=secret", "JAVA_HOME=/j", "BAP_PASS_ENV=API_KEY"}
	kept, dropped, err := AgentEnv(environ, []string{"API_KEY"})
	if err != nil || !slices.Equal(kept, []string{"PATH=/bin", "LC_ALL=C", "API_KEY=secret"}) || !slices.Equal(dropped, []string{"JAVA_HOME", "NODE_OPTIONS"}) {
		t.Fatalf("kept %v, dropped %v, %v", kept, dropped, err)
	}
	if _, _, err := AgentEnv(environ, []string{"NODE_OPTIONS"}); err == nil {
		t.Fatal("a code-loading variable was passed on request")
	}
}

func TestTheServiceRefusesCodeLoadingVariablesAndReportsTheRest(t *testing.T) {
	for _, name := range []string{"NODE_OPTIONS", "PYTHONPATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "COR_PROFILER"} {
		if _, err := checkEnv([]string{name + "=x"}, "/usr/bin/node"); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := checkEnv([]string{"PSMODULEPATH=x"}, "/usr/bin/pwsh"); err == nil {
		t.Error("PowerShell took an inherited module path")
	}
	names, err := checkEnv([]string{"PATH=/bin", "Z_TOKEN=1", "A_URL=2", "BAP_EVIL=3"}, "/usr/bin/node")
	if err != nil || !slices.Equal(names, []string{"A_URL", "BAP_EVIL", "Z_TOKEN"}) {
		t.Fatalf("%v %v", names, err)
	}
}
