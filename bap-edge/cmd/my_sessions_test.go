package cmd

import (
	"strings"
	"testing"

	"bap-edge/internal/identityd"
)

func TestMySessionsNeedsTheIdentityService(t *testing.T) {
	t.Setenv(identityd.AddrEnv, "127.0.0.1:1") // nothing listens here
	opened := ""
	old := openBrowser
	openBrowser = func(address string) { opened = address }
	defer func() { openBrowser = old }()

	err := RunMySessions(nil)
	if err == nil || !strings.Contains(err.Error(), "identity service is not running") || opened != "" {
		t.Fatalf("err %v, opened %q", err, opened)
	}
}
