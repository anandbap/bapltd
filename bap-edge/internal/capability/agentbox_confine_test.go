package capability

import (
	"runtime"
	"strings"
	"testing"
)

func TestAgentBoxConfinesTheAgentAndNotTheRelay(t *testing.T) {
	ws := "/work/project"
	if runtime.GOOS == "windows" {
		ws = `C:\work\project`
	}
	b := AgentBox{Profile: New(ws), Self: "/opt/bapedge", IdentitySocket: "/run/id.sock",
		GatewayAddr: "127.0.0.1:8081", GatewaySocket: "/tmp/run/gw.sock", Confine: true}
	args, err := b.BwrapArgs([]string{"python3", "agent.py"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	relay := strings.Index(joined, BoxEdge+" __shim")
	confine := strings.Index(joined, BoxEdge+" __confine -- python3 agent.py")
	if relay < 0 || confine < relay {
		t.Fatalf("want the relay first and then the confined agent: %s", joined)
	}

	b.Confine = false
	args, err = b.BwrapArgs([]string{"python3", "agent.py"})
	if err != nil || strings.Contains(strings.Join(args, " "), "__confine") {
		t.Fatalf("without --confine nothing should change: %v %v", err, args)
	}
}
