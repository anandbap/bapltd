package capability

import (
	"strings"
	"testing"
)

func TestAgentBoxHasNoNetworkAndOnlyTheGivenSockets(t *testing.T) {
	t.Setenv("BAP_TEST_API_TOKEN", "hunter2")
	p := New("/work/project")
	p.EnvAllow = append(p.EnvAllow, "BAP_TEST_UNLISTED")
	b := AgentBox{Profile: p, Self: "/opt/bapedge", IdentitySocket: "/tmp/id/identity.sock",
		GatewayAddr: "127.0.0.1:8081", GatewaySocket: "/tmp/run/gateway.sock"}
	args, err := b.BwrapArgs([]string{"python3", "agent.py"})
	if err != nil {
		t.Fatal(err)
	}
	got := " " + strings.Join(args, " ") + " "
	for _, want := range []string{
		" --unshare-all ", " --die-with-parent ",
		" --bind /work/project /work/project ",
		" --bind /tmp/id/identity.sock " + BoxIdentitySocket + " ",
		" --bind /tmp/run/gateway.sock " + BoxGatewaySocket + " ",
		" -- " + BoxEdge + " __shim --forward 127.0.0.1:8081=" + BoxGatewaySocket + " -- python3 agent.py ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, never := range []string{"--share-net", "hunter2", BoxEgressSocket, "/etc/resolv.conf", " --bind / ", " --ro-bind / "} {
		if strings.Contains(got, never) {
			t.Errorf("must not contain %q:\n%s", never, got)
		}
	}
}

func TestAgentBoxWithoutServicesRunsTheCommandDirectly(t *testing.T) {
	b := AgentBox{Profile: New("/work/project"), Self: "/opt/bapedge", IdentitySocket: "/tmp/id.sock"}
	args, err := b.BwrapArgs([]string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(args, " "); !strings.HasSuffix(got, " -- true") || strings.Contains(got, "__shim") {
		t.Errorf("unexpected arguments: %s", got)
	}
}

func TestAgentBoxRefusesAProfileThatExposesCredentials(t *testing.T) {
	p := New("/work/project")
	p.ReadOnly = []string{"/home/dev/.ssh"}
	b := AgentBox{Profile: p, Self: "/opt/bapedge", IdentitySocket: "/tmp/id.sock"}
	if _, err := b.BwrapArgs([]string{"true"}); err == nil {
		t.Fatal("a read path inside a credential folder must be refused")
	}
}
