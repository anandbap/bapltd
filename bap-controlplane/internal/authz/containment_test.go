package authz

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
)

func TestIssuedGrantsSayTheAgentIsNotContained(t *testing.T) {
	tm := NewTokenMinter("containment-test-signing-value", time.Minute)
	agent := &types.RegisteredAgent{AgentID: "agent-containment", AppID: "claude-code", PermittedScopes: []string{"api:read"}}
	token, _, _, err := tm.MintWithDetails(agent, "sha256:test", nil, "sess-containment", "", "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !strings.Contains(string(payload), `"containment":"none"`) {
		t.Fatalf("signed claims: %s %v", payload, err)
	}
	claims, err := tm.Verify(token)
	if err != nil || claims.Containment != types.ContainmentNone {
		t.Fatalf("verified claims: %+v %v", claims, err)
	}
}
