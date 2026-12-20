package authz

import (
	"encoding/json"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func TestInstanceGrantNamesTheInstanceNotTheWorkstation(t *testing.T) {
	const host = "spiffe://bap.test/app/a/instance/ws"
	const child = "spiffe://bap.test/host/ws/agent/orders-agent/i-1"
	tm := NewTokenMinter("test-secret-0123456789abcdef", time.Minute)
	for _, email := range []string{"", "alice@corp.test"} {
		agent := &types.RegisteredAgent{AgentID: "a1", SPIFFEID: host, AppID: "a", UserEmail: email, PermittedScopes: []string{"*"}}
		token, _, _, err := tm.MintGrant(agent, "", nil, "", "GET", "/orders/1", nil, "", "", ForInstance(child, "", "process"))
		if err != nil {
			t.Fatal(err)
		}
		j, err := jose.Parse(token)
		if err != nil {
			t.Fatal(err)
		}
		var w jose.GrantToken
		if err := json.Unmarshal(j.Payload, &w); err != nil {
			t.Fatal(err)
		}
		if w.Agent() != child || w.BAP.Host != host {
			t.Fatalf("email %q: token agent %q host %q", email, w.Agent(), w.BAP.Host)
		}
		claims, err := tm.Verify(token)
		if err != nil {
			t.Fatal(err)
		}
		if claims.Sub != host || claims.Workload() != child || claims.UserEmail != email {
			t.Fatalf("email %q: sub %q workload %q user %q", email, claims.Sub, claims.Workload(), claims.UserEmail)
		}
	}
}
