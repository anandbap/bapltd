package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
)

// backendHits counts the requests that reached the -fake-backend stub.
var backendHits atomic.Int64

// effectChecks spends one grant and then makes three calls that must be refused. It reads what the
// audit trail kept of that grant and, when this process serves the backend, that no refused call
// reached it.
func effectChecks(ws workstation, a agent, stub bool) []check {
	audit := check{Name: "The audit trail holds the use and the refusal of a spent grant"}
	token, err := ws.grant(a, 1)
	if err != nil {
		audit.Detail = err.Error()
		return []check{audit}
	}
	start := backendHits.Load()
	used, _, _ := use(a, token, "")
	afterUse := backendHits.Load()
	spent, _, _ := use(a, token, "")
	stolen, _, _ := use(a, token, newKey().proof("GET", gw+path, token))
	bare, _, _ := send("GET", gw+path, nil, "")
	moved := backendHits.Load() - afterUse

	var claims struct {
		ID       string `json:"jti"`
		Instance string `json:"instance"` // the agent instance; instance_id is the workstation
	}
	if parts := strings.Split(token, "."); len(parts) == 3 {
		raw, _ := b64.DecodeString(parts[1])
		_ = json.Unmarshal(raw, &claims)
	}
	var trail struct {
		Events []struct {
			Source   string `json:"source"`
			Grant    string `json:"grant_id"`
			Instance string `json:"spiffe_id"`
			Decision string `json:"decision"`
		} `json:"events"`
	}
	st, body, err := send("GET", cp+"/api/v1/audit/events?limit=10000", map[string]string{"X-BAP-Admin-Token": adminToken}, "")
	if err != nil || st != 200 || json.Unmarshal(body, &trail) != nil {
		audit.Detail = fmt.Sprintf("audit events: HTTP %d %v", st, err)
	} else {
		admitted, denied := false, false
		for _, e := range trail.Events {
			if e.Source != "resource_authorization" || claims.ID == "" || e.Grant != claims.ID {
				continue
			}
			admitted = admitted || (e.Decision == "ADMITTED" && claims.Instance != "" && e.Instance == claims.Instance)
			// shortcut: a refusal is recorded without the agent instance; match it too once the server records it
			denied = denied || e.Decision == "DENIED"
		}
		audit.Passed = used == 200 && admitted && denied
		audit.Detail = fmt.Sprintf("grant %s: use recorded with its instance %v, refusal recorded %v (refusals name no instance)", claims.ID, admitted, denied)
	}
	if !stub {
		return []check{audit}
	}
	refused := func(st int) bool { return st == 401 || st == 403 }
	return []check{audit, {"A refused call never reaches the backend",
		afterUse == start+1 && moved == 0 && refused(spent) && refused(stolen) && refused(bare),
		fmt.Sprintf("allowed call reached it %d time(s); spent grant HTTP %d, other key HTTP %d, no grant HTTP %d reached it %d time(s)",
			afterUse-start, spent, stolen, bare, moved)}}
}
