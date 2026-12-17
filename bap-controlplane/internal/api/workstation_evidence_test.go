package api

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"bap-controlplane/internal/audit"
)

// The shape the workstation uploads (bap-edge uploadRecord): every evidence field must be accepted, not
// dropped as an unknown key.
func TestWorkstationEvidenceFieldsAreAccepted(t *testing.T) {
	body := `{"event_id":"e1","timestamp":"2026-12-17T20:00:00Z","source":"claude-code","executable":"go","full_command":"go test","decision":"allow",
		"error":"exit status 1","lineage":["root","child"],"lineage_tree":"root>child","root_agent_id":"agent-root",
		"requesting_session_id":"sess-req","linked_session_ids":["s1","s2"],"policy_eval_ms":12.5,"pre_exec_ms":3.25,
		"destination_tenant_id":"tenant-a","process_tree":["parent:10","broker:11","child:12"],"parent_pid":10,"process_pid":12,
		"caller_binary":"C:\\bin\\claude.exe","caller_hash":"sha256:abc"}`
	var ev audit.Event
	if err := json.Unmarshal([]byte(body), &ev); err != nil {
		t.Fatal(err)
	}
	boundWorkstationEvidence(&ev)
	if ev.ErrorMessage != "exit status 1" || ev.RootAgentID != "agent-root" || ev.RequestingSessionID != "sess-req" ||
		ev.CallerBinary != `C:\bin\claude.exe` || ev.CallerHash != "sha256:abc" || ev.DestinationTenantID != "tenant-a" ||
		ev.ParentPID != 10 || ev.ProcessPID != 12 || ev.PolicyEvalMs != 12.5 || ev.PreExecMs != 3.25 || ev.LineageTree != "root>child" {
		t.Fatalf("an evidence field was dropped or altered: %+v", ev)
	}
	if len(ev.Lineage) != 2 || len(ev.LinkedSessionIDs) != 2 || len(ev.ProcessTree) != 3 {
		t.Fatalf("a list was dropped: %+v", ev)
	}
}

// A workstation is not trusted to be polite about size.
func TestWorkstationEvidenceIsBounded(t *testing.T) {
	big := strings.Repeat("x", 5000)
	many := make([]string, 500)
	for i := range many {
		many[i] = big
	}
	ev := audit.Event{
		ErrorMessage: big, LineageTree: big, Lineage: many, RootAgentID: big, RequestingSessionID: big,
		LinkedSessionIDs: many, ProcessTree: many, CallerBinary: big, CallerHash: big,
		ParentPID: -4, ProcessPID: math.MaxInt32 + 10, PolicyEvalMs: math.Inf(1), PreExecMs: -1,
	}
	boundWorkstationEvidence(&ev)
	if len(ev.ErrorMessage) > maxEvidenceText || len(ev.LineageTree) > maxEvidenceText || len(ev.RootAgentID) > maxEvidenceID ||
		len(ev.RequestingSessionID) > maxEvidenceID || len(ev.CallerBinary) > maxEvidencePath || len(ev.CallerHash) > maxEvidenceID {
		t.Fatalf("a text field was not bounded: %d %d %d %d %d %d", len(ev.ErrorMessage), len(ev.LineageTree),
			len(ev.RootAgentID), len(ev.RequestingSessionID), len(ev.CallerBinary), len(ev.CallerHash))
	}
	for name, list := range map[string][]string{"lineage": ev.Lineage, "linked": ev.LinkedSessionIDs, "tree": ev.ProcessTree} {
		if len(list) > maxEvidenceItems {
			t.Errorf("%s has %d entries", name, len(list))
		}
		for _, v := range list {
			if len(v) > maxEvidenceItem {
				t.Errorf("%s entry has %d bytes", name, len(v))
			}
		}
	}
	if ev.ParentPID != 0 || ev.ProcessPID != 0 || ev.PolicyEvalMs != 0 || ev.PreExecMs != 0 {
		t.Fatalf("nonsense numbers must be zeroed: %+v", ev)
	}
}

// The ledger chain must not depend on evidence the workstation merely reports.
func TestWorkstationEvidenceDoesNotChangeTheHash(t *testing.T) {
	plain := audit.Event{EventID: "e1", Timestamp: "2026-12-17T20:00:00Z", Source: "s", FullCommand: "go test", Decision: "allow"}
	rich := plain
	rich.CallerBinary, rich.ProcessTree, rich.ErrorMessage = "x", []string{"a"}, "boom"
	store := audit.NewStore()
	a, err := store.IngestAccepted([]audit.Event{plain})
	if err != nil || len(a) != 1 {
		t.Fatalf("%v %d", err, len(a))
	}
	store2 := audit.NewStore()
	b, err := store2.IngestAccepted([]audit.Event{rich})
	if err != nil || len(b) != 1 {
		t.Fatalf("%v %d", err, len(b))
	}
	if a[0].EventHash != b[0].EventHash {
		t.Fatalf("evidence changed the chain hash: %s vs %s", a[0].EventHash, b[0].EventHash)
	}
	if ok, err := store2.VerifyAppend(); !ok || err != nil {
		t.Fatalf("chain no longer verifies: %v", err)
	}
	if b[0].CallerBinary != "x" {
		t.Fatal("the evidence was not stored")
	}
}
