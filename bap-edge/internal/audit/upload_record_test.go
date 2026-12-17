package audit

import (
	"reflect"
	"strings"
	"testing"
)

// Ledger fields that are deliberately not sent to the control plane. Each is a decision, with its reason.
// They are the evidence the control plane cannot show today (ticket NEW-31): sending them needs the
// control plane's ingest contract and storage to take them first.
const notInContract = "not part of the control-plane ingest contract yet (NEW-31)"

var keptLocal = map[string]string{
	"error":                 notInContract,
	"lineage":               notInContract,
	"lineage_tree":          notInContract,
	"root_agent_id":         notInContract,
	"requesting_session_id": notInContract,
	"linked_session_ids":    notInContract,
	"policy_eval_ms":        notInContract,
	"pre_exec_ms":           notInContract,
	"destination_tenant_id": notInContract,
	"process_tree":          notInContract,
	"parent_pid":            notInContract,
	"process_pid":           notInContract,
	"caller_binary":         notInContract,
	"caller_hash":           notInContract,
}

func TestUploadRecordCoversEveryLedgerField(t *testing.T) {
	rec := uploadRecord(AuditEntry{})
	typ := reflect.TypeOf(AuditEntry{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		seen[tag] = true
		_, sent := rec[tag]
		_, local := keptLocal[tag]
		switch {
		case sent && local:
			t.Errorf("%q is uploaded, so remove it from keptLocal", tag)
		case !sent && !local:
			t.Errorf("ledger field %q (%s) is not uploaded: add it to uploadRecord, or to keptLocal with the reason it stays on the machine", tag, typ.Field(i).Name)
		}
	}
	for tag := range keptLocal {
		if !seen[tag] {
			t.Errorf("keptLocal names %q, which is not a ledger field", tag)
		}
	}
}
