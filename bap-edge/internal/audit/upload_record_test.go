package audit

import (
	"reflect"
	"strings"
	"testing"
)

// Ledger fields that are deliberately not sent to the control plane. Each is a decision, with its reason.
// It is empty since NEW-31: the control plane now accepts and stores the workstation evidence fields. A new
// ledger field must be uploaded, or listed here with the reason it stays on the machine.
var keptLocal = map[string]string{}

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
