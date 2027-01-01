package cmd

import (
	"fmt"
	"os"
	"sync"
	"time"

	"bap-edge/internal/audit"
)

var dangerRefusalsLogged sync.Map

// auditedDangerGate records a refused attempt to loosen enforcement, so that it does not only scroll
// past on a screen (SEC-10). One record per option and process: the mode is resolved many times.
func auditedDangerGate(gate func(string) (bool, string)) func(string) (bool, string) {
	return func(id string) (bool, string) {
		ok, why := gate(id)
		if ok {
			return ok, why
		}
		// Marked before logging, which may itself resolve the configuration and come back here.
		if _, logged := dangerRefusalsLogged.LoadOrStore(id, true); !logged {
			err := audit.Log(audit.AuditEntry{
				Timestamp:   time.Now().UTC(),
				Source:      "bapedge",
				SessionID:   os.Getenv("BAP_SESSION_ID"),
				ClientPID:   os.Getpid(),
				FullCommand: "danger-zone option " + id,
				Decision:    "deny",
				Reason:      fmt.Sprintf("danger-zone option %s refused: %s", id, why),
			}, "")
			if err != nil {
				fmt.Fprintf(os.Stderr, "[BAP] could not record the refused danger-zone option %s: %v\n", id, err)
			}
		}
		return ok, why
	}
}
