package cmd

import (
	"context"
	"os"
	"sync/atomic"
	"time"

	"bap-edge/internal/attest"
	"bap-edge/internal/audit"
	"bap-edge/pkg/version"
)

// auditSyncInterval is how often a running daemon announces what it holds and asks whether the control
// plane wants a sweep. The ordinary flush (runSpoolWorker) runs every few seconds regardless; this is the
// two-way part: the control plane learns of a backlog, and can demand a sweep.
const auditSyncInterval = 30 * time.Second

// auditSyncStep is one check-in. It returns what was swept (nil when the control plane asked for nothing,
// or this demand was already carried out). handled remembers the last demand carried out and reported, so
// a demand repeated until it is reported is not performed twice.
func auditSyncStep(serverURL, logPath, ver string, handled *string) *audit.SweepReport {
	d, err := audit.CheckIn(serverURL, logPath, ver)
	if err != nil || d.Action != audit.ActionSweep {
		return nil
	}
	if d.DemandID != "" && d.DemandID == *handled {
		return nil
	}
	rep := audit.Sweep(serverURL, logPath, d)
	// Only a delivered report lets the control plane clear a demand; if it was not delivered, the demand
	// comes again at the next check-in and is performed again, which is harmless: nothing is left to send.
	if audit.ReportSweep(serverURL, rep) == nil {
		*handled = d.DemandID
	}
	return &rep
}

func (s *DaemonServer) runAuditSyncWorker(ctx context.Context) {
	// First check-in soon after the daemon starts or the workstation reconnects, then on a steady beat.
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	handled := ""
	// The control plane judges this daemon's own binary at each check-in (C5). The hash is the one
	// enrollment recorded: SHA-256 of the running executable.
	audit.SetBinaryHashProvider(func() string {
		exe, err := os.Executable()
		if err != nil {
			return ""
		}
		h, err := attest.ComputeFileSHA256(exe)
		if err != nil {
			return ""
		}
		return h
	})
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if s.state.ServerURL == "" {
			audit.NoteCheckInSkipped("the daemon has no control plane URL (server_url is empty in its state)")
		}
		if s.state.ServerURL != "" {
			if rep := auditSyncStep(s.state.ServerURL, "", version.Version, &handled); rep != nil {
				s.mu.Lock()
				s.lastAuditAttemptAt = time.Now().UTC()
				if rep.Sent > 0 {
					s.lastAuditUploadAt = s.lastAuditAttemptAt
					s.lastAuditResult = "acknowledged"
					atomic.AddInt64(&s.transSuccess, int64(rep.Sent))
				}
				if len(rep.Errors) > 0 {
					s.lastAuditResult = "retained_for_retry"
					atomic.AddInt64(&s.transFailed, 1)
				}
				s.mu.Unlock()
			}
		}
		timer.Reset(auditSyncInterval)
	}
}
