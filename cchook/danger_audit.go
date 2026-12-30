package main

import (
	"os"
	"path/filepath"
)

// A refused danger-zone request is a security-relevant event, so it goes in the session's history
// and not only in the hook log: someone asked to loosen enforcement and was told no.
//
// The hook learns the session id only once it has parsed the payload, which can be after the option
// was evaluated, so a refusal seen early is held until the session is known. One row is written per
// session and option; every later tool call in that session would otherwise repeat it.

type dangerRefusal struct{ id, asked, why string }

var pendingDangerRefusals []dangerRefusal

// queueDangerRefusal records a refusal now if the session is known, otherwise as soon as it is.
func queueDangerRefusal(id, asked, why string) {
	if fileHookEvidence.SessionID == "" {
		pendingDangerRefusals = append(pendingDangerRefusals, dangerRefusal{id, asked, why})
		return
	}
	writeDangerRefusal(id, asked, why)
}

// flushDangerRefusals writes the refusals that were seen before the session was known.
func flushDangerRefusals() {
	if fileHookEvidence.SessionID == "" || len(pendingDangerRefusals) == 0 {
		return
	}
	held := pendingDangerRefusals
	pendingDangerRefusals = nil
	for _, r := range held {
		writeDangerRefusal(r.id, r.asked, r.why)
	}
}

func writeDangerRefusal(id, asked, why string) {
	dir := filepath.Join(hookStateDir(), "danger-noted")
	if err := os.MkdirAll(dir, 0700); err == nil {
		marker := filepath.Join(dir, hookHeartbeatName(fileHookEvidence.SessionID)+"__"+hookHeartbeatName(id))
		f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return // already recorded for this session
		}
		_ = f.Close()
	}
	saved := fileHookEvidence
	fileHookEvidence.Tool, fileHookEvidence.Path, fileHookEvidence.InputDetails = "danger-zone", "", ""
	fileHookEvidence.LayerDecision = nil
	fileHookEvidence.Command = "danger-zone: " + asked
	_ = spoolFileHookDecision("deny", "DANGER ZONE: "+asked+" was refused ("+id+" is off): "+why)
	fileHookEvidence = saved
}
