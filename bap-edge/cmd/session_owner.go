package cmd

import (
	"encoding/json"
	"os"

	"bap-edge/internal/state"
)

// sessionRecord is the part of a stored session marker that decides whether it may be reused.
type sessionRecord struct {
	SessionID string `json:"session_id"`
	PID       int    `json:"pid"`
	AppID     string `json:"app_id"`
	Birth     string `json:"process_birth"`
}

// ownerAlive reports whether the process that registered the session is still running. The operating
// system reuses process IDs, so the start time must match too, and a record without one does not count.
func (r sessionRecord) ownerAlive() bool {
	return r.SessionID != "" && r.PID > 0 && r.Birth != "" &&
		isProcessAlive(r.PID) && processBirth(r.PID) == r.Birth
}

func readSessionRecord(path string) (sessionRecord, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return sessionRecord{}, false
	}
	var r sessionRecord
	if json.Unmarshal(data, &r) != nil || r.SessionID == "" {
		return sessionRecord{}, false
	}
	return r, true
}

// recordedWorkspaceSession returns the most recently registered session while its owner is running.
// Only the state directory is read: session files in the current folder do not select a session.
func recordedWorkspaceSession() string {
	if r, ok := readSessionRecord(state.WorkspaceSessionPath()); ok && r.ownerAlive() {
		return r.SessionID
	}
	return ""
}
