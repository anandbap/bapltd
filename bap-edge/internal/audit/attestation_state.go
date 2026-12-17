package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// C5, control-plane attestation, as this workstation received it. The control plane judges the hash of
// the daemon's executable at each check-in and answers; the answer is kept beside the ledger so `status`
// can show it. It is a local copy of the control plane's verdict, not evidence the workstation produced:
// the control plane keeps its own record, and it refuses layer-5 evidence uploaded by a workstation.

// Attestation is the control plane's verdict on this workstation's binary.
type Attestation struct {
	Decision   string `json:"decision"` // passed, rejected, or unknown
	Reason     string `json:"reason,omitempty"`
	BinaryHash string `json:"binary_hash,omitempty"`
	CheckedAt  string `json:"checked_at"`
}

const attestationFile = "last-attestation.json"

var (
	binaryHashMu       sync.Mutex
	binaryHashProvider func() string
	binaryHashValue    string
	binaryHashDone     bool
)

// SetBinaryHashProvider says how to hash this daemon's own executable. It is called once; the hash is
// kept for the life of the process, since the running image does not change.
func SetBinaryHashProvider(f func() string) {
	binaryHashMu.Lock()
	defer binaryHashMu.Unlock()
	binaryHashProvider, binaryHashValue, binaryHashDone = f, "", false
}

func ownBinaryHash() string {
	binaryHashMu.Lock()
	defer binaryHashMu.Unlock()
	if !binaryHashDone && binaryHashProvider != nil {
		binaryHashValue, binaryHashDone = binaryHashProvider(), true
	}
	return binaryHashValue
}

func attestationPath(logPath string) string {
	if logPath == "" {
		logPath = DefaultLogPath()
	}
	return filepath.Join(filepath.Dir(logPath), attestationFile)
}

// SaveAttestation keeps the latest verdict.
func SaveAttestation(logPath string, a Attestation) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return os.WriteFile(attestationPath(logPath), raw, 0o600)
}

// LastAttestation returns the latest verdict, and whether one has ever been received.
func LastAttestation(logPath string) (Attestation, bool) {
	raw, err := os.ReadFile(attestationPath(logPath))
	if err != nil {
		return Attestation{}, false
	}
	var a Attestation
	if json.Unmarshal(raw, &a) != nil || a.Decision == "" {
		return Attestation{}, false
	}
	return a, true
}

// CheckInResult says what the last check-in achieved, so a missing verdict can be explained instead of
// guessed at. Outcome is one of: answered (a verdict arrived), no_verdict (the control plane answered
// without one), failed (the call did not succeed), not_attempted (nothing to call).
type CheckInResult struct {
	At      string `json:"at"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

const checkInFile = "last-checkin.json"

func saveCheckIn(logPath, outcome, detail string) {
	if logPath == "" {
		logPath = DefaultLogPath()
	}
	if len(detail) > 300 {
		detail = detail[:300]
	}
	raw, err := json.Marshal(CheckInResult{At: time.Now().UTC().Format(time.RFC3339), Outcome: outcome, Detail: detail})
	if err == nil {
		_ = os.WriteFile(filepath.Join(filepath.Dir(logPath), checkInFile), raw, 0o600)
	}
}

// NoteCheckInSkipped records that the daemon did not try, and why.
func NoteCheckInSkipped(reason string) { saveCheckIn("", "not_attempted", reason) }

// LastCheckIn returns what the last check-in achieved, and whether any has been attempted.
func LastCheckIn(logPath string) (CheckInResult, bool) {
	if logPath == "" {
		logPath = DefaultLogPath()
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(logPath), checkInFile))
	if err != nil {
		return CheckInResult{}, false
	}
	var r CheckInResult
	if json.Unmarshal(raw, &r) != nil || r.Outcome == "" {
		return CheckInResult{}, false
	}
	return r, true
}

// Age is how long ago the control plane gave this verdict, or 0 when the time cannot be read.
func (a Attestation) Age(now time.Time) time.Duration {
	t, err := time.Parse(time.RFC3339, a.CheckedAt)
	if err != nil || t.After(now) {
		return 0
	}
	return now.Sub(t)
}
