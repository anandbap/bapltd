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

// Age is how long ago the control plane gave this verdict, or 0 when the time cannot be read.
func (a Attestation) Age(now time.Time) time.Duration {
	t, err := time.Parse(time.RFC3339, a.CheckedAt)
	if err != nil || t.After(now) {
		return 0
	}
	return now.Sub(t)
}
