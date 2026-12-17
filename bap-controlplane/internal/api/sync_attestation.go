package api

import (
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/attestation"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/syncstate"
)

// Attestation at check-in (C5). The daemon already checks in every 30 seconds for audit sync. It also
// states the SHA-256 of its own executable; the control plane runs the same verifier it runs at enrollment
// and grant time and answers with the verdict. This makes C5 independent of whether anything asks the
// control plane for a grant.
//
// The verdict is returned to the workstation (so `bapedge status` can show it) and recorded as control-plane
// evidence. Recording is throttled: a verdict that has not changed is recorded at most once an hour, so a
// 30-second check-in does not fill the ledger.

const attestationRecordEvery = time.Hour

// checkInAttestation is the control plane's verdict on the binary a workstation reported.
type checkInAttestation struct {
	Decision   string `json:"decision"` // passed, rejected, or unknown (the control plane could not judge)
	Reason     string `json:"reason,omitempty"`
	BinaryHash string `json:"binary_hash,omitempty"`
	CheckedAt  string `json:"checked_at"`
}

// helloRequest is the workstation's check-in: the sync manifest plus the hash of its own binary.
type helloRequest struct {
	syncstate.Manifest
	BinaryHash string `json:"binary_hash,omitempty"`
}

// helloResponse is the directive plus, when the workstation stated a binary hash, the verdict on it.
type helloResponse struct {
	syncstate.Directive
	Attestation *checkInAttestation `json:"attestation,omitempty"`
}

type recordedAttestation struct {
	decision string
	at       time.Time
}

var attestationRecorded sync.Map // workstation instance ID -> recordedAttestation

// attestCheckIn judges the reported hash. It returns nil when none was reported (an older workstation).
func (s *Server) attestCheckIn(claims *authz.GrantClaims, reported string, now time.Time) *checkInAttestation {
	hash := clipText(strings.ToLower(reported), 128)
	if hash == "" {
		return nil
	}
	out := &checkInAttestation{BinaryHash: hash, CheckedAt: now.Format(time.RFC3339)}
	if s.registry == nil || claims == nil || claims.AgentID == "" {
		out.Decision, out.Reason = "unknown", "this workstation is not in the agent registry, so there is nothing to compare the binary with"
		return out
	}
	agent, err := s.registry.Get(claims.AgentID)
	if err != nil || agent == nil {
		out.Decision, out.Reason = "unknown", "this workstation is not in the agent registry, so there is nothing to compare the binary with"
		return out
	}
	verification := attestation.VerifyBinaryImage(agent, hash)
	out.Decision = "passed"
	if verification != nil {
		out.Decision, out.Reason = "rejected", clipText(verification.Error(), 300)
	}
	key := claims.InstanceID
	if prev, ok := attestationRecorded.Load(key); !ok || prev.(recordedAttestation).decision != out.Decision || now.Sub(prev.(recordedAttestation).at) >= attestationRecordEvery {
		s.recordImageAttestation(agent, "", verification)
		attestationRecorded.Store(key, recordedAttestation{decision: out.Decision, at: now})
	}
	return out
}
