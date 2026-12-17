package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

type helloReply struct {
	Action      string              `json:"action"`
	Attestation *checkInAttestation `json:"attestation"`
}

func helloWith(t *testing.T, s *Server, token string, body map[string]any) helloReply {
	t.Helper()
	w := call(s, http.MethodPost, "/api/v1/audit/sync/hello", body, map[string]string{"Authorization": "Bearer " + token})
	if w.Code != 200 {
		t.Fatalf("hello: %d %s", w.Code, w.Body.String())
	}
	var out helloReply
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// An enrolled workstation states the hash of its binary at check-in and is told whether the control plane
// accepts it. The enrolled fixture is a production profile that allows exactly "good-hash".
func TestCheckInJudgesTheReportedBinary(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "attest-a", "asset-attest-a")

	good := helloWith(t, s, token, map[string]any{"unsent": 0, "binary_hash": "good-hash"})
	if good.Attestation == nil || good.Attestation.Decision != "passed" {
		t.Fatalf("the enrolled binary must pass: %+v", good.Attestation)
	}
	bad := helloWith(t, s, token, map[string]any{"unsent": 0, "binary_hash": "someone-elses-build"})
	if bad.Attestation == nil || bad.Attestation.Decision != "rejected" || bad.Attestation.Reason == "" {
		t.Fatalf("a binary the profile does not allow must be rejected, with a reason: %+v", bad.Attestation)
	}
}

// An older workstation sends no hash. It must keep working, and must not be reported as attested.
func TestCheckInWithoutAHashHasNoVerdict(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "attest-b", "asset-attest-b")
	if got := helloWith(t, s, token, map[string]any{"unsent": 0}); got.Attestation != nil {
		t.Fatalf("no hash was stated, so there is nothing to judge: %+v", got.Attestation)
	}
}

// A 30-second check-in must not write a ledger event every time: an unchanged verdict is recorded once an
// hour, a changed one at once.
func TestCheckInAttestationEvidenceIsThrottled(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "attest-c", "asset-attest-c")
	attestationRecorded.Range(func(k, _ any) bool { attestationRecorded.Delete(k); return true })

	helloWith(t, s, token, map[string]any{"binary_hash": "good-hash"})
	var key any
	var first recordedAttestation
	attestationRecorded.Range(func(k, v any) bool { key, first = k, v.(recordedAttestation); return false })
	if key == nil {
		t.Fatal("the first verdict must be recorded")
	}
	time.Sleep(5 * time.Millisecond)
	helloWith(t, s, token, map[string]any{"binary_hash": "good-hash"})
	v, _ := attestationRecorded.Load(key)
	if !v.(recordedAttestation).at.Equal(first.at) {
		t.Fatal("an unchanged verdict was recorded again within the hour")
	}
	helloWith(t, s, token, map[string]any{"binary_hash": "different-build"})
	v, _ = attestationRecorded.Load(key)
	if v.(recordedAttestation).decision != "rejected" || !v.(recordedAttestation).at.After(first.at) {
		t.Fatal("a changed verdict must be recorded at once")
	}
}
