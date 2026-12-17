package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAttestationIsSavedAndRead(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	if _, ok := LastAttestation(log); ok {
		t.Fatal("nothing has been received yet")
	}
	want := Attestation{Decision: "rejected", Reason: "binary hash mismatch", BinaryHash: "abc", CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	if err := SaveAttestation(log, want); err != nil {
		t.Fatal(err)
	}
	got, ok := LastAttestation(log)
	if !ok || got != want {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
}

func TestACorruptOrEmptyAttestationFileIsNotAVerdict(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, body := range []string{"not json", `{}`, `{"decision":""}`} {
		if err := os.WriteFile(attestationPath(log), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := LastAttestation(log); ok {
			t.Fatalf("%q must not count as a verdict", body)
		}
	}
}

// The check-in carries the hash of the daemon's own binary, and the hash is worked out once.
func TestTheManifestCarriesTheDaemonsOwnHash(t *testing.T) {
	calls := 0
	SetBinaryHashProvider(func() string { calls++; return "daemon-hash" })
	defer SetBinaryHashProvider(nil)

	log := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := 0; i < 3; i++ {
		m, err := BuildManifest(log, "1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		if m.BinaryHash != "daemon-hash" {
			t.Fatalf("the manifest must carry the daemon's hash: %+v", m)
		}
	}
	if calls != 1 {
		t.Fatalf("the running image does not change, so it is hashed once; hashed %d times", calls)
	}
}

// A workstation with no provider (a CLI process, not the daemon) states no hash, so nothing is judged.
func TestNoProviderMeansNoHash(t *testing.T) {
	SetBinaryHashProvider(nil)
	m, err := BuildManifest(filepath.Join(t.TempDir(), "audit.jsonl"), "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if m.BinaryHash != "" {
		t.Fatalf("%+v", m)
	}
}

func TestAttestationAge(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	if d := (Attestation{CheckedAt: now.Add(-90 * time.Second).Format(time.RFC3339)}).Age(now); d != 90*time.Second {
		t.Fatalf("age %v", d)
	}
	for _, bad := range []string{"", "yesterday", now.Add(time.Hour).Format(time.RFC3339)} {
		if d := (Attestation{CheckedAt: bad}).Age(now); d != 0 {
			t.Fatalf("%q must give no age, got %v", bad, d)
		}
	}
}
