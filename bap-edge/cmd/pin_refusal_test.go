package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"bap-edge/internal/pinning"
)

func enrolledPinFixture(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("BAP_STATE_DIR", dir)
	fixture := filepath.Join(dir, "fake-enrollment.json")
	t.Setenv("BAP_CREDENTIALS", fixture)
	if err := os.WriteFile(fixture, []byte(`{"server_url":"https://example.invalid","instance_id":"test","session_token":"fake"}`), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestPinningRefusesMissingManifestWhenEnrolled(t *testing.T) {
	enrolledPinFixture(t)
	for _, body := range []string{"missing", "{}", "{", ""} {
		if body != "missing" {
			if err := os.WriteFile(pinning.DefaultManifestPath(), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := checkContentPinning(&execContext{source: "codex"}, ""); err == nil {
			t.Errorf("accepted missing or invalid manifest %q", body)
		}
	}
}

func TestPinningAllowsEnrolmentBaseline(t *testing.T) {
	enrolledPinFixture(t)
	if err := ensurePinBaseline(); err != nil {
		t.Fatal(err)
	}
	if _, err := checkContentPinning(&execContext{source: "codex"}, ""); err != nil {
		t.Fatalf("enrolled machine with a recorded baseline was refused: %v", err)
	}
	if err := os.Remove(pinning.DefaultManifestPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := checkContentPinning(&execContext{source: "codex"}, ""); err == nil {
		t.Fatal("accepted a removed baseline")
	}
}

func TestPinScanWithNothingToPinRecordsBaseline(t *testing.T) {
	enrolledPinFixture(t)
	if err := runPinScan([]string{"--dir", t.TempDir()}, pinning.DefaultManifestPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := checkContentPinning(&execContext{source: "codex"}, ""); err != nil {
		t.Fatalf("refused after a scan with nothing to pin: %v", err)
	}
}

func TestPinningDoesNotBlockInAuditMode(t *testing.T) {
	enrolledPinFixture(t)
	ec := &execContext{source: "codex", enforcementMode: "audit", requirePins: true}
	if !ec.verifyContentPins("") {
		t.Fatal("audit mode blocked a pin refusal")
	}
}

func TestPinningRefusesOtherAgentsSkill(t *testing.T) {
	enrolledPinFixture(t)
	if err := os.WriteFile("skill.md", []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	m := pinning.NewManifest()
	if _, err := m.PinFileWithScope("skill:private", "skill", "skill.md", "developer", "claude", nil); err != nil {
		t.Fatal(err)
	}
	if err := pinning.SaveManifest(m, pinning.DefaultManifestPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := checkContentPinning(&execContext{source: "codex"}, "private"); err == nil {
		t.Fatal("agent B could declare agent A's skill")
	}
}
