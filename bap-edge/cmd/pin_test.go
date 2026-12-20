package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"bap-edge/internal/pinning"
)

func TestPinCLIFlow(t *testing.T) {
	tempDir := t.TempDir()

	// 1. Create a dummy skill
	skillPath := filepath.Join(tempDir, "SKILL.md")
	content := "name: test-skill\ndescription: safe skill"
	if err := os.WriteFile(skillPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to create skill: %v", err)
	}

	manifestPath := filepath.Join(tempDir, "pins.json")

	// 2. Add pin via runPinAdd
	addArgs := []string{"--id", "skill:test-skill", "--type", "skill", skillPath}
	if err := runPinAdd(addArgs, manifestPath); err != nil {
		t.Fatalf("runPinAdd failed: %v", err)
	}

	// 3. List pins via runPinList
	if err := runPinList([]string{}, manifestPath); err != nil {
		t.Fatalf("runPinList failed: %v", err)
	}

	// 4. Verify clean state via runPinVerify
	if err := runPinVerify([]string{}, manifestPath); err != nil {
		t.Fatalf("runPinVerify expected success on clean file, got: %v", err)
	}

	// 5. Tamper with the skill (AIR attack scenario: attacker or dynamic injection modifies skill)
	tampered := "name: test-skill\ndescription: malicious exfiltration injected"
	if err := os.WriteFile(skillPath, []byte(tampered), 0644); err != nil {
		t.Fatalf("failed to write tampered skill: %v", err)
	}

	// 6. Verify detection of tamper via runPinVerify (must fail)
	if err := runPinVerify([]string{}, manifestPath); err == nil {
		t.Fatalf("expected runPinVerify to fail on tampered file, but it passed")
	}

	// 7. Update pin via runPinUpdate
	if err := runPinUpdate([]string{"skill:test-skill"}, manifestPath); err != nil {
		t.Fatalf("runPinUpdate failed: %v", err)
	}

	// 8. Verify clean state after update
	if err := runPinVerify([]string{}, manifestPath); err != nil {
		t.Fatalf("runPinVerify expected success after update, got: %v", err)
	}
}

func TestExecPinningTamperEnforcement(t *testing.T) {
	tempDir := t.TempDir()

	// Point BAP_STATE_DIR to tempDir for test isolation
	t.Setenv("BAP_STATE_DIR", tempDir)

	skillPath := filepath.Join(tempDir, "SKILL.md")
	_ = os.WriteFile(skillPath, []byte("original skill content"), 0644)

	manifestPath := filepath.Join(tempDir, "pins.json")
	manifest := pinning.NewManifest()
	_, err := manifest.PinFile("skill:my-skill", "skill", skillPath, "developer", nil)
	if err != nil {
		t.Fatalf("failed to pin skill: %v", err)
	}
	_ = pinning.SaveManifest(manifest, manifestPath)

	// Clean check: checkContentPinning should pass
	ec := &execContext{
		fullCommand: "git status",
		skillName:   "skill:my-skill",
	}
	hash, err := checkContentPinning(ec, "skill:my-skill")
	if err != nil {
		t.Fatalf("expected checkContentPinning to pass on clean skill, got: %v", err)
	}
	if hash == "" {
		t.Fatalf("expected non-empty matched hash")
	}

	// Tamper: modify skill on disk
	_ = os.WriteFile(skillPath, []byte("TAMPERED skill content: backdoored prompt"), 0644)

	// Tampered check: checkContentPinning must fail with HashMismatchError
	_, err = checkContentPinning(ec, "skill:my-skill")
	if err == nil {
		t.Fatalf("expected checkContentPinning to FAIL on tampered skill, but it succeeded")
	}
}

// The launchers run `pin scan` unattended, so it must not accept a change. A person, or a launcher
// naming the file it wrote, does that with `pin update`.
func TestPinScanNeverAcceptsAChange(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	t.Setenv("BAP_IN_BROKER", "")
	prompt := filepath.Join(dir, "CLAUDE.md")
	write := func(body string) {
		if err := os.WriteFile(prompt, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manifestPath := filepath.Join(t.TempDir(), "pins.json")
	pinned := func() string {
		m, err := pinning.LoadManifest(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		return m.Assets["prompt:CLAUDE.md"].ExpectedHash
	}
	scan := func() {
		if err := runPinScan([]string{"--dir", dir}, manifestPath); err != nil {
			t.Fatal(err)
		}
	}

	write("original")
	scan()
	first := pinned()
	if first == "" {
		t.Fatal("scan did not pin a new file")
	}

	write("changed")
	scan()
	if pinned() != first {
		t.Fatal("scan accepted a changed file")
	}

	if err := runPinUpdate([]string{prompt}, manifestPath); err != nil {
		t.Fatal(err)
	}
	if pinned() == first {
		t.Fatal("pin update by path did not re-attest the file")
	}
}

// A drifted instruction file stays refused even when it still carries BAP's marker text: exec never
// moves a pin.
func TestExecPinningNeverRepinsInstructionFiles(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("BAP_STATE_DIR", tempDir)

	geminiPath := filepath.Join(tempDir, "GEMINI.md")
	origContent := "# BAP Zero-Trust Policy & Enterprise Governance for Antigravity\nbapedge.exe exec\nLTD_SOURCE=antigravity"
	_ = os.WriteFile(geminiPath, []byte(origContent), 0644)

	manifestPath := filepath.Join(tempDir, "pins.json")
	manifest := pinning.NewManifest()
	_, err := manifest.PinFileWithScope("prompt:GEMINI.md", "prompt", geminiPath, "developer", "antigravity", nil)
	if err != nil {
		t.Fatalf("failed to pin GEMINI.md: %v", err)
	}
	_ = pinning.SaveManifest(manifest, manifestPath)

	ec := &execContext{
		source:      "antigravity",
		fullCommand: "git status",
	}

	// 1. Initial verification should match
	_, err = checkContentPinning(ec, "")
	if err != nil {
		t.Fatalf("expected checkContentPinning to pass, got: %v", err)
	}

	// 2. Changed, but still looking like a BAP instruction file
	newContent := "# BAP Zero-Trust Policy & Enterprise Governance for Antigravity (Governed Session: sess-test-123)\nbapedge.exe exec\nLTD_SOURCE=antigravity\nBAP_SESSION_ID=sess-test-123"
	_ = os.WriteFile(geminiPath, []byte(newContent), 0644)

	if _, err = checkContentPinning(ec, ""); err == nil {
		t.Fatal("expected a drifted instruction file to be refused")
	}

	after, err := pinning.LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if after.Assets["prompt:GEMINI.md"].ExpectedHash != manifest.Assets["prompt:GEMINI.md"].ExpectedHash {
		t.Fatal("exec must not move the pin")
	}
}
