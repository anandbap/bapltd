package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hookRecord runs the real hook against a stand-in bapedge and returns the audit record it spooled.
func hookRecord(t *testing.T, payload, verdict string) map[string]any {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	log := filepath.Join(root, "args.log")
	hook := exec.Command(self)
	hook.Dir = root
	hook.Stdin = strings.NewReader(payload)
	hook.Env = append(os.Environ(), "BAP_TEST_RUN_HOOK=1", "BAP_EDGE_BIN="+self, "BAP_STATE_DIR="+root,
		"BAP_ZSP=enforce", "BAP_FAKE_BAPEDGE_LOG="+log, "BAP_FAKE_BAPEDGE_VERDICT="+verdict,
		"BAP_FAKE_BAPEDGE_SENSITIVE=no")
	out, _ := hook.Output() // a refusal may exit non-zero; the record is what counts
	if _, err := os.Stat(log); err != nil {
		t.Fatalf("the hook never asked bapedge: %s", out)
	}
	files, err := filepath.Glob(filepath.Join(root, "hook-evidence", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("want one spooled record, got %v %v: %s", files, err, out)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	return record
}

func TestHookRecordKeepsTheLayerDecision(t *testing.T) {
	for name, c := range map[string]struct{ verdict, level string }{
		"allowed": {`{"allowed":true,"layer_decision":{"level":"allow","control":"inspect","source":"realm"}}`, "allow"},
		"refused": {`{"allowed":false,"reason":"needs approval","layer_decision":{"level":"typed","control":"inspect","source":"enclave"}}`, "typed"},
	} {
		t.Run(name, func(t *testing.T) {
			record := hookRecord(t, preToolUse("Read", `{"file_path":"notes.txt"}`), c.verdict)
			d, _ := record["layer_decision"].(map[string]any)
			if d == nil || d["level"] != c.level || d["control"] != "inspect" {
				t.Fatalf("record = %v", record)
			}
		})
	}
}
