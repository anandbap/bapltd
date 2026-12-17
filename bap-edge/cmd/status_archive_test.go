package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The daemon uploads events within seconds and archives each acknowledged one, wrapped as
// {"epoch","entry"}. Evidence read from the pending ledger alone says "nothing ran" on a busy machine.
func TestCollectEvidenceReadsTheRecoveryArchive(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.jsonl")
	now := time.Now().UTC()
	at := now.Add(-time.Minute).Format(time.RFC3339Nano)
	if err := os.WriteFile(log, nil, 0o600); err != nil { // nothing pending
		t.Fatal(err)
	}
	archive := fmt.Sprintf(`{"epoch":"e1","entry":{"reporting_layer":"broker","timestamp":%q,"session_id":"real-1","decision":"allow","defense_observations":[{"layer":3,"decision":"passed","timestamp":%q},{"layer":2,"decision":"ALLOWED_EXECUTED","timestamp":%q}]}}`+"\n"+
		`{"epoch":"e1","entry":{"reporting_layer":"hook","timestamp":%q,"session_id":"real-1","decision":"deny","defense_observations":[{"layer":1,"decision":"denied","timestamp":%q}]}}`+"\n",
		at, at, at, at, at)
	if err := os.WriteFile(log+".recovery-abc123.jsonl", []byte(archive), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := collectEvidence(log, now)
	if rep.Layers["broker"].Count != 1 || rep.Layers["hook"].Count != 1 || rep.Layers["hook"].Block != 1 {
		t.Errorf("layers from the archive: %+v", rep.Layers)
	}
	for _, c := range []int{1, 2, 3} {
		if rep.Controls[c].Count != 1 {
			t.Errorf("control %d not seen in the archive: %+v", c, rep.Controls)
		}
	}
}

// Each control-plane address the machine has used has its own archive holding its own copy of an event.
func TestCollectEvidenceCountsAnEventOnceAcrossArchives(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.jsonl")
	now := time.Now().UTC()
	at := now.Add(-time.Minute).Format(time.RFC3339Nano)
	line := fmt.Sprintf(`{"epoch":"e","entry":{"event_id":"ev-1","reporting_layer":"broker","timestamp":%q,"session_id":"real-1","decision":"allow","defense_observations":[{"layer":2,"decision":"ALLOWED_EXECUTED","timestamp":%q}]}}`+"\n", at, at)
	for _, name := range []string{".recovery-aaaa.jsonl", ".recovery-bbbb.jsonl"} {
		if err := os.WriteFile(log+name, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rep := collectEvidence(log, now)
	if rep.Layers["broker"].Count != 1 || rep.Controls[2].Count != 1 {
		t.Errorf("the same event in two archives was counted twice: %+v %+v", rep.Layers, rep.Controls)
	}
}

func TestDiscoverLedgersIgnoresReplayCursors(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.jsonl")
	for _, n := range []string{"audit.jsonl", "audit.jsonl.recovery-aaaa.jsonl", "audit.jsonl.recovery-aaaa.jsonl.cursor"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range discoverLedgers(log) {
		if strings.HasSuffix(l, ".cursor") {
			t.Errorf("a cursor file was treated as a ledger: %s", l)
		}
	}
}

func TestHistoryReviewTakesASinceWindow(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.jsonl")
	at := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	archive := fmt.Sprintf(`{"epoch":"e1","entry":{"event_id":"ev-1","session_id":"real-1","source":"claude-code","reporting_layer":"broker","executable":"git","full_command":"git status","decision":"allow","timestamp":%q}}`+"\n", at)
	if err := os.WriteFile(log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log+".recovery-abc123.jsonl", []byte(archive), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runHistory([]string{"--review", "--since", "24h", "--audit-log", log}, &out); err != nil {
		t.Fatalf("--since 24h was refused: %v", err)
	}
	if !strings.Contains(out.String(), "BAP TRANSACTION REVIEW") || !strings.Contains(out.String(), "1 event(s), 1 allowed") {
		t.Errorf("an event that was already uploaded must still be reviewed:\n%s", out.String())
	}
}
