package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLastAuditHashHandlesLargeAndInterruptedTails(t *testing.T) {
	for _, tc := range []struct {
		name, tail string
		newline    bool
	}{
		{"normal", "", true}, {"no trailing newline", "", false},
		{"partial JSON", "\n{\"interrupted\":", true},
		{"large malformed tail", "\n" + strings.Repeat("x", 25000), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			entry := AuditEntry{EventID: "large-last-entry", FullCommand: strings.Repeat("x", 30000), EntryHash: "expected-last-hash"}
			raw, _ := json.Marshal(entry)
			content := append([]byte(strings.Repeat("old unparseable line\n", 10000)), raw...)
			if tc.newline {
				content = append(content, '\n')
			}
			content = append(content, tc.tail...)
			if err := os.WriteFile(path, content, 0600); err != nil {
				t.Fatal(err)
			}
			got, err := lastAuditHash(path)
			if err != nil || got != entry.EntryHash {
				t.Fatalf("hash=%q error=%v", got, err)
			}
		})
	}
}

func TestAppendingAfterTailReadKeepsHashChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for n := 0; n < 20; n++ {
		entry := AuditEntry{FullCommand: strings.Repeat("x", 12000), Decision: "allow"}
		if err := Log(&entry, path); err != nil {
			t.Fatal(err)
		}
	}
	valid, count, err := VerifyLocalLog(path)
	if err != nil || !valid || count != 20 {
		t.Fatalf("valid=%t count=%d error=%v", valid, count, err)
	}
}

func TestInterruptedTailCannotSwallowNextQueuedEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	first := AuditEntry{EventID: "first", Decision: "allow"}
	if err := Log(&first, path); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"interrupted":`)
	_ = f.Close()
	next := AuditEntry{EventID: "next-queued", Decision: "allow"}
	if err := Log(&next, path); err != nil {
		t.Fatal(err)
	}
	entries, err := ReadEntries(path)
	if err != nil || len(entries) != 2 || entries[1].EventID != next.EventID || entries[1].PreviousHash != first.EntryHash {
		t.Fatalf("next queued event lost after interrupted write: %+v %v", entries, err)
	}
}

func BenchmarkAuditTailLargeSpool(b *testing.B) {
	path := filepath.Join(b.TempDir(), "audit.jsonl")
	entry, _ := json.Marshal(AuditEntry{EntryHash: "last-hash"})
	content := append([]byte(strings.Repeat("old line\n", 1<<20)), entry...)
	content = append(content, '\n')
	if err := os.WriteFile(path, content, 0600); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if _, err := lastAuditHash(path); err != nil {
			b.Fatal(err)
		}
	}
}
