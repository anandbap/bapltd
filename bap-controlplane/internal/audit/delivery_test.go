package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAnEventCutInsideACharacterStillVerifiesWhenReadBack(t *testing.T) {
	half := strings.Repeat("a", 511) + "é"[:1]
	events, err := NewStore().IngestAccepted([]Event{{Source: GrantSource, Executable: GrantExecutable, FullCommand: half,
		CanonicalAction: half, CanonicalResource: half, Lineage: []string{half}}})
	if err != nil || len(events) != 1 {
		t.Fatal(err)
	}
	raw, err := json.Marshal(events[0])
	if err != nil {
		t.Fatal(err)
	}
	var read Event
	if err := json.Unmarshal(raw, &read); err != nil {
		t.Fatal(err)
	}
	if !Follows("", read) {
		t.Fatal("the stored event does not match its hash")
	}
}
