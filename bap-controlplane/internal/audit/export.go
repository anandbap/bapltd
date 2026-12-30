package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// ExportManifest is the first line of an audit export. It says what the file should hold.
type ExportManifest struct {
	Format        int    `json:"bap_audit_export"`
	FirstSequence int    `json:"first_sequence"`
	LastSequence  int    `json:"last_sequence"`
	PreviousHash  string `json:"previous_hash"`
	HeadHash      string `json:"head_hash"`
	Count         int    `json:"count"`
	ExportedAt    string `json:"exported_at"`
	Prompts       string `json:"prompts"`
}

// Export returns every event after sequence number after, and the sequence number of the first one
// returned. Unlike List it fails rather than leave out an event it cannot read. Without a database,
// evicted events are gone, and first says where the log now starts.
func (s *Store) Export(after int) (events []Event, first int, err error) {
	if after < 0 {
		return nil, 0, errors.New("after must not be negative")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	after = min(after, s.baseIndex+len(s.events))
	if after < s.baseIndex {
		if s.db == nil {
			after = s.baseIndex
		} else {
			rows, err := s.db.Query(`SELECT payload FROM authority_audit WHERE sequence > ? AND sequence <= ? ORDER BY sequence`, after, s.baseIndex)
			if err != nil {
				return nil, 0, fmt.Errorf("read older audit events: %w", err)
			}
			defer rows.Close()
			for rows.Next() {
				var raw []byte
				var ev Event
				if err := rows.Scan(&raw); err != nil {
					return nil, 0, fmt.Errorf("read older audit events: %w", err)
				}
				if err := json.Unmarshal(raw, &ev); err != nil {
					return nil, 0, fmt.Errorf("decode an older audit event: %w", err)
				}
				events = append(events, ev)
			}
			if err := rows.Err(); err != nil {
				return nil, 0, fmt.Errorf("read older audit events: %w", err)
			}
			if len(events) != s.baseIndex-after {
				return nil, 0, fmt.Errorf("%d of %d older audit events could be read", len(events), s.baseIndex-after)
			}
		}
	}
	events = append(events, s.events[max(after-s.baseIndex, 0):]...)
	return events, after + 1, nil
}

// WriteExport writes the manifest and one event per line. Prompt and reply text are left out: the
// chain does not cover them, so the file still verifies.
func WriteExport(w io.Writer, events []Event, first int, now time.Time) error {
	m := ExportManifest{Format: 1, FirstSequence: first, LastSequence: first + len(events) - 1,
		Count: len(events), ExportedAt: now.UTC().Format(time.RFC3339), Prompts: "omitted"}
	if len(events) > 0 {
		m.PreviousHash, m.HeadHash = events[0].PreviousHash, events[len(events)-1].EventHash
	}
	enc := json.NewEncoder(w)
	if err := enc.Encode(m); err != nil {
		return err
	}
	for _, ev := range events {
		ev.UserPrompt, ev.AgentResponse = "", "" // ev is a copy
		if err := enc.Encode(ev); err != nil {
			return err
		}
	}
	return nil
}

// VerifyExport re-computes the chain of an export. With expect set, one event must have that hash.
// Success shows the file is consistent with itself, not that it is the log BAP wrote.
func VerifyExport(r io.Reader, expect string) (ExportManifest, error) {
	var m ExportManifest
	dec := json.NewDecoder(r)
	if err := dec.Decode(&m); err != nil || m.Format != 1 {
		return m, errors.New("this is not a BAP audit export")
	}
	if m.FirstSequence == 1 && m.Count > 0 && m.PreviousHash != genesisHash {
		return m, errors.New("the file says it starts at the first event, but it does not")
	}
	previous, count, found := m.PreviousHash, 0, expect == ""
	for {
		var ev Event
		if err := dec.Decode(&ev); err == io.EOF {
			break
		} else if err != nil {
			return m, fmt.Errorf("event %d cannot be read: %w", m.FirstSequence+count, err)
		}
		if ev.PreviousHash != previous || computeEventHash(ev) != ev.EventHash {
			return m, fmt.Errorf("event %d does not match the chain", m.FirstSequence+count)
		}
		previous, found = ev.EventHash, found || ev.EventHash == expect
		count++
	}
	switch {
	case count != m.Count || m.LastSequence != m.FirstSequence+count-1:
		return m, fmt.Errorf("the file should hold %d events and holds %d", m.Count, count)
	case count > 0 && previous != m.HeadHash, count == 0 && m.HeadHash != "":
		return m, errors.New("the last event is not the one the manifest names")
	case !found:
		return m, errors.New("no event in the file has the expected hash")
	}
	return m, nil
}
