package siem

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	_ "modernc.org/sqlite"

	"bap-controlplane/internal/audit"
)

type fakeSender struct {
	err     error
	batches [][]Record
}

func (f *fakeSender) Send(_ context.Context, records []Record) (Confirmation, error) {
	f.batches = append(f.batches, records)
	return Accepted, f.err
}

func (f *fakeSender) sent() (sequences []int) {
	for _, b := range f.batches {
		for _, r := range b {
			sequences = append(sequences, r.Sequence)
		}
	}
	return sequences
}

// testLog is a committed audit log in a SQLite file.
type testLog struct {
	db      *sql.DB
	store   *audit.Store
	n       int
	command string
}

func newTestLog(t *testing.T) *testLog {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE authority_audit (sequence INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, payload BLOB NOT NULL, session_id TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	return &testLog{db: db, store: audit.NewStore(), command: "cmd"}
}

func (l *testLog) add(t *testing.T, count int) {
	t.Helper()
	for range count {
		l.n++
		events, err := l.store.IngestAccepted([]audit.Event{{EventID: fmt.Sprintf("e%d", l.n), FullCommand: l.command}})
		if err != nil || len(events) != 1 {
			t.Fatal(err)
		}
		payload, err := json.Marshal(events[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.db.Exec(`INSERT INTO authority_audit (sequence, event_id, payload) VALUES (?, ?, ?)`, l.n, events[0].EventID, payload); err != nil {
			t.Fatal(err)
		}
	}
}

func deliveryTo(t *testing.T, l *testLog, destination string, sender Sender, lock Lock) *Delivery {
	t.Helper()
	d, err := New(l.db, Config{Destination: destination, Sender: sender}, lock)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func step(t *testing.T, d *Delivery, want int) {
	t.Helper()
	if n, err := d.Step(context.Background()); err != nil || n != want {
		t.Fatalf("delivered %d, want %d: %v", n, want, err)
	}
}

func statusOf(t *testing.T, d *Delivery) Status {
	t.Helper()
	st, err := d.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestDeliveryResumesAfterRestart(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 3)
	first := &fakeSender{}
	step(t, deliveryTo(t, l, "a", first, nil), 3)
	l.add(t, 2)
	second := &fakeSender{}
	step(t, deliveryTo(t, l, "a", second, nil), 2)
	if !slices.Equal(second.sent(), []int{4, 5}) {
		t.Fatalf("%v", second.sent())
	}
}

func TestDeliveryKeepsThePositionUntilAcknowledged(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 2)
	f := &fakeSender{err: errors.New("down")}
	d := deliveryTo(t, l, "a", f, nil)
	if _, err := d.Step(context.Background()); err == nil {
		t.Fatal("a failure was not returned")
	}
	if st := statusOf(t, d); st.Sequence != 0 || st.FailingSince.IsZero() || st.LastError != "down" || !st.LastSuccess.IsZero() {
		t.Fatalf("%+v", st)
	}
	f.err = nil
	step(t, d, 2)
	if st := statusOf(t, d); st.Sequence != 2 || !st.FailingSince.IsZero() || st.LastError != "" || st.Confirmation != Accepted {
		t.Fatalf("%+v", st)
	}
	if !slices.Equal(f.sent(), []int{1, 2, 1, 2}) || f.batches[0][0].EventID != f.batches[1][0].EventID {
		t.Fatalf("%v", f.sent())
	}
}

func TestDeliveryAfterALostSave(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 2)
	f := &fakeSender{}
	d := deliveryTo(t, l, "a", f, nil)
	step(t, d, 2)
	if _, err := l.db.Exec(`UPDATE siem_delivery SET sequence = 0, event_hash = ''`); err != nil {
		t.Fatal(err)
	}
	step(t, d, 2)
	if !slices.Equal(f.sent(), []int{1, 2, 1, 2}) {
		t.Fatalf("%v", f.sent())
	}
}

func TestDeliveryBatches(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 250)
	f := &fakeSender{}
	d := deliveryTo(t, l, "a", f, nil)
	step(t, d, 100)
	if statusOf(t, d).BehindSince.IsZero() {
		t.Fatal("not marked behind")
	}
	step(t, d, 100)
	step(t, d, 50)
	if st := statusOf(t, d); !st.BehindSince.IsZero() || st.Sequence != 250 {
		t.Fatalf("%+v", st)
	}
}

func TestDeliveryStopsWhenTheLogChanged(t *testing.T) {
	for name, damage := range map[string]func(*testing.T, *testLog){
		"an edited event": func(t *testing.T, l *testLog) {
			if _, err := l.db.Exec(`UPDATE authority_audit SET payload = replace(CAST(payload AS TEXT), '"cmd"', '"other"') WHERE sequence = 3`); err != nil {
				t.Fatal(err)
			}
		},
		"another chain": func(t *testing.T, l *testLog) {
			if _, err := l.db.Exec(`DELETE FROM authority_audit`); err != nil {
				t.Fatal(err)
			}
			// Another command, or a chain made in the same second would be the same chain.
			l.store, l.n, l.command = audit.NewStore(), 0, "replaced"
			l.add(t, 4)
		},
	} {
		l := newTestLog(t)
		l.add(t, 2)
		f := &fakeSender{}
		d := deliveryTo(t, l, "a", f, nil)
		step(t, d, 2)
		l.add(t, 2)
		damage(t, l)
		f.batches = nil
		if _, err := d.Step(context.Background()); !errors.Is(err, errLogChanged) || len(f.batches) != 0 {
			t.Errorf("%s: %v, sent %v", name, err, f.sent())
		}
		if st := statusOf(t, d); st.FailingSince.IsZero() || st.Sequence != 2 {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

func TestDeliveryStopsWhenTheLogIsShorter(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 3)
	f := &fakeSender{}
	d := deliveryTo(t, l, "a", f, nil)
	step(t, d, 3)
	if _, err := l.db.Exec(`DELETE FROM authority_audit WHERE sequence > 1`); err != nil {
		t.Fatal(err)
	}
	f.batches = nil
	if _, err := d.Step(context.Background()); !errors.Is(err, errLogChanged) || len(f.batches) != 0 {
		t.Fatalf("%v, sent %v", err, f.sent())
	}
	if statusOf(t, d).FailingSince.IsZero() {
		t.Fatal("not failing")
	}
	if ok, err := d.Covers(context.Background(), []string{"e1"}); ok || err != nil {
		t.Fatalf("covered %t %v", ok, err)
	}
}

func TestDeliveryRecordsAFailedSave(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 1)
	d := deliveryTo(t, l, "a", &fakeSender{}, nil)
	if _, err := l.db.Exec(`CREATE TRIGGER no_save BEFORE UPDATE OF sequence ON siem_delivery BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Step(context.Background()); err == nil {
		t.Fatal("a failed save was not returned")
	}
	if st := statusOf(t, d); st.FailingSince.IsZero() || st.Sequence != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestDeliveryNewDestinationStartsAtTheBeginning(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 2)
	step(t, deliveryTo(t, l, "a", &fakeSender{}, nil), 2)
	other := &fakeSender{}
	step(t, deliveryTo(t, l, "b", other, nil), 2)
	if !slices.Equal(other.sent(), []int{1, 2}) {
		t.Fatalf("%v", other.sent())
	}
}

func TestDeliveryLockHeldElsewhere(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 1)
	f := &fakeSender{}
	d := deliveryTo(t, l, "a", f, func(context.Context) (func(), bool, error) { return nil, false, nil })
	step(t, d, 0)
	if st := statusOf(t, d); len(f.batches) != 0 || st != (Status{}) {
		t.Fatalf("%+v", st)
	}
}

func TestCovers(t *testing.T) {
	l := newTestLog(t)
	l.add(t, 2)
	d := deliveryTo(t, l, "a", &fakeSender{}, nil)
	covers := func(ids ...string) bool {
		ok, err := d.Covers(context.Background(), ids)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if covers("e1") {
		t.Fatal("covered before delivery")
	}
	step(t, d, 2)
	if !covers("e1", "e2") || covers("e1", "unknown") || covers() {
		t.Fatal("wrong after delivery")
	}
}
