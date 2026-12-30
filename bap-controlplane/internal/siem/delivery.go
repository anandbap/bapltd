package siem

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
)

// The committed log (authority_audit) is the buffer. siem_delivery holds, for each destination, how
// far delivery got. The position moves only after the receiver took a batch, so every event is sent at
// least once, and one is sent again only when an acknowledgment or its recording was lost.

const (
	batchSize = 100
	idleWait  = 2 * time.Second
	maxRetry  = 5 * time.Minute
)

var errLogChanged = errors.New("the log does not follow what was delivered, so nothing was sent")

// Lock lets one of several nodes deliver at a time. ok is false while another holds it.
type Lock func(ctx context.Context) (release func(), ok bool, err error)

// Status is the delivery record. A zero time means it has not happened.
type Status struct {
	Sequence     int
	Confirmation Confirmation
	LastSuccess  time.Time
	FailingSince time.Time
	BehindSince  time.Time
	LastError    string
}

// Delivery sends one destination the log.
type Delivery struct {
	db   *sql.DB
	cfg  Config
	lock Lock
}

// New creates the delivery record of cfg's destination if there is none. A nil lock means this is the
// only node.
func New(db *sql.DB, cfg Config, lock Lock) (*Delivery, error) {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS siem_delivery (destination TEXT PRIMARY KEY,
  sequence INTEGER NOT NULL DEFAULT 0, event_hash TEXT NOT NULL DEFAULT '',
  confirmation TEXT NOT NULL DEFAULT '', last_success INTEGER NOT NULL DEFAULT 0,
  failing_since INTEGER NOT NULL DEFAULT 0, behind_since INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '')`); err != nil {
		return nil, fmt.Errorf("create the SIEM delivery table: %w", err)
	}
	if _, err := db.Exec(`INSERT INTO siem_delivery (destination) VALUES (?) ON CONFLICT (destination) DO NOTHING`, cfg.Destination); err != nil {
		return nil, fmt.Errorf("create the SIEM delivery record: %w", err)
	}
	return &Delivery{db: db, cfg: cfg, lock: lock}, nil
}

func unix(t int64) time.Time {
	if t == 0 {
		return time.Time{}
	}
	return time.Unix(t, 0).UTC()
}

func (d *Delivery) load(ctx context.Context) (st Status, hash string, err error) {
	var success, failing, behind int64
	err = d.db.QueryRowContext(ctx, `SELECT sequence, event_hash, confirmation, last_success, failing_since, behind_since, last_error
 FROM siem_delivery WHERE destination = ?`, d.cfg.Destination).Scan(&st.Sequence, &hash, &st.Confirmation, &success, &failing, &behind, &st.LastError)
	st.LastSuccess, st.FailingSince, st.BehindSince = unix(success), unix(failing), unix(behind)
	return st, hash, err
}

// Status reads the delivery record.
func (d *Delivery) Status(ctx context.Context) (Status, error) {
	st, _, err := d.load(ctx)
	return st, err
}

// Covers reports whether every one of the events has been delivered.
func (d *Delivery) Covers(ctx context.Context, eventIDs []string) (bool, error) {
	if len(eventIDs) == 0 {
		return false, nil
	}
	st, hash, err := d.load(ctx)
	if err != nil {
		return false, err
	}
	if err := d.anchored(ctx, st.Sequence, hash); errors.Is(err, errLogChanged) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	args := []any{st.Sequence}
	for _, id := range eventIDs {
		args = append(args, id)
	}
	var n int
	err = d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM authority_audit WHERE sequence <= ? AND event_id IN (`+
		strings.Repeat("?,", len(eventIDs)-1)+`?)`, args...).Scan(&n)
	return n == len(eventIDs), err
}

// anchored checks that the event at the position is still the one delivered there. Without it a log
// restored to an earlier point would look delivered, and what is written next would be skipped.
func (d *Delivery) anchored(ctx context.Context, sequence int, hash string) error {
	if sequence == 0 {
		return nil
	}
	var payload []byte
	err := d.db.QueryRowContext(ctx, `SELECT payload FROM authority_audit WHERE sequence = ?`, sequence).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return errLogChanged
	}
	if err != nil {
		return fmt.Errorf("read the log: %w", err)
	}
	var ev audit.Event
	if err := json.Unmarshal(payload, &ev); err != nil {
		return fmt.Errorf("read event %d: %w", sequence, err)
	}
	if ev.EventHash != hash {
		return errLogChanged
	}
	return nil
}

// next reads the batch after the position, and refuses one that does not continue the chain. The rows
// are closed on return: nothing is sent while the SQLite pool's one connection is in use.
func (d *Delivery) next(ctx context.Context, after int, hash string) (records []Record, head string, err error) {
	if err := d.anchored(ctx, after, hash); err != nil {
		return nil, "", err
	}
	rows, err := d.db.QueryContext(ctx, `SELECT sequence, payload FROM authority_audit WHERE sequence > ? ORDER BY sequence LIMIT ?`, after, batchSize)
	if err != nil {
		return nil, "", fmt.Errorf("read the log: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sequence int
		var payload []byte
		var ev audit.Event
		if err := rows.Scan(&sequence, &payload); err != nil {
			return nil, "", fmt.Errorf("read the log: %w", err)
		}
		if err := json.Unmarshal(payload, &ev); err != nil {
			return nil, "", fmt.Errorf("read event %d: %w", sequence, err)
		}
		if sequence != after+len(records)+1 || !audit.Follows(hash, ev) {
			return nil, "", errLogChanged
		}
		hash = ev.EventHash
		records = append(records, NewRecord(sequence, ev))
	}
	return records, hash, rows.Err()
}

// Step delivers one batch and returns how many events it delivered.
func (d *Delivery) Step(ctx context.Context) (int, error) {
	if d.lock != nil {
		release, ok, err := d.lock(ctx)
		if err != nil {
			return 0, d.fail(ctx, fmt.Errorf("take the delivery lock: %w", err))
		}
		if !ok {
			return 0, nil
		}
		defer release()
	}
	st, hash, err := d.load(ctx)
	if err != nil {
		return 0, d.fail(ctx, fmt.Errorf("read the delivery record: %w", err))
	}
	records, head, err := d.next(ctx, st.Sequence, hash)
	if err != nil {
		return 0, d.fail(ctx, err)
	}
	if len(records) == 0 {
		// Nothing waits, and the position is still in the log, so nothing is behind or failing.
		if !st.BehindSince.IsZero() || !st.FailingSince.IsZero() {
			_, err = d.db.ExecContext(ctx, `UPDATE siem_delivery SET behind_since = 0, failing_since = 0, last_error = '' WHERE destination = ?`, d.cfg.Destination)
		}
		return 0, err
	}
	confirmation, err := d.cfg.Sender.Send(ctx, records)
	if err != nil {
		return 0, d.fail(ctx, err)
	}
	now := time.Now().Unix()
	behind := int64(0)
	if len(records) == batchSize {
		behind = now
		if !st.BehindSince.IsZero() {
			behind = st.BehindSince.Unix()
		}
	}
	if _, err := d.db.ExecContext(ctx, `UPDATE siem_delivery SET sequence = ?, event_hash = ?, confirmation = ?, last_success = ?,
 behind_since = ?, failing_since = 0, last_error = '' WHERE destination = ?`,
		records[len(records)-1].Sequence, head, string(confirmation), now, behind, d.cfg.Destination); err != nil {
		return 0, d.fail(ctx, fmt.Errorf("record the delivery: %w", err))
	}
	return len(records), nil
}

// fail records why delivery stopped and keeps the position. A stop of this process is not a failure.
func (d *Delivery) fail(ctx context.Context, cause error) error {
	if ctx.Err() != nil {
		return cause
	}
	message := cause.Error()
	if len(message) > 300 {
		message = message[:300]
	}
	message = strings.ToValidUTF8(message, "") // PostgreSQL refuses a character cut in half
	if _, err := d.db.ExecContext(ctx, `UPDATE siem_delivery SET last_error = ?,
 failing_since = CASE WHEN failing_since = 0 THEN ? ELSE failing_since END WHERE destination = ?`,
		message, time.Now().Unix(), d.cfg.Destination); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// Run delivers until ctx ends. A batch that fails is sent again, for ever, with a growing pause.
func (d *Delivery) Run(ctx context.Context) {
	wait, retry, failing := time.Duration(0), time.Second, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		sent, err := d.Step(ctx)
		if err != nil {
			if !failing && ctx.Err() == nil {
				log.Printf("[siem] delivery is failing: %v", err)
			}
			failing, wait = true, retry
			retry = min(2*retry, maxRetry)
			continue
		}
		if failing && sent > 0 {
			log.Print("[siem] delivery has recovered")
			failing = false
		}
		retry, wait = time.Second, idleWait
		if sent == batchSize {
			wait = 0
		}
	}
}
